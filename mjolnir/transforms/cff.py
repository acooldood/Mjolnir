"""Control-flow flattening over symbolic stack IR."""

from __future__ import annotations

import random
from dataclasses import dataclass, field

from ..compilers.ir import IRFunction, IRInstr, IRProgram

_TERMINATORS = {
    "jump", "jump_if_false", "jump_if_true", "jump_if_false_keep",
    "jump_if_true_keep", "jump_if_nil", "return", "for_test", "for_next",
}
_CONDITIONALS = {
    "jump_if_false", "jump_if_true", "jump_if_false_keep",
    "jump_if_true_keep", "jump_if_nil",
}


@dataclass
class _Block:
    labels: list[str] = field(default_factory=list)
    instructions: list[IRInstr] = field(default_factory=list)
    state: int = 0

    @property
    def terminator(self) -> IRInstr | None:
        if self.instructions and self.instructions[-1].op in _TERMINATORS:
            return self.instructions[-1]
        return None


def _split_blocks(fn: IRFunction) -> list[_Block]:
    blocks: list[_Block] = []
    labels: list[str] = []
    instructions: list[IRInstr] = []

    def flush() -> None:
        nonlocal labels, instructions
        if labels or instructions:
            blocks.append(_Block(labels=labels, instructions=instructions))
        labels = []
        instructions = []

    for instruction in fn.instructions:
        if instruction.op == "label":
            if instructions:
                flush()
            labels.append(str(instruction.args[0]))
            continue
        instructions.append(instruction)
        if instruction.op in _TERMINATORS:
            flush()
    flush()
    if not blocks:
        blocks.append(_Block())
    carried: list[str] = []
    for block in blocks:
        block.labels = carried + block.labels
        carried = []
        if block.terminator is not None and block.terminator.op == "for_test":
            carried = list(block.labels)
    return blocks


def _transition(state: int, slot: int, dispatch: str, line: int) -> list[IRInstr]:
    return [
        IRInstr("push_const", (state,), line),
        IRInstr("store_local", (slot,), line),
        IRInstr("jump", (dispatch,), line),
    ]


def _flatten_function(
    fn: IRFunction,
    rng: random.Random,
    key: int,
    stats: dict[str, object] | None = None,
) -> int:
    if any(item.op in {"for_test", "for_next"} for item in fn.instructions):
        # The fused loop opcodes carry two targets and a private counter slot;
        # the state-machine rewrite would need a third dispatch register to
        # preserve both edges, so loops keep their native shape and every
        # other function in the chunk is still flattened.
        return 0
    blocks = _split_blocks(fn)
    # Full CFF: even a straight-line function gets a dispatcher so no
    # original body survives as an unflattened basic block.
    label_to_block: dict[str, int] = {}
    for index, block in enumerate(blocks):
        for label in block.labels:
            label_to_block[label] = index
    used_states: set[int] = set()
    for block in blocks:
        while True:
            state = rng.randrange(0x100000, 0x7FFFFFFF)
            if state not in used_states:
                used_states.add(state)
                block.state = state
                break

    # A per-function offset breaks the direct state/constant relationship while
    # preserving ordering for range dispatchers.  Some functions stay unshifted
    # so one build contains both shapes.
    delta = rng.randrange(1, 0x10000) if rng.random() < 0.7 else 0

    def state_of(index: int) -> int:
        return blocks[index].state + delta

    # Pick a different dispatcher family per function.  The old implementation
    # always emitted the same median-split binary tree, which made every
    # function's dispatcher trivially recognizable and highly repetitive.
    if len(blocks) > 24:
        style = rng.choices(("tree", "hybrid", "linear"), weights=(7, 2, 1))[0]
    elif len(blocks) > 2:
        style = rng.choices(("tree", "hybrid", "linear"), weights=(4, 3, 3))[0]
    else:
        style = rng.choice(("tree", "linear"))
    if len(blocks) > 48 and style == "linear":
        style = "tree"
    if stats is not None:
        stats[f"cff_{style}_functions"] = int(stats.get(f"cff_{style}_functions", 0)) + 1
        if delta:
            stats["cff_offset_functions"] = int(stats.get("cff_offset_functions", 0)) + 1

    slot = fn.num_locals
    fn.num_locals += 1
    dispatch = f"@cff:{rng.randrange(1 << 30):x}:{id(fn):x}"
    invalid = dispatch + ":bad"
    counter = 0

    def transition(block_index: int, line: int) -> list[IRInstr]:
        if block_index >= len(blocks):
            # Falling off the end of a function returns no values.
            return [IRInstr("return", (0, 0), line)]
        target = block_index if block_index >= 0 else len(blocks) - 1
        return _transition(state_of(target), slot, dispatch, line)

    def emit_conditional(block_index: int, term: IRInstr) -> list[IRInstr]:
        nonlocal counter
        target_label = str(term.args[0])
        if target_label not in label_to_block:
            raise ValueError(f"unknown CFF branch label {target_label!r}")
        target = label_to_block[target_label]
        fallthrough = block_index + 1
        counter += 1
        local_label = f"{dispatch}:{counter}"
        out: list[IRInstr] = [IRInstr(term.op, (local_label,), term.line)]
        out.extend(transition(fallthrough, term.line))
        out.append(IRInstr("label", (local_label,), term.line))
        out.extend(transition(target, term.line))
        return out

    def emit_block(block_index: int) -> list[IRInstr]:
        nonlocal counter
        block = blocks[block_index]
        body = list(block.instructions)
        term = block.terminator
        if term is not None:
            body.pop()
        out = list(body)
        if term is None:
            out.extend(transition(block_index + 1, 0))
        elif term.op == "return":
            out.append(term)
        elif term.op == "jump":
            target_label = str(term.args[0])
            if target_label not in label_to_block:
                raise ValueError(f"unknown CFF target label {target_label!r}")
            out.extend(transition(label_to_block[target_label], term.line))
        elif term.op == "for_test":
            slot = int(term.args[0]); limit = int(term.args[1])
            step = int(term.args[2]); end_label = str(term.args[3])
            if end_label not in label_to_block:
                raise ValueError(f"unknown CFF loop exit {end_label!r}")
            counter += 1
            local_exit = f"{dispatch}:f{counter}"
            out.append(IRInstr("for_test", (slot, limit, step, local_exit), term.line))
            out.extend(transition(block_index + 1, term.line))
            out.append(IRInstr("label", (local_exit,), term.line))
            out.extend(transition(label_to_block[end_label], term.line))
        elif term.op == "for_next":
            slot = int(term.args[0]); step = int(term.args[1])
            limit = int(term.args[2]); body_label = str(term.args[3])
            end_label = str(term.args[4])
            if body_label not in label_to_block or end_label not in label_to_block:
                raise ValueError("unknown CFF loop target")
            counter += 1
            local_body = f"{dispatch}:n{counter}b"
            local_exit = f"{dispatch}:n{counter}x"
            out.append(IRInstr("for_next", (slot, step, limit, local_body, local_exit), term.line))
            out.append(IRInstr("label", (local_body,), term.line))
            out.extend(transition(label_to_block[body_label], term.line))
            out.append(IRInstr("label", (local_exit,), term.line))
            out.extend(transition(label_to_block[end_label], term.line))
        else:
            out.extend(emit_conditional(block_index, term))
        return out

    def emit_check(index: int, fail_label: str, line: int = 0) -> list[IRInstr]:
        return [
            IRInstr("load_local", (slot,), line),
            IRInstr("push_const", (state_of(index),), line),
            IRInstr("binary", ("==",), line),
            IRInstr("jump_if_false", (fail_label,), line),
        ]

    def emit_linear(indices: list[int], final_fail: str) -> list[IRInstr]:
        nonlocal counter
        ordered = list(indices)
        rng.shuffle(ordered)
        out: list[IRInstr] = []
        for position, index in enumerate(ordered):
            if position == len(ordered) - 1:
                fail_label = final_fail
            else:
                counter += 1
                fail_label = f"{dispatch}:l{counter}"
            out.extend(emit_check(index, fail_label))
            out.extend(emit_block(index))
            if position != len(ordered) - 1:
                out.append(IRInstr("label", (fail_label,), 0))
        return out

    def emit_tree(indices: list[int], depth: int = 0) -> list[IRInstr]:
        nonlocal counter
        if len(indices) == 1:
            index = indices[0]
            out = emit_check(index, invalid)
            out.extend(emit_block(index))
            return out
        # Randomly use a linear leaf for small subtrees; this creates genuine
        # structural variety instead of only rotating one basic-block template.
        if style == "hybrid" and len(indices) <= 4 and rng.random() < 0.55:
            return emit_linear(indices, invalid)
        ordered = sorted(indices, key=state_of)
        pivot_at = rng.randrange(1, len(ordered))
        left, right = ordered[:pivot_at], ordered[pivot_at:]
        pivot = state_of(right[0])
        counter += 1
        branch_label = f"{dispatch}:t{counter}:{pivot:x}"
        out = [
            IRInstr("load_local", (slot,), 0),
            IRInstr("push_const", (pivot,), 0),
            IRInstr("binary", ("<",), 0),
            IRInstr("jump_if_false", (branch_label,), 0),
        ]
        out.extend(emit_tree(left, depth + 1))
        out.append(IRInstr("label", (branch_label,), 0))
        out.extend(emit_tree(right, depth + 1))
        return out

    flattened: list[IRInstr] = [
        IRInstr("nop", (), 0),
        IRInstr("nop", (), 0),
        IRInstr("nop", (), 0),
        IRInstr("push_const", (state_of(0),), 0),
        IRInstr("store_local", (slot,), 0),
        IRInstr("label", (dispatch,), 0),
    ]
    indices = list(range(len(blocks)))
    if style == "linear":
        flattened.extend(emit_linear(indices, invalid))
    else:
        flattened.extend(emit_tree(indices))
    messages = (
        "Mjolnir: invalid dispatcher state",
        "invalid state",
        "",
        "bad dispatch",
    )
    if rng.random() < 0.55:
        flattened.extend([IRInstr("label", (invalid,), 0), IRInstr("return", (0, 0), 0)])
    else:
        flattened.extend([
            IRInstr("label", (invalid,), 0),
            IRInstr("load_global", ("error",), 0),
            IRInstr("push_const", (rng.choice(messages),), 0),
            IRInstr("call", (1, 1, 0), 0),
            IRInstr("return", (0, 0), 0),
        ])
    fn.instructions = flattened
    fn.max_stack = max(fn.max_stack + 3, fn.num_locals + 3, 4)
    return len(blocks)


def flatten_program(
    program: IRProgram,
    rng: random.Random,
    key: int,
    stats: dict[str, object] | None = None,
) -> tuple[int, int]:
    functions = 0
    blocks = 0
    for fn in program.walk():
        count = _flatten_function(fn, rng, key, stats)
        if count:
            functions += 1
            blocks += count
    return functions, blocks
