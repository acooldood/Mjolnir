"""Bytecode verifier: structural checks plus stack-depth simulation."""

from __future__ import annotations

from .bytecode import (
    BINARY_BY_CODE,
    NUM_OPCODES,
    OP_SPECS,
    UNARY_BY_CODE,
    BytecodeProgram,
    Op,
)
from ..core.errors import VerifyError


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise VerifyError(message)


def verify_program(program: BytecodeProgram) -> None:
    _require(len(program.functions) > 0, "program has no functions")
    _require(len(program.opcode_map) == NUM_OPCODES, "opcode map has the wrong size")
    _require(sorted(program.opcode_map) == list(range(NUM_OPCODES)), "opcode map is not a permutation")
    for fn_index, fn in enumerate(program.functions):
        _verify_function(program, fn_index, fn)


def _verify_function(program: BytecodeProgram, fn_index: int, fn) -> None:
    label = f"proto {fn_index} ({fn.name})"
    if _looks_flattened(fn):
        _verify_flattened(program, fn_index, fn, label)
        return
    _require(fn.params >= 0, f"{label}: negative parameter count")
    _require(fn.params <= fn.num_locals, f"{label}: parameters exceed local slots")
    _require(fn.max_stack >= 1, f"{label}: invalid max stack")
    for upvalue in fn.upvalues:
        if upvalue.from_parent_local is not None:
            _require(upvalue.from_parent_local >= 0, f"{label}: negative upvalue local index")
        elif upvalue.from_parent_upvalue is not None:
            _require(upvalue.from_parent_upvalue >= 0, f"{label}: negative upvalue index")
        else:
            raise VerifyError(f"{label}: upvalue has no source")

    depth: int | None = 0
    observed = 0
    dead = False
    target_depths: dict[int, int | None] = {}
    pc_depths: dict[int, int | None] = {}

    def need() -> int:
        if depth is None:
            raise VerifyError(f"{label}: stack depth is unknown at pc {pc}")
        return depth

    def set_depth(value: int | None) -> None:
        nonlocal depth, observed
        depth = value
        if value is not None and value > observed:
            observed = value

    def record_jump(target: int, target_depth: int | None) -> None:
        if not (0 <= target <= len(fn.code)):
            raise VerifyError(f"{label}: pc {pc}: jump target {target} out of range")
        if target < pc and target in pc_depths:
            known = pc_depths[target]
            if known is not None and target_depth is not None and known != target_depth:
                raise VerifyError(
                    f"{label}: pc {pc}: backward jump depth {target_depth} != {known} at {target}"
                )
        previous = target_depths.get(target, "unset")
        if previous == "unset":
            target_depths[target] = target_depth
        elif previous is not None and target_depth is not None and previous != target_depth:
            raise VerifyError(
                f"{label}: pc {pc}: conflicting depths {previous} and {target_depth} at {target}"
            )

    for pc, instruction in enumerate(fn.code):
        if pc in target_depths:
            expected = target_depths[pc]
            if not dead and depth is not None and expected is not None and depth != expected:
                raise VerifyError(
                    f"{label}: pc {pc}: stack depth {depth} != jump depth {expected}"
                )
            set_depth(expected)
            dead = False
        if dead:
            pc_depths[pc] = None
            continue
        pc_depths[pc] = depth
        try:
            op = Op(instruction[0])
        except ValueError as exc:
            raise VerifyError(f"{label}: pc {pc}: invalid opcode") from exc
        name, argc = OP_SPECS[op]
        _require(len(instruction) == argc + 1, f"{label}: pc {pc}: {name} has the wrong operand count")
        operands = instruction[1:]

        def local_slot(index: int, what: str = "local") -> int:
            slot = int(operands[index])
            _require(0 <= slot < fn.num_locals, f"{label}: pc {pc}: {what} slot {slot} out of range")
            return slot

        def const_index(index: int) -> int:
            value = int(operands[index])
            _require(0 <= value < len(fn.constants), f"{label}: pc {pc}: constant {value} out of range")
            return value

        if op == Op.NOP:
            pass
        elif op in {Op.CONST, Op.NIL, Op.TRUE, Op.FALSE}:
            if op == Op.CONST:
                const_index(0)
            set_depth(need() + 1)
        elif op == Op.POP:
            count = int(operands[0])
            _require(count >= 0, f"{label}: pc {pc}: negative POP")
            _require(need() >= count, f"{label}: pc {pc}: POP below stack")
            set_depth(need() - count)
        elif op == Op.DUP:
            set_depth(need() + 1)
        elif op == Op.PICK:
            count = int(operands[0])
            _require(count >= 1, f"{label}: pc {pc}: invalid PICK")
            _require(need() >= count, f"{label}: pc {pc}: PICK below stack")
            set_depth(need() + 1)
        elif op in {Op.LOCAL, Op.CELL, Op.UPVAL, Op.GLOBAL, Op.NEW_TABLE, Op.CLOSURE}:
            if op in {Op.LOCAL, Op.CELL}:
                local_slot(0)
            elif op == Op.UPVAL:
                _require(0 <= int(operands[0]) < len(fn.upvalues), f"{label}: pc {pc}: upvalue out of range")
            elif op == Op.GLOBAL:
                const_index(0)
                _require(isinstance(fn.constants[int(operands[0])], (str, bytes)), f"{label}: pc {pc}: bad global name")
            elif op == Op.CLOSURE:
                _require(0 <= int(operands[0]) < len(program.functions), f"{label}: pc {pc}: closure target out of range")
            set_depth(need() + 1)
        elif op in {Op.STORE_LOCAL, Op.STORE_CELL, Op.STORE_UPVAL, Op.STORE_GLOBAL}:
            if op in {Op.STORE_LOCAL, Op.STORE_CELL}:
                local_slot(0)
            elif op == Op.STORE_UPVAL:
                _require(0 <= int(operands[0]) < len(fn.upvalues), f"{label}: pc {pc}: upvalue out of range")
            else:
                const_index(0)
                _require(isinstance(fn.constants[int(operands[0])], (str, bytes)), f"{label}: pc {pc}: bad global name")
            _require(need() >= 1, f"{label}: pc {pc}: store on empty stack")
            set_depth(need() - 1)
        elif op == Op.BOX:
            local_slot(0)
        elif op == Op.INDEX:
            _require(need() >= 2, f"{label}: pc {pc}: INDEX below stack")
            set_depth(need() - 1)
        elif op == Op.SET_INDEX:
            _require(need() >= 3, f"{label}: pc {pc}: SET_INDEX below stack")
            set_depth(need() - 3)
        elif op == Op.FIELD:
            const_index(0)
            _require(need() >= 1, f"{label}: pc {pc}: FIELD on empty stack")
        elif op == Op.SET_FIELD:
            const_index(0)
            _require(need() >= 2, f"{label}: pc {pc}: SET_FIELD below stack")
            set_depth(need() - 2)
        elif op == Op.SELF:
            const_index(0)
            _require(need() >= 1, f"{label}: pc {pc}: SELF on empty stack")
            set_depth(need() + 1)
        elif op == Op.TAPPEND:
            local_slot(0)
            base = int(operands[1])
            start = int(operands[2])
            count = int(operands[3])
            _require(base >= 1, f"{label}: pc {pc}: invalid TAPPEND base")
            _require(start >= 1, f"{label}: pc {pc}: invalid TAPPEND start")
            _require(count >= -1, f"{label}: pc {pc}: invalid TAPPEND count")
            if depth is not None:
                if count >= 0:
                    _require(depth >= base + count - 1, f"{label}: pc {pc}: TAPPEND past stack")
                else:
                    _require(depth >= base - 1, f"{label}: pc {pc}: TAPPEND base past stack")
            set_depth(base - 1)
        elif op == Op.BINARY:
            _require(int(operands[0]) in BINARY_BY_CODE, f"{label}: pc {pc}: bad binary operator")
            _require(need() >= 2, f"{label}: pc {pc}: BINARY below stack")
            set_depth(need() - 1)
        elif op == Op.UNARY:
            _require(int(operands[0]) in UNARY_BY_CODE, f"{label}: pc {pc}: bad unary operator")
            _require(need() >= 1, f"{label}: pc {pc}: UNARY on empty stack")
        elif op == Op.CONCAT:
            count = int(operands[0])
            _require(count >= 2, f"{label}: pc {pc}: invalid CONCAT count")
            _require(need() >= count, f"{label}: pc {pc}: CONCAT below stack")
            set_depth(need() - count + 1)
        elif op in {Op.JUMP, Op.JF, Op.JT, Op.JFK, Op.JTK, Op.JNIL}:
            target = int(operands[0])
            _require(0 <= target <= len(fn.code), f"{label}: pc {pc}: jump target {target} out of range")
            if op == Op.JUMP:
                record_jump(target, depth)
                set_depth(None)
                dead = True
            elif op in {Op.JF, Op.JT, Op.JNIL}:
                _require(need() >= 1, f"{label}: pc {pc}: conditional jump on empty stack")
                incoming = need()
                record_jump(target, incoming - 1)
                set_depth(incoming - 1)
            elif op in {Op.JFK, Op.JTK}:
                # The taken path keeps the value; the fall-through path pops it.
                _require(need() >= 1, f"{label}: pc {pc}: conditional jump on empty stack")
                incoming = need()
                record_jump(target, incoming)
                set_depth(incoming - 1)
        elif op == Op.CALL:
            base, nargs, nres = (int(operands[0]), int(operands[1]), int(operands[2]))
            _require(base >= 1, f"{label}: pc {pc}: invalid call base")
            _require(nargs >= -1, f"{label}: pc {pc}: invalid argument count")
            _require(nres >= -1, f"{label}: pc {pc}: invalid result count")
            if nargs >= 0:
                _require(need() == base + nargs, f"{label}: pc {pc}: CALL stack mismatch")
            elif depth is not None:
                _require(depth >= base, f"{label}: pc {pc}: CALL base past stack")
            set_depth(base - 1 + nres if nres >= 0 else None)
        elif op == Op.RETURN:
            base = int(operands[0])
            count = int(operands[1])
            _require(base >= 1, f"{label}: pc {pc}: invalid return base")
            _require(count >= -1, f"{label}: pc {pc}: invalid return count")
            if count >= 0 and depth is not None:
                _require(depth >= base + count - 1, f"{label}: pc {pc}: RETURN past stack")
            set_depth(0)
            dead = True
        elif op == Op.VARARG:
            count = int(operands[0])
            _require(count >= -1, f"{label}: pc {pc}: invalid vararg count")
            if count < 0:
                set_depth(None)
            else:
                set_depth(need() + count)
        elif op == Op.ITER:
            _require(need() >= 1, f"{label}: pc {pc}: ITER on empty stack")
            set_depth(need() + 2)
        elif op == Op.CHECK_STEP:
            local_slot(0)
        elif op == Op.LCMP_JF:
            local_slot(0)
            const_index(1)
            _require(int(operands[2]) in BINARY_BY_CODE, f"{label}: pc {pc}: bad comparison operator")
            target = int(operands[3])
            _require(0 <= target <= len(fn.code), f"{label}: pc {pc}: jump target {target} out of range")
            record_jump(target, depth)
            set_depth(depth)
        elif op == Op.LACC:
            local_slot(0)
            local_slot(1)
            const_index(2)
            _require(int(operands[3]) in BINARY_BY_CODE, f"{label}: pc {pc}: bad binary operator")
            _require(int(operands[4]) in BINARY_BY_CODE, f"{label}: pc {pc}: bad binary operator")
        elif op in {Op.LOCMP_JF, Op.L2CMP_JF}:
            local_slot(0)
            local_slot(1)
            _require(int(operands[2]) in BINARY_BY_CODE, f"{label}: pc {pc}: bad comparison operator")
            target = int(operands[3])
            _require(0 <= target <= len(fn.code), f"{label}: pc {pc}: jump target {target} out of range")
            record_jump(target, depth)
            set_depth(depth)
        elif op in {Op.LGBIN, Op.LGETBIN}:
            local_slot(0)
            const_index(1)
            _require(int(operands[2]) in BINARY_BY_CODE, f"{label}: pc {pc}: bad binary operator")
            _require(need() >= 1, f"{label}: pc {pc}: fused binary below stack")
        elif op == Op.CSTORE_JMP:
            const_index(0)
            local_slot(1)
            target = int(operands[2])
            _require(0 <= target <= len(fn.code), f"{label}: pc {pc}: jump target {target} out of range")
            record_jump(target, depth)
            set_depth(None)
            dead = True
        elif op == Op.LCBIN:
            local_slot(0)
            const_index(1)
            _require(int(operands[2]) in BINARY_BY_CODE, f"{label}: pc {pc}: bad binary operator")
            set_depth(need() + 1)
        elif op == Op.LLBIN:
            local_slot(0)
            local_slot(1)
            _require(int(operands[2]) in BINARY_BY_CODE, f"{label}: pc {pc}: bad binary operator")
            set_depth(need() + 1)
        elif op == Op.LCONST:
            local_slot(0)
            const_index(1)
            set_depth(need() + 2)
        elif op == Op.CSTORE:
            const_index(0)
            local_slot(1)
        elif op == Op.LGET:
            local_slot(0)
            const_index(1)
            set_depth(need() + 1)
        elif op == Op.LSTORE:
            local_slot(0)
            local_slot(1)
        elif op in {Op.LACC2, Op.LACONST}:
            local_slot(0)
            if op == Op.LACC2:
                local_slot(1)
                _require(int(operands[2]) in BINARY_BY_CODE, f"{label}: pc {pc}: bad binary operator")
            else:
                const_index(1)
                _require(int(operands[2]) in BINARY_BY_CODE, f"{label}: pc {pc}: bad binary operator")
        elif op == Op.LACCLOOP:
            local_slot(0); local_slot(1); const_index(2)
            _require(int(operands[3]) in BINARY_BY_CODE, f"{label}: pc {pc}: bad binary operator")
            _require(int(operands[4]) in BINARY_BY_CODE, f"{label}: pc {pc}: bad binary operator")
            local_slot(5); local_slot(6); local_slot(7)
            for target_operand in (9, 10):
                target = int(operands[target_operand])
                _require(0 <= target <= len(fn.code), f"{label}: pc {pc}: jump target {target} out of range")
                record_jump(target, depth)
            set_depth(depth)
        elif op == Op.FOR_TEST:
            local_slot(0); local_slot(1); local_slot(2)
            target = int(operands[3])
            _require(0 <= target <= len(fn.code), f"{label}: pc {pc}: jump target {target} out of range")
            record_jump(target, depth)
            set_depth(depth)
        elif op == Op.FOR_NEXT:
            local_slot(0); local_slot(1); local_slot(2)
            for target_operand in (3, 4):
                target = int(operands[target_operand])
                _require(0 <= target <= len(fn.code), f"{label}: pc {pc}: jump target {target} out of range")
                record_jump(target, depth)
            set_depth(depth)
            dead = True
        else:
            raise VerifyError(f"{label}: pc {pc}: verifier does not understand {name}")

    if depth is not None and depth != 0:
        raise VerifyError(f"{label}: function ends with {depth} values on the stack")
    if observed > fn.max_stack:
        raise VerifyError(f"{label}: observed stack {observed} exceeds declared {fn.max_stack}")


def _looks_flattened(fn) -> bool:
    marker = int(Op.NOP)
    code = fn.code
    for index in range(len(code) - 2):
        if code[index][0] == marker and code[index + 1][0] == marker and code[index + 2][0] == marker:
            return True
    return False


def _verify_flattened(program: BytecodeProgram, fn_index: int, fn, label: str) -> None:
    """CFF dispatch is dynamic, so only structural invariants are checked."""
    _require(fn.params >= 0, f"{label}: negative parameter count")
    _require(fn.params <= fn.num_locals, f"{label}: parameters exceed local slots")
    _require(fn.max_stack >= 1, f"{label}: invalid max stack")
    for pc, instruction in enumerate(fn.code):
        try:
            op = Op(instruction[0])
        except ValueError as exc:
            raise VerifyError(f"{label}: pc {pc}: invalid opcode") from exc
        name, argc = OP_SPECS[op]
        _require(len(instruction) == argc + 1, f"{label}: pc {pc}: {name} has the wrong operand count")
        operands = instruction[1:]
        if op in {Op.LOCAL, Op.CELL, Op.STORE_LOCAL, Op.STORE_CELL, Op.BOX, Op.TAPPEND, Op.CHECK_STEP}:
            slot = int(operands[0])
            _require(0 <= slot < fn.num_locals, f"{label}: pc {pc}: local slot {slot} out of range")
        local_operands = {
            Op.LCMP_JF: (0,), Op.CSTORE_JMP: (1,), Op.LCBIN: (0,),
            Op.LLBIN: (0, 1), Op.LCONST: (0,), Op.CSTORE: (1,),
            Op.LGET: (0,), Op.LSTORE: (0, 1),
            Op.FOR_TEST: (0, 1, 2), Op.FOR_NEXT: (0, 1, 2),
        }.get(op)
        if local_operands is not None:
            for operand_index in local_operands:
                slot = int(operands[operand_index])
                _require(0 <= slot < fn.num_locals, f"{label}: pc {pc}: local slot {slot} out of range")
        if op in {Op.CONST, Op.GLOBAL, Op.FIELD, Op.SET_FIELD, Op.SELF}:
            value = int(operands[0])
            _require(0 <= value < len(fn.constants), f"{label}: pc {pc}: constant {value} out of range")
        if op in {Op.CSTORE_JMP, Op.CSTORE}:
            value = int(operands[0])
            _require(0 <= value < len(fn.constants), f"{label}: pc {pc}: constant {value} out of range")
        if op in {Op.LCMP_JF, Op.LCBIN, Op.LCONST, Op.LGET}:
            value = int(operands[1])
            _require(0 <= value < len(fn.constants), f"{label}: pc {pc}: constant {value} out of range")
        if op in {Op.JUMP, Op.JF, Op.JT, Op.JFK, Op.JTK, Op.JNIL}:
            target = int(operands[0])
            _require(0 <= target <= len(fn.code), f"{label}: pc {pc}: jump target {target} out of range")
        if op == Op.LCMP_JF:
            target = int(operands[3])
            _require(0 <= target <= len(fn.code), f"{label}: pc {pc}: jump target {target} out of range")
        if op == Op.CSTORE_JMP:
            target = int(operands[2])
            _require(0 <= target <= len(fn.code), f"{label}: pc {pc}: jump target {target} out of range")
        if op == Op.FOR_TEST:
            target = int(operands[3])
            _require(0 <= target <= len(fn.code), f"{label}: pc {pc}: jump target {target} out of range")
        if op == Op.FOR_NEXT:
            for target in (int(operands[3]), int(operands[4])):
                _require(0 <= target <= len(fn.code), f"{label}: pc {pc}: jump target {target} out of range")
        if op == Op.CLOSURE:
            target = int(operands[0])
            _require(0 <= target < len(program.functions), f"{label}: pc {pc}: closure target out of range")
        if op in {Op.BINARY, Op.LCBIN, Op.LLBIN}:
            _require(int(operands[0] if op == Op.BINARY else operands[2]) in BINARY_BY_CODE, f"{label}: pc {pc}: bad binary operator")
        if op == Op.LCMP_JF:
            _require(int(operands[2]) in BINARY_BY_CODE, f"{label}: pc {pc}: bad comparison operator")
        if op == Op.UNARY:
            _require(int(operands[0]) in UNARY_BY_CODE, f"{label}: pc {pc}: bad unary operator")

