"""Small, safe IR optimizer.

Only operations whose operands are compile-time constants are folded.  No
metamethod-bearing value is ever folded, and jump rewriting is restricted to
unconditional jumps between labels.
"""

from __future__ import annotations

import math
from typing import Any

from .ir import IRFunction, IRInstr, IRProgram


def _constant(ins: IRInstr) -> tuple[bool, Any]:
    if ins.op == "push_const":
        return True, ins.args[0]
    if ins.op == "push_nil":
        return True, None
    if ins.op == "push_bool":
        return True, bool(ins.args[0])
    return False, None


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _lua_number(value: int | float) -> float | None:
    """Convert only values whose Lua-double representation is unambiguous."""
    if isinstance(value, int) and abs(value) > 2**53:
        # Decimal-to-double tie rounding can differ across Lua builds; do not
        # fold a literal whose exact integer value cannot be represented.
        return None
    return float(value)


def _fold_binary(op: str, left: Any, right: Any) -> tuple[bool, Any]:
    if op == "..":
        if isinstance(left, bytes) and isinstance(right, bytes):
            return True, left + right
        if isinstance(left, str) and isinstance(right, str):
            return True, left + right
        return False, None
    if op in {"==", "~="}:
        if _is_number(left) and _is_number(right):
            left_number, right_number = _lua_number(left), _lua_number(right)
            if left_number is None or right_number is None:
                return False, None
            result = left_number == right_number
        elif isinstance(left, bytes) and isinstance(right, bytes):
            result = left == right
        elif isinstance(left, str) and isinstance(right, str):
            result = left == right
        elif isinstance(left, bool) or isinstance(right, bool):
            result = isinstance(left, bool) and isinstance(right, bool) and left == right
        elif left is None or right is None:
            result = left is None and right is None
        else:
            return False, None
        return True, (result if op == "==" else not result)
    if op in {"<", "<=", ">", ">="}:
        if _is_number(left) and _is_number(right):
            left, right = _lua_number(left), _lua_number(right)
            if left is None or right is None:
                return False, None
        elif isinstance(left, bytes) and isinstance(right, bytes):
            pass
        else:
            return False, None
        if op == "<":
            return True, left < right
        if op == "<=":
            return True, left <= right
        if op == ">":
            return True, left > right
        return True, left >= right
    if not (_is_number(left) and _is_number(right)):
        return False, None
    left, right = _lua_number(left), _lua_number(right)
    if left is None or right is None:
        return False, None
    try:
        if op == "+":
            return True, left + right
        if op == "-":
            return True, left - right
        if op == "*":
            return True, left * right
        if op == "/":
            if right == 0:
                return False, None
            return True, left / right
        if op == "//":
            if right == 0:
                return False, None
            return True, math.floor(left / right)
        if op == "%":
            if right == 0:
                return False, None
            return True, left - math.floor(left / right) * right
        if op == "^":
            result = left ** right
            if isinstance(result, complex):
                return False, None
            return True, result
    except (ArithmeticError, ValueError, OverflowError):
        return False, None
    return False, None


def _fold_unary(op: str, value: Any) -> tuple[bool, Any]:
    if op == "-" and _is_number(value):
        number = _lua_number(value)
        return (True, -number) if number is not None else (False, None)
    if op == "not":
        return True, not value
    if op == "#" and isinstance(value, (bytes, str)):
        return True, len(value)
    if op == "tonumber" and _is_number(value):
        number = _lua_number(value)
        return (True, number) if number is not None else (False, None)
    return False, None


def _push(value: Any, line: int) -> IRInstr:
    if value is None:
        return IRInstr("push_nil", (), line)
    if isinstance(value, bool):
        return IRInstr("push_bool", (value,), line)
    return IRInstr("push_const", (value,), line)


def _fold(instructions: list[IRInstr]) -> list[IRInstr]:
    out: list[IRInstr] = []
    index = 0
    while index < len(instructions):
        first = instructions[index]
        left_ok, left = _constant(first)
        if left_ok and index + 2 < len(instructions):
            second = instructions[index + 1]
            third = instructions[index + 2]
            right_ok, right = _constant(second)
            if right_ok and third.op == "binary":
                ok, value = _fold_binary(third.args[0], left, right)
                if ok:
                    out.append(_push(value, third.line))
                    index += 3
                    continue
        if left_ok and index + 1 < len(instructions):
            second = instructions[index + 1]
            if second.op == "unary":
                ok, value = _fold_unary(second.args[0], left)
                if ok:
                    out.append(_push(value, second.line))
                    index += 2
                    continue
        if first.op in {"push_const", "push_nil", "push_bool"} and index + 1 < len(instructions):
            second = instructions[index + 1]
            if second.op == "pop" and int(second.args[0]) == 1:
                index += 2
                continue
        out.append(first)
        index += 1
    return out


def _remove_dead(instructions: list[IRInstr]) -> list[IRInstr]:
    out: list[IRInstr] = []
    dead = False
    for ins in instructions:
        if ins.op == "label":
            dead = False
            out.append(ins)
            continue
        if dead:
            continue
        out.append(ins)
        if ins.op in {"jump", "return", "for_next"}:
            dead = True
    return out


def _thread_jumps(instructions: list[IRInstr]) -> list[IRInstr]:
    labels = {ins.args[0]: index for index, ins in enumerate(instructions) if ins.op == "label"}
    for _ in range(6):
        changed = False
        for ins in instructions:
            if ins.op != "jump":
                continue
            target = ins.args[0]
            seen = set()
            while target in labels and target not in seen:
                seen.add(target)
                position = labels[target]
                cursor = position + 1
                while cursor < len(instructions) and instructions[cursor].op == "label":
                    cursor += 1
                if cursor < len(instructions) and instructions[cursor].op == "jump":
                    next_target = instructions[cursor].args[0]
                    if next_target != target:
                        target = next_target
                        changed = True
                        continue
                break
            if target != ins.args[0]:
                ins.args = (target,)
        if not changed:
            break
    return instructions


def _remove_redundant_jumps(instructions: list[IRInstr]) -> list[IRInstr]:
    while True:
        changed = False
        out: list[IRInstr] = []
        for index, ins in enumerate(instructions):
            if ins.op == "jump" and index + 1 < len(instructions) and instructions[index + 1].op == "label":
                if instructions[index + 1].args[0] == ins.args[0]:
                    changed = True
                    continue
            out.append(ins)
        instructions = out
        if not changed:
            return instructions


def _remove_unused_labels(instructions: list[IRInstr]) -> list[IRInstr]:
    used = {ins.args[0] for ins in instructions if ins.op in {"jump", "jump_if_false", "jump_if_true", "jump_if_false_keep", "jump_if_true_keep", "jump_if_nil"}}
    for ins in instructions:
        if ins.op == "for_test":
            used.add(ins.args[3])
        elif ins.op == "for_next":
            used.add(ins.args[3])
            used.add(ins.args[4])
    return [ins for ins in instructions if ins.op != "label" or ins.args[0] in used]


def optimize_function(fn: IRFunction, fold_constants: bool = True) -> IRFunction:
    instructions = list(fn.instructions)
    if fold_constants:
        instructions = _fold(instructions)
    instructions = _remove_dead(instructions)
    instructions = _thread_jumps(instructions)
    instructions = _remove_redundant_jumps(instructions)
    instructions = _remove_unused_labels(instructions)
    fn.instructions = instructions
    return fn


def optimize_program(program: IRProgram, fold_constants: bool = True) -> IRProgram:
    for fn in program.walk():
        optimize_function(fn, fold_constants)
    return program
