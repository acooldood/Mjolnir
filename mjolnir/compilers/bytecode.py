"""Bytecode model, opcode table, and IR lowering."""

from __future__ import annotations

import copy

from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any

from ..core.errors import CompileError
from .ir import IRFunction, IRProgram
from ..core.resolver import UpvalueDesc


class Op(IntEnum):
    NOP = 0
    CONST = 1
    NIL = 2
    TRUE = 3
    FALSE = 4
    POP = 5
    DUP = 6
    PICK = 7
    LOCAL = 8
    STORE_LOCAL = 9
    CELL = 10
    STORE_CELL = 11
    BOX = 12
    UPVAL = 13
    STORE_UPVAL = 14
    GLOBAL = 15
    STORE_GLOBAL = 16
    INDEX = 17
    SET_INDEX = 18
    FIELD = 19
    SET_FIELD = 20
    SELF = 21
    NEW_TABLE = 22
    TAPPEND = 23
    BINARY = 24
    UNARY = 25
    CONCAT = 26
    JUMP = 27
    JF = 28
    JT = 29
    JFK = 30
    JTK = 31
    JNIL = 32
    CALL = 33
    RETURN = 34
    VARARG = 35
    CLOSURE = 36
    ITER = 37
    CHECK_STEP = 38
    # Fused hot pairs/triples.  These are emitted only by the peephole pass
    # below, never directly by the IR lowerer.
    LCMP_JF = 39       # local slot, const, compare-op, target
    CSTORE_JMP = 40    # const, local slot, target
    LCBIN = 41         # local slot, const, binary-op
    LLBIN = 42         # local slot, local slot, binary-op
    LCONST = 43        # local slot, const
    CSTORE = 44        # const, local slot
    LGET = 45          # local slot, const
    LSTORE = 46        # source local slot, destination local slot
    FOR_TEST = 47  # counter, limit, step, exit target
    FOR_NEXT = 48  # counter, step, limit, body target, exit target
    LACC = 49 # local dst, local operand, const, inner op, outer op
    LACC2 = 50 # local dst, local operand, op
    LACONST = 51 # local dst, const, op
    LOCMP_JF = 52 # local slot, local slot, compare-op, target
    L2CMP_JF = 53 # local slot, local slot, compare-op, target
    LGBIN = 54 # local slot, global const, binary-op
    LGETBIN = 55 # local slot, field const, binary-op
    LACCLOOP = 56 # acc+loop: dst, src, const, inner, outer, counter, step, limit, body, exit


OP_SPECS: dict[Op, tuple[str, int]] = {
    Op.NOP: ("NOP", 0),
    Op.CONST: ("CONST", 1),
    Op.NIL: ("NIL", 0),
    Op.TRUE: ("TRUE", 0),
    Op.FALSE: ("FALSE", 0),
    Op.POP: ("POP", 1),
    Op.DUP: ("DUP", 0),
    Op.PICK: ("PICK", 1),
    Op.LOCAL: ("LOCAL", 1),
    Op.STORE_LOCAL: ("STORE_LOCAL", 1),
    Op.CELL: ("CELL", 1),
    Op.STORE_CELL: ("STORE_CELL", 1),
    Op.BOX: ("BOX", 1),
    Op.UPVAL: ("UPVAL", 1),
    Op.STORE_UPVAL: ("STORE_UPVAL", 1),
    Op.GLOBAL: ("GLOBAL", 1),
    Op.STORE_GLOBAL: ("STORE_GLOBAL", 1),
    Op.INDEX: ("INDEX", 0),
    Op.SET_INDEX: ("SET_INDEX", 0),
    Op.FIELD: ("FIELD", 1),
    Op.SET_FIELD: ("SET_FIELD", 1),
    Op.SELF: ("SELF", 1),
    Op.NEW_TABLE: ("NEW_TABLE", 0),
    Op.TAPPEND: ("TAPPEND", 4),
    Op.BINARY: ("BINARY", 1),
    Op.UNARY: ("UNARY", 1),
    Op.CONCAT: ("CONCAT", 1),
    Op.JUMP: ("JUMP", 1),
    Op.JF: ("JF", 1),
    Op.JT: ("JT", 1),
    Op.JFK: ("JFK", 1),
    Op.JTK: ("JTK", 1),
    Op.JNIL: ("JNIL", 1),
    Op.CALL: ("CALL", 3),
    Op.RETURN: ("RETURN", 2),
    Op.VARARG: ("VARARG", 1),
    Op.CLOSURE: ("CLOSURE", 1),
    Op.ITER: ("ITER", 0),
    Op.CHECK_STEP: ("CHECK_STEP", 1),
    Op.LCMP_JF: ("LCMP_JF", 4),
    Op.CSTORE_JMP: ("CSTORE_JMP", 3),
    Op.LCBIN: ("LCBIN", 3),
    Op.LLBIN: ("LLBIN", 3),
    Op.LCONST: ("LCONST", 2),
    Op.CSTORE: ("CSTORE", 2),
    Op.LGET: ("LGET", 2),
    Op.LSTORE: ("LSTORE", 2),
    Op.FOR_TEST: ("FOR_TEST", 4),
    Op.FOR_NEXT: ("FOR_NEXT", 5),
    Op.LACC: ("LACC", 5),
    Op.LACC2: ("LACC2", 3),
    Op.LACONST: ("LACONST", 3),
    Op.LOCMP_JF: ("LOCMP_JF", 4),
    Op.L2CMP_JF: ("L2CMP_JF", 4),
    Op.LGBIN: ("LGBIN", 3),
    Op.LGETBIN: ("LGETBIN", 3),
    Op.LACCLOOP: ("LACCLOOP", 11),
}

OP_BY_NAME = {name: op for op, (name, _) in OP_SPECS.items()}
CONSTANT_OPERANDS: dict[Op, tuple[int, ...]] = {
    Op.CONST: (0,),
    Op.GLOBAL: (0,),
    Op.STORE_GLOBAL: (0,),
    Op.FIELD: (0,),
    Op.SET_FIELD: (0,),
    Op.SELF: (0,),
    Op.CSTORE_JMP: (0,),
    Op.CSTORE: (0,),
    Op.LCMP_JF: (1,),
    Op.LCBIN: (1,),
    Op.LCONST: (1,),
    Op.LGET: (1,),
    Op.LACC: (2,),
    Op.LACONST: (1,),
    Op.LOCMP_JF: (1,),
    Op.L2CMP_JF: (1,),
    Op.LGBIN: (1,),
    Op.LGETBIN: (1,),
    Op.LACCLOOP: (2,),
}
MAX_OPCODE = max(int(op) for op in Op)
NUM_OPCODES = MAX_OPCODE + 1

BINARY_OPS: dict[str, int] = {
    "+": 0, "-": 1, "*": 2, "/": 3, "//": 4, "%": 5, "^": 6,
    "..": 7,
    "==": 8, "~=": 9, "<": 10, "<=": 11, ">": 12, ">=": 13,
    "&": 14, "|": 15, "~": 16, "<<": 17, ">>": 18,
}
BINARY_BY_CODE = {code: name for name, code in BINARY_OPS.items()}

UNARY_OPS: dict[str, int] = {
    "-": 0, "not": 1, "#": 2, "~": 3, "tonumber": 4,
}
UNARY_BY_CODE = {code: name for name, code in UNARY_OPS.items()}


@dataclass
class BytecodeFunction:
    name: str
    params: int
    vararg: bool
    num_locals: int
    max_stack: int
    upvalues: list[UpvalueDesc]
    code: list[list[int]] = field(default_factory=list)
    constants: list[Any] = field(default_factory=list)
    is_main: bool = False
    lanes: list[int] = field(default_factory=list, repr=False)
    _constant_index: dict[tuple[str, Any], int] = field(default_factory=dict, repr=False)

    def add_constant(self, value: Any) -> int:
        key = constant_key(value)
        cache = self._constant_index
        if not cache and self.constants:
            cache.update((constant_key(item), index) for index, item in enumerate(self.constants))
        index = cache.get(key)
        if index is not None:
            return index
        index = len(self.constants)
        self.constants.append(value)
        cache[key] = index
        return index


def constant_key(value: Any) -> tuple[str, Any]:
    if isinstance(value, bool):
        return ("bool", value)
    if isinstance(value, (int, float)):
        return ("number", float(value))
    if isinstance(value, bytes):
        return ("string", value)
    if isinstance(value, str):
        return ("string", value.encode("utf-8"))
    return ("other", repr(value))


@dataclass
class BytecodeProgram:
    functions: list[BytecodeFunction]
    opcode_map: list[int]
    filename: str = "<input>"
    mode: str = "lua"
    operand_mask: int = 0
    superinstructions: int = 0
    table_salt: int = 0
    function_order: list[int] | None = None
    opcode_map2: list[int] | None = None

    @property
    def entry(self) -> int:
        return 0

    def serialized_view(self) -> "BytecodeProgram":
        """Return the program laid out exactly as it will be encoded."""
        if self.function_order is None:
            return self
        order = self.function_order
        if sorted(order) != list(range(len(self.functions))):
            raise CompileError("function layout must be a permutation")
        clone = copy.copy(self)
        clone.functions = [self.functions[index] for index in order]
        clone.function_order = None
        clone.table_salt = 0
        return clone

    def instruction_count(self) -> int:
        return sum(len(fn.code) for fn in self.functions)

    def opcode_counts(self) -> dict[int, int]:
        counts: dict[int, int] = {}
        for fn in self.functions:
            for ins in fn.code:
                if ins:
                    counts[ins[0]] = counts.get(ins[0], 0) + 1
        return counts


def identity_opcode_map() -> list[int]:
    return list(range(NUM_OPCODES))


_COMPARE_OPS = frozenset({8, 9, 10, 11, 12, 13})
_JUMP_OPS = frozenset({
    Op.JUMP, Op.JF, Op.JT, Op.JFK, Op.JTK, Op.JNIL,
    Op.LCMP_JF, Op.CSTORE_JMP,
})
_PLAIN_JUMPS = frozenset({Op.JUMP, Op.JF, Op.JT, Op.JFK, Op.JTK, Op.JNIL})


def _jump_targets(instruction: list[int]) -> tuple[int, ...]:
    op = Op(instruction[0])
    if op in _PLAIN_JUMPS:
        return (int(instruction[1]),)
    if op == Op.LCMP_JF:
        return (int(instruction[4]),)
    if op == Op.CSTORE_JMP:
        return (int(instruction[3]),)
    if op == Op.FOR_TEST:
        return (int(instruction[4]),)
    if op == Op.FOR_NEXT:
        return (int(instruction[4]), int(instruction[5]))
    if op == Op.LACCLOOP:
        return (int(instruction[10]), int(instruction[11]))
    return ()

def _jump_target(instruction: list[int]) -> int | None:
    targets = _jump_targets(instruction)
    return targets[0] if targets else None

def _write_targets(instruction: list[int], remap) -> None:
    op = Op(instruction[0])
    if op in _PLAIN_JUMPS:
        instruction[1] = remap(instruction[1])
    elif op == Op.LCMP_JF:
        instruction[4] = remap(instruction[4])
    elif op == Op.CSTORE_JMP:
        instruction[3] = remap(instruction[3])
    elif op == Op.FOR_TEST:
        instruction[4] = remap(instruction[4])
    elif op == Op.FOR_NEXT:
        instruction[4] = remap(instruction[4])
        instruction[5] = remap(instruction[5])
    elif op == Op.LACCLOOP:
        instruction[10] = remap(instruction[10])
        instruction[11] = remap(instruction[11])


def _free_interior(index: int, count: int, targets: set[int]) -> bool:
    return all(position not in targets for position in range(index + 1, index + count))

_EXPR_VALUE = {Op.CONST, Op.LOCAL, Op.GLOBAL, Op.FIELD}



def _fuse_at(code: list[list[int]], index: int, targets: set[int], skip_jf: bool = False) -> tuple[list[int], int] | None:
    """Return (fused instruction, consumed count) for a hot local pattern."""
    length = len(code)
    first = code[index][0]
    if (first == Op.LOCAL and index + 10 < length and code[index + 1][0] == Op.STORE_LOCAL
            and code[index + 2][0] == Op.LOCAL and code[index + 3][0] == Op.LOCAL
            and code[index + 4][0] == Op.CONST and code[index + 5][0] == Op.BINARY
            and code[index + 6][0] == Op.BINARY and code[index + 7][0] == Op.PICK
            and code[index + 8][0] == Op.STORE_LOCAL and code[index + 9][0] == Op.POP
            and code[index + 10][0] == Op.FOR_NEXT):
        nxt = code[index + 10]
        if (nxt[4] == index and code[index + 5][1] not in _COMPARE_OPS
                and code[index + 6][1] not in _COMPARE_OPS and code[index + 7][1] == 1
                and code[index + 9][1] == 1):
            return [Op.LACCLOOP, code[index + 2][1], code[index + 3][1], code[index + 4][1],
                    code[index + 5][1], code[index + 6][1], nxt[1], nxt[2], nxt[3],
                    code[index + 1][1], index, nxt[5]], 11
    if (first == Op.LSTORE and index + 2 < length and code[index + 1][0] == Op.LACC
            and code[index + 2][0] == Op.FOR_NEXT):
        nxt = code[index + 2]
        if nxt[4] == index:
            cur = code[index + 1]
            return [Op.LACCLOOP, cur[1], cur[2], cur[3], cur[4], cur[5], nxt[1], nxt[2], nxt[3], code[index][1], index, nxt[5]], 3
    if first == Op.LACC and index + 1 < length and code[index + 1][0] == Op.FOR_NEXT:
        nxt = code[index + 1]
        if nxt[4] == index + 1 and nxt[5] >= 1:
            cur = code[index]
            return [Op.LACCLOOP, cur[1], cur[2], cur[3], cur[4], cur[5], nxt[1], nxt[2], nxt[3], -1, index, nxt[5]], 2
    if first == Op.LOCAL and index + 8 < length and code[index + 1][0] == Op.LOCAL:
        slot = code[index][1]
        operand = code[index + 1][1]
        if code[index + 2][0] == Op.CONST and code[index + 3][0] == Op.BINARY:
            if (code[index + 4][0] == Op.BINARY
                    and code[index + 3][1] not in _COMPARE_OPS and code[index + 4][1] not in _COMPARE_OPS
                    and code[index + 5][0] == Op.PICK and code[index + 5][1] == 1
                    and code[index + 6][0] == Op.STORE_LOCAL and code[index + 6][1] == slot
                    and code[index + 7][0] == Op.POP and code[index + 7][1] == 1
                    and _free_interior(index, 8, targets)):
                return [Op.LACC, slot, operand, code[index + 2][1], code[index + 3][1], code[index + 4][1]], 8
        if code[index + 2][0] == Op.BINARY:
            if (code[index + 2][1] not in _COMPARE_OPS
                    and code[index + 3][0] == Op.PICK and code[index + 3][1] == 1
                    and code[index + 4][0] == Op.STORE_LOCAL and code[index + 4][1] == slot
                    and code[index + 5][0] == Op.POP and code[index + 5][1] == 1
                    and _free_interior(index, 6, targets)):
                return [Op.LACC2, slot, operand, code[index + 2][1]], 6
    if first == Op.LOCAL:
        slot = code[index][1]
        if index + 1 < length and code[index + 1][0] == Op.CONST:
            constant = code[index + 1][1]
            if index + 2 < length and code[index + 2][0] == Op.BINARY:
                binary = code[index + 2][1]
                if (
                    binary in _COMPARE_OPS
                    and index + 3 < length
                    and code[index + 3][0] == Op.JF
                    and not skip_jf
                    and _free_interior(index, 4, targets)
                ):
                    return [Op.LCMP_JF, slot, constant, binary, code[index + 3][1]], 4
                if _free_interior(index, 3, targets):
                    return [Op.LCBIN, slot, constant, binary], 3
            if index + 2 < length and code[index + 2][0] == Op.INDEX and _free_interior(index, 3, targets):
                return [Op.LGET, slot, constant], 3
            if _free_interior(index, 2, targets):
                return [Op.LCONST, slot, constant], 2
        if index + 1 < length and code[index + 1][0] == Op.FIELD and _free_interior(index, 2, targets):
            return [Op.LGET, slot, code[index + 1][1]], 2
        if index + 1 < length and code[index + 1][0] == Op.STORE_LOCAL and _free_interior(index, 2, targets):
            return [Op.LSTORE, slot, code[index + 1][1]], 2
            if index + 1 < length and code[index + 1][0] == Op.STORE_LOCAL:
                operand = code[index + 1][1]
                if (
                    index + 2 < length
                    and code[index + 2][0] == Op.BINARY
                    and code[index + 2][1] not in _COMPARE_OPS
                    and _free_interior(index, 3, targets)
                ):
                    return [Op.LACC2, slot, operand, code[index + 2][1]], 3
                if (
                    index + 2 < length
                    and code[index + 2][0] == Op.CONST
                    and index + 3 < length
                    and code[index + 3][0] == Op.BINARY
                    and code[index + 3][1] not in _COMPARE_OPS
                    and _free_interior(index, 4, targets)
                ):
                    return [Op.LACC, slot, operand, code[index + 2][1], code[index + 3][1]], 4
                if (
                    index + 2 < length
                    and code[index + 2][0] == Op.STORE_LOCAL
                    and index + 3 < length
                    and code[index + 3][0] == Op.BINARY
                    and code[index + 3][1] not in _COMPARE_OPS
                    and _free_interior(index, 4, targets)
                ):
                    return [Op.LACC, slot, operand, code[index + 2][1], code[index + 3][1]], 4
        if (
            index + 2 < length
            and code[index + 1][0] == Op.LOCAL
            and code[index + 2][0] == Op.BINARY
            and _free_interior(index, 3, targets)
        ):
            return [Op.LLBIN, slot, code[index + 1][1], code[index + 2][1]], 3
        if index + 7 < length and code[index + 1][0] == Op.LOCAL and code[index + 2][0] == Op.CONST:
            if (code[index + 4][0] == Op.BINARY and code[index + 4][1] not in _COMPARE_OPS
                    and code[index + 5][0] == Op.BINARY and code[index + 5][1] not in _COMPARE_OPS
                    and code[index + 6][0] == Op.PICK and code[index + 6][1] == 1
                    and code[index + 7][0] == Op.STORE_LOCAL and code[index + 7][1] == slot
                    and code[index + 8][0] == Op.POP and code[index + 8][1] == 1
                    and _free_interior(index, 9, targets)):
                return [Op.LACC, slot, code[index + 1][1], code[index + 2][1], code[index + 4][1], code[index + 5][1]], 9
        if index + 5 < length and code[index + 1][0] == Op.LOCAL and code[index + 2][0] == Op.BINARY:
            if (code[index + 2][1] not in _COMPARE_OPS and code[index + 3][0] == Op.PICK
                    and code[index + 3][1] == 1
                    and code[index + 4][0] == Op.STORE_LOCAL and code[index + 4][1] == slot
                    and code[index + 5][0] == Op.POP and code[index + 5][1] == 1
                    and _free_interior(index, 6, targets)):
                return [Op.LACC2, slot, code[index + 1][1], code[index + 2][1]], 6
    if first == Op.LOCAL and False: pass
    elif first == Op.LOCAL and index + 1 < length and code[index + 1][0] in _EXPR_VALUE:
        slot = code[index][1]
        value = code[index + 1]
        if index + 2 < length and code[index + 2][0] == Op.BINARY:
            binary = code[index + 2][1]
            if binary in _COMPARE_OPS and index + 3 < length and code[index + 3][0] == Op.JF:
                if value[0] == Op.CONST and not skip_jf and _free_interior(index, 4, targets):
                    return [Op.LOCMP_JF, slot, value[1], binary, code[index + 3][1]], 4
                if value[0] == Op.LOCAL and not skip_jf and _free_interior(index, 4, targets):
                    return [Op.L2CMP_JF, slot, value[1], binary, code[index + 3][1]], 4
            if binary not in _COMPARE_OPS and _free_interior(index, 3, targets):
                if value[0] == Op.CONST:
                    return [Op.LCBIN, slot, value[1], binary], 3
                if value[0] == Op.LOCAL:
                    return [Op.LLBIN, slot, value[1], binary], 3
                if value[0] == Op.GLOBAL:
                    return [Op.LGBIN, slot, value[1], binary], 3
                if value[0] == Op.FIELD and _free_interior(index, 3, targets):
                    return [Op.LGETBIN, slot, value[1], binary], 3
            if index + 7 < length and value[0] == Op.LOCAL and code[index + 2][0] == Op.CONST:
                if (code[index + 3][0] == Op.BINARY and code[index + 3][1] not in _COMPARE_OPS
                        and code[index + 4][0] == Op.BINARY and code[index + 4][1] not in _COMPARE_OPS
                        and code[index + 5][0] == Op.PICK and code[index + 5][1] == 1
                        and code[index + 6][0] == Op.STORE_LOCAL and code[index + 6][1] == slot
                        and code[index + 7][0] == Op.POP and code[index + 7][1] == 1
                        and _free_interior(index, 8, targets)):
                    return [Op.LACC, slot, value[1], code[index + 2][1], code[index + 3][1], code[index + 4][1]], 8
            if index + 5 < length and value[0] == Op.LOCAL and code[index + 2][0] == Op.BINARY:
                if (code[index + 2][1] not in _COMPARE_OPS and code[index + 3][0] == Op.PICK and code[index + 3][1] == 1
                        and code[index + 4][0] == Op.STORE_LOCAL and code[index + 4][1] == slot
                        and code[index + 5][0] == Op.POP and code[index + 5][1] == 1
                        and _free_interior(index, 6, targets)):
                    return [Op.LACC2, slot, value[1], code[index + 2][1]], 6
            if index + 7 < length and value[0] == Op.LOCAL and code[index + 2][0] == Op.CONST:
                if (code[index + 3][0] == Op.BINARY and code[index + 3][1] not in _COMPARE_OPS
                        and code[index + 4][0] == Op.BINARY and code[index + 4][1] not in _COMPARE_OPS
                        and code[index + 5][0] == Op.PICK and code[index + 5][1] == 1
                        and code[index + 6][0] == Op.STORE_LOCAL and code[index + 6][1] == slot
                        and code[index + 7][0] == Op.POP and code[index + 7][1] == 1
                        and _free_interior(index, 8, targets)):
                    return [Op.LACC, slot, value[1], code[index + 2][1], code[index + 3][1], code[index + 4][1]], 8
            if index + 5 < length and value[0] == Op.LOCAL and code[index + 2][0] == Op.BINARY:
                if (code[index + 2][1] not in _COMPARE_OPS and code[index + 3][0] == Op.PICK and code[index + 3][1] == 1
                        and code[index + 4][0] == Op.STORE_LOCAL and code[index + 4][1] == slot
                        and code[index + 5][0] == Op.POP and code[index + 5][1] == 1
                        and _free_interior(index, 6, targets)):
                    return [Op.LACC2, slot, value[1], code[index + 2][1]], 6
            if index + 2 < length and code[index + 2][0] == Op.STORE_LOCAL:
                operand = code[index + 2][1]
                if value[0] == Op.CONST:
                    return [Op.CSTORE, value[1], slot], 2
                if value[0] == Op.LOCAL:
                    if index + 3 < length and code[index + 3][0] == Op.BINARY:
                        inner = code[index + 3][1]
                        if inner not in _COMPARE_OPS and _free_interior(index, 4, targets):
                            return [Op.LACC2, operand, slot, inner], 4
                    if _free_interior(index, 3, targets):
                        return [Op.LSTORE, slot, operand], 3
    elif first == Op.CONST and index + 1 < length and code[index + 1][0] == Op.STORE_LOCAL:
        constant = code[index][1]
        slot = code[index + 1][1]
        if (
            index + 2 < length
            and code[index + 2][0] == Op.JUMP
            and _free_interior(index, 3, targets)
        ):
            return [Op.CSTORE_JMP, constant, slot, code[index + 2][1]], 3
        if (
            index + 2 < length
            and code[index + 2][0] == Op.BINARY
            and code[index + 2][1] not in _COMPARE_OPS
            and _free_interior(index, 3, targets)
        ):
            return [Op.LACONST, slot, constant, code[index + 2][1]], 3
        if _free_interior(index, 2, targets):
            return [Op.CSTORE, constant, slot], 2
    return None


def _apply_superinstructions(fn: BytecodeFunction, skip_jf: bool = False) -> int:
    """Fuse frequent adjacent instructions and remap every jump target.

    No interior instruction is ever fused when it is a jump target, so a branch
    can never enter the middle of a fused operation.
    """
    code = fn.code
    if len(code) < 2:
        return 0
    targets: set[int] = set()
    for instruction in code:
        for target in _jump_targets(instruction):
            targets.add(target)
    out: list[list[int]] = []
    old_to_new = [0] * (len(code) + 1)
    index = 0
    while index < len(code):
        fused = _fuse_at(code, index, targets, skip_jf)
        if fused is None:
            old_to_new[index] = len(out)
            out.append(list(code[index]))
            index += 1
            continue
        instruction, consumed = fused
        old_to_new[index] = len(out)
        for offset in range(1, consumed):
            old_to_new[index + offset] = len(out)
        out.append(list(instruction))
        index += consumed
    old_to_new[len(code)] = len(out)
    for instruction in out:
        _write_targets(instruction, lambda target: old_to_new[target])
    reduction = len(code) - len(out)
    fn.code = out
    return reduction



class _Lowerer:
    def __init__(self, program: IRProgram, opcode_map: list[int] | None) -> None:
        self.program = program
        self.functions = program.walk()
        self.function_index = {id(fn): index for index, fn in enumerate(self.functions)}
        self.opcode_map = list(opcode_map) if opcode_map is not None else identity_opcode_map()
        self.superinstructions = 0
        if len(self.opcode_map) != NUM_OPCODES:
            raise CompileError("opcode map must cover every opcode")
        if sorted(self.opcode_map) != list(range(NUM_OPCODES)):
            raise CompileError("opcode map must be a permutation of the canonical opcode range")

    def lower(self) -> BytecodeProgram:
        lowered = [self.lower_function(fn) for fn in self.functions]
        return BytecodeProgram(
            functions=lowered,
            opcode_map=self.opcode_map,
            filename=self.program.filename,
            mode=self.program.mode,
            superinstructions=self.superinstructions,
        )

    def lower_function(self, fn: IRFunction) -> BytecodeFunction:
        labels: dict[str, int] = {}
        position = 0
        for ins in fn.instructions:
            if ins.op == "label":
                labels[ins.args[0]] = position
            else:
                position += 1
        out = BytecodeFunction(
            name=fn.name,
            params=fn.params,
            vararg=fn.vararg,
            num_locals=fn.num_locals,
            max_stack=max(fn.max_stack, fn.num_locals, 1),
            upvalues=list(fn.upvalues),
            is_main=fn.is_main,
        )
        for ins in fn.instructions:
            encoded = self.lower_instruction(ins, out, labels)
            if encoded is not None:
                out.code.append(encoded)
        self.superinstructions += _apply_superinstructions(out)
        return out

    def lower_instruction(self, ins: Any, fn: BytecodeFunction, labels: dict[str, int]) -> list[int] | None:
        op = ins.op
        args = ins.args
        if op == "label":
            return None
        if op == "nop":
            return [int(Op.NOP)]
        if op == "push_nil":
            return [int(Op.NIL)]
        if op == "push_bool":
            return [int(Op.TRUE if args[0] else Op.FALSE)]
        if op == "push_const":
            value = args[0]
            if value is None:
                return [int(Op.NIL)]
            if isinstance(value, bool):
                return [int(Op.TRUE if value else Op.FALSE)]
            return [int(Op.CONST), fn.add_constant(value)]
        if op == "pop":
            return [int(Op.POP), int(args[0])]
        if op == "dup":
            return [int(Op.DUP)]
        if op == "pick":
            return [int(Op.PICK), int(args[0])]
        if op == "load_local":
            return [int(Op.LOCAL), int(args[0])]
        if op == "store_local":
            return [int(Op.STORE_LOCAL), int(args[0])]
        if op == "load_cell":
            return [int(Op.CELL), int(args[0])]
        if op == "store_cell":
            return [int(Op.STORE_CELL), int(args[0])]
        if op == "box_local":
            return [int(Op.BOX), int(args[0])]
        if op == "load_upval":
            return [int(Op.UPVAL), int(args[0])]
        if op == "store_upval":
            return [int(Op.STORE_UPVAL), int(args[0])]
        if op == "load_global":
            return [int(Op.GLOBAL), fn.add_constant(str(args[0]))]
        if op == "store_global":
            return [int(Op.STORE_GLOBAL), fn.add_constant(str(args[0]))]
        if op == "get_index":
            return [int(Op.INDEX)]
        if op == "set_index":
            return [int(Op.SET_INDEX)]
        if op == "get_field":
            return [int(Op.FIELD), fn.add_constant(args[0])]
        if op == "set_field":
            return [int(Op.SET_FIELD), fn.add_constant(args[0])]
        if op == "self":
            return [int(Op.SELF), fn.add_constant(args[0])]
        if op == "new_table":
            return [int(Op.NEW_TABLE)]
        if op == "tappend":
            slot, base, start, count = args
            return [int(Op.TAPPEND), int(slot), int(base), int(start), int(count)]
        if op == "binary":
            name = args[0]
            if name not in BINARY_OPS:
                raise CompileError(f"unsupported binary operator {name!r}")
            return [int(Op.BINARY), BINARY_OPS[name]]
        if op == "unary":
            name = args[0]
            if name not in UNARY_OPS:
                raise CompileError(f"unsupported unary operator {name!r}")
            return [int(Op.UNARY), UNARY_OPS[name]]
        if op == "concat":
            return [int(Op.CONCAT), int(args[0])]
        if op == "for_test":
            return [int(Op.FOR_TEST), int(args[0]), int(args[1]), int(args[2]), self._label(args[3], labels)]
        if op == "for_next":
            return [int(Op.FOR_NEXT), int(args[0]), int(args[1]), int(args[2]), self._label(args[3], labels), self._label(args[4], labels)]
        if op == "jump":
            return [int(Op.JUMP), self._label(args[0], labels)]
        if op == "jump_if_false":
            return [int(Op.JF), self._label(args[0], labels)]
        if op == "jump_if_true":
            return [int(Op.JT), self._label(args[0], labels)]
        if op == "jump_if_false_keep":
            return [int(Op.JFK), self._label(args[0], labels)]
        if op == "jump_if_true_keep":
            return [int(Op.JTK), self._label(args[0], labels)]
        if op == "jump_if_nil":
            return [int(Op.JNIL), self._label(args[0], labels)]
        if op == "call":
            return [int(Op.CALL), int(args[0]), int(args[1]), int(args[2])]
        if op == "return":
            return [int(Op.RETURN), int(args[0]), int(args[1])]
        if op == "vararg":
            return [int(Op.VARARG), int(args[0])]
        if op == "closure":
            nested = args[0]
            if id(nested) not in self.function_index:
                raise CompileError("internal compiler error: closure target was not collected")
            return [int(Op.CLOSURE), self.function_index[id(nested)]]
        if op == "iter":
            return [int(Op.ITER)]
            if op == "for_test":
                return [int(Op.FOR_TEST), int(args[0]), int(args[1]), int(args[2]), self._label(args[3], labels)]
            if op == "for_next":
                return [int(Op.FOR_NEXT), int(args[0]), int(args[1]), int(args[2]), self._label(args[3], labels), self._label(args[4], labels)]
        if op == "check_step":
            return [int(Op.CHECK_STEP), int(args[0])]
        raise CompileError(f"internal compiler error: cannot lower IR op {op!r}")

    @staticmethod
    def _label(name: str, labels: dict[str, int]) -> int:
        if name not in labels:
            raise CompileError(f"internal compiler error: unresolved label {name!r}")
        return labels[name]


def lower_program(program: IRProgram, opcode_map: list[int] | None = None) -> BytecodeProgram:
    return _Lowerer(program, opcode_map).lower()


def format_bytecode(program: BytecodeProgram, show_constants: bool = True) -> str:
    lines: list[str] = []
    lines.append(f"; bytecode for {program.filename} ({program.mode})")
    for index, fn in enumerate(program.functions):
        flags = " main" if fn.is_main else ""
        lines.append("")
        lines.append(
            f"proto {index} {fn.name} params={fn.params} locals={fn.num_locals} "
            f"stack={fn.max_stack} vararg={int(fn.vararg)}{flags}"
        )
        if fn.upvalues:
            ups = ", ".join(
                f"{u.name}<-" + (f"L{u.from_parent_local}" if u.from_parent_local is not None else f"U{u.from_parent_upvalue}")
                for u in fn.upvalues
            )
            lines.append(f"  upvalues: {ups}")
        if show_constants and fn.constants:
            rendered = ", ".join(f"{i}:{render_constant(v)}" for i, v in enumerate(fn.constants))
            lines.append(f"  constants: {rendered}")
        for pc, instruction in enumerate(fn.code):
            op = Op(instruction[0])
            name, argc = OP_SPECS[op]
            operands = instruction[1:1 + argc]
            text = name
            if operands:
                text += " " + ", ".join(str(value) for value in operands)
            if op in {Op.JUMP, Op.JF, Op.JT, Op.JFK, Op.JTK, Op.JNIL} and operands:
                text += f"  ; -> {operands[0]}"
            elif op == Op.LCMP_JF and operands:
                text += f"  ; -> {operands[3]}"
            elif op == Op.CSTORE_JMP and operands:
                text += f"  ; -> {operands[2]}"
            lines.append(f"  {pc:04d}  {text}")
    return "\n".join(lines)


def render_constant(value: Any) -> str:
    if isinstance(value, bytes):
        try:
            return repr(value.decode("utf-8"))
        except UnicodeDecodeError:
            return repr(value)
    return repr(value)
