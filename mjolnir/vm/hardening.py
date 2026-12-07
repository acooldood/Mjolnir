"""Per-build VM hardening: hidden function layout and table-salt constants.

These tweaks change only the on-disk representation. The interpreter still
executes the same instruction stream with the same register and stack shape,
so they add no work to the VM hot path.
"""

from __future__ import annotations

import copy
import random

from ..compilers.bytecode import CONSTANT_OPERANDS, NUM_OPCODES, BytecodeFunction, BytecodeProgram, Op


_REGISTER_OPERANDS = {
    Op.LOCAL: (0,), Op.STORE_LOCAL: (0,), Op.CELL: (0,), Op.STORE_CELL: (0,),
    Op.BOX: (0,), Op.TAPPEND: (0,), Op.CHECK_STEP: (0,), Op.CSTORE_JMP: (1,),
    Op.CSTORE: (1,), Op.FOR_TEST: (0, 1, 2), Op.FOR_NEXT: (0, 1, 2),
    Op.LCMP_JF: (0,), Op.LCBIN: (0,), Op.LLBIN: (0, 1),
    Op.LSTORE: (0,), Op.LGET: (0,), Op.LCONST: (0,), Op.LACC: (0, 1),
    Op.LACC2: (0, 1), Op.LACONST: (0,), Op.LOCMP_JF: (0,), Op.L2CMP_JF: (0, 1),
    Op.LGBIN: (0,), Op.LGETBIN: (0,), Op.LACCLOOP: (0, 1, 5, 6, 7, 8),
}


def attach_program_secrets(program: BytecodeProgram, rng: random.Random) -> None:
    count = len(program.functions)
    order = list(range(count))
    rng.shuffle(order)
    program.function_order = order
    program.table_salt = rng.randrange(1, 0x1000)
    shuffle_constants(program, rng)
    plan_opcode_lanes(program, rng)


def shuffle_registers(program: BytecodeProgram, rng: random.Random) -> None:
    mappings: list[dict[int, int]] = []
    for fn in program.functions:
        mappings.append(_register_mapping(fn, rng))
    for fn, mapping in zip(program.functions, mappings):
        _apply_registers(fn, mapping)
    parent_of: dict[int, int] = {}
    for parent_index, fn in enumerate(program.functions):
        for ins in fn.code:
            if ins and ins[0] == int(Op.CLOSURE):
                parent_of[int(ins[1])] = parent_index
    for child_index, parent_index in parent_of.items():
        if child_index >= len(program.functions):
            continue
        mapping = mappings[parent_index]
        for desc in program.functions[child_index].upvalues:
            if desc.from_parent_local is not None:
                desc.from_parent_local = mapping.get(desc.from_parent_local, desc.from_parent_local)


def _register_mapping(fn: BytecodeFunction, rng: random.Random) -> dict[int, int]:
    params = max(0, min(fn.params, fn.num_locals))
    free = list(range(params, fn.num_locals))
    if len(free) > 1:
        rng.shuffle(free)
    mapping = {slot: slot for slot in range(params)}
    for new_slot, old_slot in enumerate(free, start=params):
        mapping[old_slot] = new_slot
    return mapping


def _apply_registers(fn: BytecodeFunction, mapping: dict[int, int]) -> None:
    for ins in fn.code:
        try:
            op = Op(ins[0])
        except ValueError:
            continue
        for arg_index in _REGISTER_OPERANDS.get(op, ()):
            position = arg_index + 1
            if position < len(ins):
                slot = ins[position]
                if slot in mapping:
                    ins[position] = mapping[slot]

def shuffle_constants(program: BytecodeProgram, rng: random.Random) -> None:
    for fn in program.functions:
        count = len(fn.constants)
        if count < 2:
            continue
        order = list(range(count))
        rng.shuffle(order)
        inverse = [0] * count
        for new_index, old_index in enumerate(order):
            inverse[old_index] = new_index
        fn.constants = [fn.constants[index] for index in order]
        fn._constant_index = {}
        for ins in fn.code:
            try:
                op = Op(ins[0])
            except ValueError:
                continue
            for arg_index in CONSTANT_OPERANDS.get(op, ()):
                position = arg_index + 1
                if position < len(ins):
                    value = ins[position]
                    if 0 <= value < count:
                        ins[position] = inverse[value]


def plan_opcode_lanes(program: BytecodeProgram, rng: random.Random) -> None:
    second = list(range(NUM_OPCODES, NUM_OPCODES * 2))
    rng.shuffle(second)
    program.opcode_map2 = second
    for fn in program.functions:
        if len(fn.code) < 8:
            fn.lanes = [0] * len(fn.code)
            continue
        ratio = 0.3 + rng.random() * 0.4
        lanes = [1 if rng.random() < ratio else 0 for _ in fn.code]
        if not any(lanes):
            lanes[rng.randrange(len(lanes))] = 1
        if all(lanes):
            lanes[rng.randrange(len(lanes))] = 0
        fn.lanes = lanes


def canonical_copy(program: BytecodeProgram) -> BytecodeProgram:
    """Return a copy that serializes to the plain, unshuffled layout."""
    clone = copy.copy(program)
    clone.functions = [copy.copy(fn) for fn in program.functions]
    for fn in clone.functions:
        fn._constant_index = {}
    clone.function_order = None
    clone.table_salt = 0
    clone.opcode_map2 = None
    for fn in clone.functions:
        fn.lanes = []
    return clone


def vm_header_values(program: BytecodeProgram) -> tuple[int, int]:
    """Return (table_salt, serialized_entry) for the emitter/runtime."""
    return program.table_salt, program.serialized_entry()
