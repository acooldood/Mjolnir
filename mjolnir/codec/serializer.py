"""Custom binary serializer with encryption, checksums and shuffled opcodes."""

from __future__ import annotations

import math
import struct
from typing import Any

from ..compilers.bytecode import (
    CONSTANT_OPERANDS,
    NUM_OPCODES,
    OP_SPECS,
    BytecodeFunction,
    BytecodeProgram,
    Op,
    lower_program,
)
from ..security.crypto import crc32, rc4
from ..core.errors import SerializeError
from ..compilers.ir import IRProgram
from ..core.version import BYTECODE_VERSION, PAYLOAD_MAGIC, payload_magic


def encode_varint(value: int) -> bytes:
    if value < 0:
        raise SerializeError("varint cannot encode a negative value")
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def encode_signed(value: int) -> bytes:
    if value >= 0:
        return encode_varint(value << 1)
    return encode_varint((-value << 1) - 1)


def encode_string(value: bytes) -> bytes:
    return encode_varint(len(value)) + value


def encode_number_value(value: int | float) -> bytes:
    if isinstance(value, float):
        if math.isnan(value):
            return encode_varint(5)
        if math.isinf(value):
            return encode_varint(3 if value > 0 else 4)
        text = repr(value)
    else:
        text = str(value)
    return encode_varint(1) + encode_string(text.encode("ascii"))


def encode_constant(value: Any) -> bytes:
    if isinstance(value, bool):
        # Booleans are normally separate opcodes; keep the serializer complete.
        return encode_varint(6) + bytes([1 if value else 0])
    if isinstance(value, (int, float)):
        return encode_number_value(value)
    if isinstance(value, str):
        return encode_varint(2) + encode_string(value.encode("utf-8"))
    if isinstance(value, bytes):
        return encode_varint(2) + encode_string(value)
    raise SerializeError(f"unsupported constant type: {type(value).__name__}")


def encode_function(
    fn: BytecodeFunction,
    opcode_map: list[int],
    operand_mask: int = 0,
    function_order: list[int] | None = None,
    constant_salt: int = 0,
    code_out: bytearray | None = None,
 opcode_map2: list[int] | None = None,
 lanes: list[int] | None = None,
) -> bytes:
    out = bytearray()
    out += encode_string(fn.name.encode("utf-8"))
    out += encode_varint(fn.params)
    out += encode_varint(1 if fn.vararg else 0)
    out += encode_varint(fn.num_locals)
    out += encode_varint(fn.max_stack)
    out += encode_varint(len(fn.upvalues))
    for upvalue in fn.upvalues:
        if upvalue.from_parent_local is not None:
            out += encode_varint(0)
            out += encode_varint(upvalue.from_parent_local)
        elif upvalue.from_parent_upvalue is not None:
            out += encode_varint(1)
            out += encode_varint(upvalue.from_parent_upvalue)
        else:
            raise SerializeError(f"invalid upvalue descriptor for {upvalue.name!r}")
    out += encode_varint(len(fn.constants))
    for constant in fn.constants:
        out += encode_constant(constant)
    out += encode_varint(len(fn.code))
    for pc, instruction in enumerate(fn.code):
        op = Op(instruction[0])
        spec = OP_SPECS[op]
        lane = 1 if lanes is not None and pc < len(lanes) and lanes[pc] else 0
        table = opcode_map2 if lane and opcode_map2 is not None else opcode_map
        encoded = bytearray()
        encoded.append(table[int(op)] & 0xFF)
        chain = encoded[0]
        operands = instruction[1:1 + spec[1]]
        if len(operands) != spec[1]:
            raise SerializeError(f"instruction {op.name} has an invalid operand count")
        operand_bytes = bytearray()
        for index, operand in enumerate(operands):
            value = int(operand)
            if op is Op.CLOSURE and index == 0 and function_order is not None:
                if value < 0 or value >= len(function_order):
                    raise SerializeError("closure target is outside the function layout")
                value = function_order.index(value)
            elif index in CONSTANT_OPERANDS.get(op, ()):
                if value < 0 or value >= len(fn.constants):
                    raise SerializeError("constant operand is outside the table")
                value += constant_salt
            operand_bytes += encode_signed(value + operand_mask)
        for raw in operand_bytes:
            chained = raw ^ chain
            encoded.append(chained)
            chain = chained
        out += encoded
        if code_out is not None:
            code_out += encoded
    return bytes(out)


def _vm_seal(data: bytes) -> int:
    h = 0
    for value in data:
        h = (h * 33 + value) % 4294967296
    return h


def encode_body(program: BytecodeProgram) -> bytes:
    if len(program.opcode_map) != NUM_OPCODES:
        raise SerializeError("opcode map has the wrong size")
    if sorted(program.opcode_map) != list(range(NUM_OPCODES)):
        raise SerializeError("opcode map must be a permutation")
    out = bytearray()
    code_bytes = bytearray()
    out += encode_varint(BYTECODE_VERSION)
    out += encode_varint(NUM_OPCODES)
    out += bytes(program.opcode_map)
    if program.opcode_map2 is not None:
        if len(program.opcode_map2) != NUM_OPCODES:
            raise SerializeError("second opcode map has the wrong size")
        if sorted(program.opcode_map2) != list(range(NUM_OPCODES, NUM_OPCODES * 2)):
            raise SerializeError("second opcode map must cover the super-set range")
        out += encode_varint(1)
        out += bytes(program.opcode_map2)
    else:
        out += encode_varint(0)
    if program.operand_mask < 0 or program.operand_mask > 0x7FFFFFFF:
        raise SerializeError("operand mask is out of range")
    out += encode_varint(program.operand_mask)
    out += encode_varint(program.table_salt & 0x3FFFFFFF)
    order = program.function_order
    if order is None:
        order = list(range(len(program.functions)))
    elif sorted(order) != list(range(len(program.functions))):
        raise SerializeError("function layout must be a permutation")
    entry = program.entry
    if program.function_order is not None:
        entry = program.function_order.index(entry)
    entry += program.table_salt
    out += encode_varint(len(program.functions))
    out += encode_varint(entry + 1)
    for old_index in order:
        out += encode_function(
            program.functions[old_index],
            program.opcode_map,
            program.operand_mask,
            order,
            program.table_salt & 0x3FFFFFFF,
            code_out=code_bytes,
 opcode_map2=program.opcode_map2,
 lanes=getattr(program.functions[old_index], "lanes", None),
        )
    seal = (_vm_seal(code_bytes) + 2654435769) % 4294967296
    return encode_varint(seal) + bytes(out)


def serialize_plain(program: BytecodeProgram, token: int = 0) -> bytes:
    body = encode_body(program)
    checksum = crc32(body)
    return payload_magic(token) + struct.pack("<I", checksum) + body


def serialize_program(program: BytecodeProgram, key: bytes, token: int = 0) -> bytes:
    if not key:
        raise SerializeError("encryption key must not be empty")
    return rc4(serialize_plain(program, token), key)


def serialize_ir(program: IRProgram, key: bytes, opcode_map: list[int] | None = None) -> bytes:
    return serialize_program(lower_program(program, opcode_map), key)


def payload_summary(program: BytecodeProgram) -> dict[str, int]:
    functions = len(program.functions)
    instructions = sum(len(fn.code) for fn in program.functions)
    constants = sum(len(fn.constants) for fn in program.functions)
    return {
        "functions": functions,
        "instructions": instructions,
        "constants": constants,
        "superinstructions": getattr(program, "superinstructions", 0),
    }
