"""Decode Mjolnir payloads back into inspectable bytecode."""

from __future__ import annotations

import struct
from typing import Any

from ..compilers.bytecode import (
    NUM_OPCODES,
 CONSTANT_OPERANDS,
    OP_SPECS,
    BytecodeFunction,
    BytecodeProgram,
    Op,
)
from ..security.crypto import crc32, rc4
from ..core.errors import DeserializeError
from ..core.resolver import UpvalueDesc
from ..core.version import BYTECODE_VERSION, PAYLOAD_MAGIC, payload_magic


class _Reader:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.chain = 0
        self.pos = 1

    def eof(self) -> bool:
        return self.pos > len(self.data)

    def u8(self) -> int:
        if self.pos > len(self.data):
            raise DeserializeError("truncated payload")
        value = self.data[self.pos - 1]
        self.pos += 1
        return value

    def varint(self) -> int:
        value = 0
        shift = 0
        while True:
            byte = self.u8()
            value |= (byte & 0x7F) << shift
            if byte < 0x80:
                return value
            shift += 7
            if shift > 70:
                raise DeserializeError("varint is too large")

    def signed(self) -> int:
        value = self.varint()
        if value & 1:
            return -((value + 1) >> 1)
        return value >> 1

    def peek_varint(self) -> int:
        value = 0
        shift = 0
        pos = self.pos
        while True:
            byte = self.data[pos]
            value |= (byte & 0x7F) << shift
            pos += 1
            if byte < 0x80:
                return value
            shift += 7


    def signed_chained(self) -> int:
        value = 0
        shift = 0
        while True:
            raw = self.u8()
            byte = raw ^ self.chain
            self.chain = raw
            value |= (byte & 0x7F) << shift
            if byte < 0x80:
                break
            shift += 7
            if shift > 70:
                raise DeserializeError("varint is too large")
        if value & 1:
            return -((value + 1) >> 1)
        return value >> 1

    def string(self) -> bytes:
        length = self.varint()
        end = self.pos + length
        if end > len(self.data) + 1:
            raise DeserializeError("truncated string")
        value = self.data[self.pos - 1:end - 1]
        self.pos = end
        return value


def _decode_constant(reader: _Reader) -> Any:
    tag = reader.varint()
    if tag == 1:
        text = reader.string().decode("ascii")
        try:
            if any(ch in text for ch in ".eE"):
                return float(text)
            return int(text)
        except ValueError as exc:
            raise DeserializeError(f"bad numeric constant {text!r}") from exc
    if tag == 2:
        return reader.string()
    if tag == 3:
        return float("inf")
    if tag == 4:
        return float("-inf")
    if tag == 5:
        return float("nan")
    if tag == 6:
        return bool(reader.u8())
    raise DeserializeError(f"unknown constant tag {tag}")


def decode_body(body: bytes) -> tuple[list[BytecodeFunction], list[int], int, list[int] | None]:
    reader = _Reader(body)
    reader.varint()  # encode_body prefixes a VM seal; the runtime validates it.
    version = reader.varint()
    if version != BYTECODE_VERSION:
        raise DeserializeError(f"unsupported bytecode version {version}")
    nops = reader.varint()
    if nops != NUM_OPCODES:
        raise DeserializeError(f"opcode table has {nops} entries, expected {NUM_OPCODES}")
    encoded_ops = [reader.u8() for _ in range(nops)]
    if len(set(encoded_ops)) != NUM_OPCODES:
        raise DeserializeError("opcode table is not a permutation")
    inverse = {encoded: canonical for canonical, encoded in enumerate(encoded_ops)}
    opcode_map = list(encoded_ops)
    split = reader.varint()
    opcode_map2: list[int] | None = None
    inverse2: dict[int, int] = {}
    if split == 1:
        encoded_ops2 = [reader.u8() for _ in range(nops)]
        if sorted(encoded_ops2) != list(range(NUM_OPCODES, NUM_OPCODES * 2)):
            raise DeserializeError("second opcode table is not a super-set permutation")
        inverse2 = {encoded: canonical for canonical, encoded in enumerate(encoded_ops2)}
        opcode_map2 = encoded_ops2
    elif split != 0:
        raise DeserializeError(f"bad opcode split flag {split}")
    operand_mask = reader.varint()
    salt = reader.varint()
    nfuncs = reader.varint()
    raw_entry = reader.varint()
    entry = raw_entry - salt
    if nfuncs < 1 or not 1 <= entry <= nfuncs:
        raise DeserializeError("bad entry function")
    order = list(range(nfuncs))
    staged: list[BytecodeFunction] = []
    for index in range(nfuncs):
        name = reader.string().decode("utf-8", errors="replace")
        params = reader.varint()
        vararg = bool(reader.varint())
        num_locals = reader.varint()
        max_stack = reader.varint()
        nup = reader.varint()
        upvalues: list[UpvalueDesc] = []
        for _ in range(nup):
            kind = reader.varint()
            slot = reader.varint()
            if kind == 0:
                upvalues.append(UpvalueDesc("", from_parent_local=slot))
            elif kind == 1:
                upvalues.append(UpvalueDesc("", from_parent_upvalue=slot))
            else:
                raise DeserializeError(f"bad upvalue kind {kind}")
        nconst = reader.varint()
        constants = [_decode_constant(reader) for _ in range(nconst)]
        ncode = reader.varint()
        code: list[list[int]] = []
        for _ in range(ncode):
            encoded = reader.u8()
            reader.chain = encoded
            canonical = inverse.get(encoded)
            if canonical is None:
                canonical = inverse2.get(encoded)
            if canonical is None:
                raise DeserializeError(f"unknown encoded opcode {encoded}")
            try:
                op = Op(canonical)
            except ValueError as exc:
                raise DeserializeError(f"unknown canonical opcode {canonical}") from exc
            argc = OP_SPECS[op][1]
            instruction = [canonical]
            for arg_index in range(argc):
                value = reader.signed_chained() - operand_mask
                if op is Op.CLOSURE and arg_index == 0:
                    if not 0 <= value < nfuncs:
                        raise DeserializeError("closure target is outside the layout")
                    value = value
                elif arg_index in CONSTANT_OPERANDS.get(op, ()):
                    value -= salt
                instruction.append(value)
            code.append(instruction)
        staged.append(
            BytecodeFunction(
                name=name,
                params=params,
                vararg=vararg,
                num_locals=num_locals,
                max_stack=max_stack,
                upvalues=upvalues,
                code=code,
                constants=[None] * salt + constants,
                is_main=index == entry - 1,
            )
        )
    return staged, opcode_map, operand_mask, opcode_map2


def deserialize_plain(data: bytes, token: int = 0) -> BytecodeProgram:
    if len(data) < 8 or data[:4] != payload_magic(token):
        raise DeserializeError("bad payload magic")
    checksum = struct.unpack_from("<I", data, 4)[0]
    body = data[8:]
    if crc32(body) != checksum:
        raise DeserializeError("payload checksum mismatch")
    functions, opcode_map, operand_mask, opcode_map2 = decode_body(body)
    return BytecodeProgram(
        functions=functions,
        opcode_map=opcode_map,
        operand_mask=operand_mask,
        opcode_map2=opcode_map2,
    )


def deserialize_program(data: bytes, key: bytes, token: int = 0) -> BytecodeProgram:
    if not key:
        raise DeserializeError("decryption key must not be empty")
    return deserialize_plain(rc4(data, key), token)
