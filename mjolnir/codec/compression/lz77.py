"""Compact LZSS/LZ77 codec with a Lua-compatible token format."""

from __future__ import annotations

MAGIC = b"MJLZ"
MIN_MATCH = 3
MAX_MATCH = 18
WINDOW = 4095
CHAIN_LIMIT = 12


def _varint(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _read_varint(data: bytes, offset: int) -> tuple[int, int]:
    value = 0
    shift = 0
    while True:
        if offset >= len(data):
            raise ValueError("truncated lz77 header")
        byte = data[offset]
        offset += 1
        value |= (byte & 0x7F) << shift
        if byte < 0x80:
            return value, offset
        shift += 7
        if shift > 63:
            raise ValueError("lz77 length varint is too large")


def compress(data: bytes) -> bytes:
    if not data:
        return MAGIC + _varint(0)
    size = len(data)
    heads: dict[int, list[int]] = {}
    tokens: list[tuple[int, int]] = []
    index = 0
    limit_window = WINDOW
    while index < size:
        best_length = 0
        best_offset = 0
        if index + MIN_MATCH <= size:
            key0 = (data[index] << 16) | (data[index + 1] << 8) | data[index + 2]
            candidates = heads.get(key0)
            if candidates:
                limit = MAX_MATCH if size - index >= MAX_MATCH else size - index
                start = len(candidates) - CHAIN_LIMIT
                if start < 0:
                    start = 0
                source = data
                for ci in range(len(candidates) - 1, start - 1, -1):
                    candidate = candidates[ci]
                    offset = index - candidate
                    if offset > limit_window:
                        continue
                    length = 0
                    while length < limit and source[candidate + length] == source[index + length]:
                        length += 1
                    if length > best_length:
                        best_length = length
                        best_offset = offset
                        if length == limit:
                            break
        if best_length >= MIN_MATCH:
            tokens.append((1, ((best_length - MIN_MATCH) << 12) | best_offset))
            added = best_length
        else:
            tokens.append((0, data[index]))
            added = 1
        stop = min(index + added, size - 2)
        for position in range(index, stop):
            key = (data[position] << 16) | (data[position + 1] << 8) | data[position + 2]
            bucket = heads.get(key)
            if bucket is None:
                heads[key] = [position]
            else:
                bucket.append(position)
                if len(bucket) > CHAIN_LIMIT * 3:
                    del bucket[:len(bucket) - CHAIN_LIMIT]
        index += added
    out = bytearray(MAGIC)
    out += _varint(size)
    flag_position = len(out)
    out.append(0)
    flag = 0
    flag_count = 0
    for kind, value in tokens:
        if kind:
            flag |= 1 << flag_count
            out.append((value >> 8) & 0xFF)
            out.append(value & 0xFF)
        else:
            out.append(value)
        flag_count += 1
        if flag_count == 8:
            out[flag_position] = flag
            flag_position = len(out)
            out.append(0)
            flag = 0
            flag_count = 0
    if flag_count:
        out[flag_position] = flag
    else:
        out.pop()
    return bytes(out)


def decompress(data: bytes) -> bytes:
    if data[:4] != MAGIC:
        raise ValueError("bad lz77 magic")
    target, offset = _read_varint(data, 4)
    out = bytearray()
    while len(out) < target:
        if offset >= len(data):
            raise ValueError("truncated lz77 flags")
        flag = data[offset]
        offset += 1
        for bit in range(8):
            if len(out) >= target:
                break
            if flag & (1 << bit):
                if offset + 1 >= len(data):
                    raise ValueError("truncated lz77 match")
                packed = (data[offset] << 8) | data[offset + 1]
                offset += 2
                match_offset = packed & 0x0FFF
                length = (packed >> 12) + MIN_MATCH
                if match_offset == 0 or match_offset > len(out):
                    raise ValueError("invalid lz77 back reference")
                start = len(out) - match_offset
                for cursor in range(length):
                    out.append(out[start + cursor])
            else:
                if offset >= len(data):
                    raise ValueError("truncated lz77 literal")
                out.append(data[offset])
                offset += 1
    if len(out) != target:
        raise ValueError("lz77 length mismatch")
    return bytes(out)
