"""Cryptographic and integrity helpers used by the serializer."""

from __future__ import annotations

import os
import struct
import zlib


def random_key(size: int = 16) -> bytes:
    return os.urandom(size)


def crc32(data: bytes) -> int:
    return zlib.crc32(data) & 0xFFFFFFFF


def rc4(data: bytes, key: bytes) -> bytes:
    if not key:
        raise ValueError("RC4 key must not be empty")
    s = list(range(256))
    j = 0
    klen = len(key)
    for i in range(256):
        j = (j + s[i] + key[i % klen]) & 0xFF
        s[i], s[j] = s[j], s[i]
    out = bytearray(len(data))
    i = 0
    j = 0
    for index, value in enumerate(data):
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out[index] = value ^ s[(s[i] + s[j]) & 0xFF]
    return bytes(out)


def checksum_bytes(data: bytes) -> bytes:
    return struct.pack("<I", crc32(data))


def u32le(data: bytes, offset: int = 0) -> int:
    return struct.unpack_from("<I", data, offset)[0]
