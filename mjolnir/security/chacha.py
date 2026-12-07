"""ChaCha20 helpers used by the AST string-encryption stage."""

from __future__ import annotations

import struct

_MASK32 = 0xFFFFFFFF


def _rotl32(value: int, count: int) -> int:
    value &= _MASK32
    return ((value << count) | (value >> (32 - count))) & _MASK32


def _quarter(state: list[int], a: int, b: int, c: int, d: int) -> None:
    state[a] = (state[a] + state[b]) & _MASK32
    state[d] = _rotl32(state[d] ^ state[a], 16)
    state[c] = (state[c] + state[d]) & _MASK32
    state[b] = _rotl32(state[b] ^ state[c], 12)
    state[a] = (state[a] + state[b]) & _MASK32
    state[d] = _rotl32(state[d] ^ state[a], 8)
    state[c] = (state[c] + state[d]) & _MASK32
    state[b] = _rotl32(state[b] ^ state[c], 7)


def chacha20_block(key: bytes, nonce: bytes, counter: int = 1) -> bytes:
    """Return one 64-byte ChaCha20 block (RFC 8439, 12-byte nonce)."""
    if len(key) != 32:
        raise ValueError("ChaCha20 key must be 32 bytes")
    if len(nonce) != 12:
        raise ValueError("ChaCha20 nonce must be 12 bytes")
    if not 0 <= counter <= _MASK32:
        raise ValueError("ChaCha20 counter must fit in 32 bits")
    constants = struct.unpack("<4I", b"expand 32-byte k")
    words = struct.unpack("<8I", key)
    nonce_words = struct.unpack("<3I", nonce)
    state = list(constants) + list(words) + [counter] + list(nonce_words)
    working = list(state)
    for _ in range(10):
        _quarter(working, 0, 4, 8, 12)
        _quarter(working, 1, 5, 9, 13)
        _quarter(working, 2, 6, 10, 14)
        _quarter(working, 3, 7, 11, 15)
        _quarter(working, 0, 5, 10, 15)
        _quarter(working, 1, 6, 11, 12)
        _quarter(working, 2, 7, 8, 13)
        _quarter(working, 3, 4, 9, 14)
    return struct.pack("<16I", *((working[i] + state[i]) & _MASK32 for i in range(16)))


def chacha20_keystream(length: int, key: bytes, nonce: bytes, counter: int = 1) -> bytes:
    if length < 0:
        raise ValueError("keystream length must not be negative")
    out = bytearray()
    block_counter = counter
    while len(out) < length:
        if block_counter > _MASK32:
            raise ValueError("ChaCha20 counter exhausted")
        out.extend(chacha20_block(key, nonce, block_counter))
        block_counter += 1
    return bytes(out[:length])


def chacha20_xor(data: bytes, key: bytes, nonce: bytes, counter: int = 1) -> bytes:
    """Encrypt/decrypt with the standard ChaCha20 XOR keystream."""
    stream = chacha20_keystream(len(data), key, nonce, counter)
    return bytes(value ^ mask for value, mask in zip(data, stream))
