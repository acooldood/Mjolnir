"""Raw DEFLATE compression with a compact marker for the hidden payload."""

from __future__ import annotations

import zlib

from ...core.version import signature

MAGIC = signature(0).encode("ascii")


def compress(data: bytes, token: int = 0) -> bytes:
    """Compress with maximum raw DEFLATE (no zlib header/trailer)."""
    engine = zlib.compressobj(9, zlib.DEFLATED, -15, 8, zlib.Z_DEFAULT_STRATEGY)
    return signature(token).encode("ascii") + engine.compress(data) + engine.flush()


def decompress(data: bytes, token: int = 0) -> bytes:
    magic = signature(token).encode("ascii")
    if data[:len(magic)] != magic:
        raise ValueError("bad deflate magic")
    try:
        return zlib.decompress(data[len(magic):], -15)
    except zlib.error as exc:
        raise ValueError(f"invalid deflate stream: {exc}") from exc