"""Hidden payload envelope: DEFLATE -> RC4 -> Base85."""

from __future__ import annotations

import hashlib
import random
from dataclasses import dataclass

from ..compilers.bytecode import BytecodeProgram
from ..core.errors import DeserializeError
from ..security.crypto import rc4
from .compression import (
    base85_decode,
    base85_encode,
    deflate_compress,
    deflate_decompress,
    lz77_decompress,
)
from .deserializer import deserialize_plain
from .serializer import serialize_plain

from .compression.base85 import ALPHABET

from ..core.version import signature


def marker(token: int = 0, kind: str = "C") -> str:
    """Return the per-build four-character envelope marker for *kind*."""
    return "~" + signature(token)[:2] + kind


def chunked_prefix(token: int = 0) -> str:
    return marker(token, "C")


SLASH_PREFIX = marker(0, "S")


def slash_encode(text: str, token: int = 0) -> str:
    """Frame Base85 text as /xy/zw/... tokens.

    Two Base85 digits per token keep the framing compact, and slash is
    reserved out of the Base85 alphabet so token boundaries are unambiguous.
    The final token may hold a single digit.
    """
    if not isinstance(text, str) or not text:
        raise ValueError("slash payload must not be empty")
    out = [marker(token, "S")]
    for offset in range(0, len(text), 2):
        out.append("/" + text[offset:offset + 2])
    return "".join(out)


def slash_decode(encoded: str, token: int = 0) -> str:
    prefix = marker(token, "S")
    if not encoded.startswith(prefix):
        raise ValueError("missing slash payload marker")
    body = encoded[len(prefix):]
    if not body.startswith("/"):
        raise ValueError("missing slash token")
    tokens = body.split("/")[1:]
    if not tokens or not tokens[0]:
        raise ValueError("empty slash token")
    alphabet = set(ALPHABET.decode("ascii"))
    out: list[str] = []
    for index, token in enumerate(tokens):
        if len(token) not in (1, 2) or (len(token) == 1 and index != len(tokens) - 1):
            raise ValueError("invalid slash token length")
        if any(char not in alphabet for char in token):
            raise ValueError("invalid slash token character")
        out.append(token)
    return "".join(out)


HIDDEN_PREFIX = marker(0, "H")
CHUNKED_PREFIX = marker(0, "C")
MAX_CHUNKS = 255
MAX_CHUNK_BYTES = 48_000


@dataclass(frozen=True)
class ChunkedHidden:
    payload: str
    chunks: int
    physical_order: tuple[int, ...]


def _chunk_checksum(data: bytes) -> int:
    """Fast rolling 32-bit checksum used for per-chunk integrity."""
    first = 0
    second = 0
    for value in data:
        first += value
        second += first
    return ((first & 0xFFFF) << 16) | (second & 0xFFFF)


def _chunk_ranges(length: int, count: int, rng: random.Random) -> list[tuple[int, int]]:
    """Split a string into non-empty, balanced chunks with jittered cuts."""
    if count < 1 or count > length:
        raise ValueError("invalid chunk count")
    base, extra = divmod(length, count)
    spans: list[tuple[int, int]] = []
    start = 0
    for index in range(count - 1):
        target = start + base + (1 if index < extra else 0)
        jitter = min(2048, max(1, base // 8))
        low = max(start + 1, target - jitter)
        high = min(length - (count - index - 1), target + jitter)
        cut = rng.randint(low, high)
        spans.append((start, cut))
        start = cut
    spans.append((start, length))
    return spans


def encode_chunked_hidden(encoded: str, rng: random.Random, token: int = 0) -> ChunkedHidden:
    """Shuffle Base85 chunks and bind each one with an integrity header.

    Layout: ``~MJC | NN | order[N] | (LLLL CCCCCCCC data)*``.  ``NN`` is
    the chunk count, ``order`` maps logical chunks to physical positions,
    ``LLLL`` is the chunk length, and ``CCCCCCCC`` is a rolling 32-bit
    checksum.  The whole decoded body still has its own CRC32 check.
    """
    if not encoded:
        raise ValueError("hidden payload must not be empty")
    if len(encoded) < 2:
        count = 1
    else:
        count = min(MAX_CHUNKS, (len(encoded) + MAX_CHUNK_BYTES - 1) // MAX_CHUNK_BYTES)
        count = max(2, count)
    count = max(1, min(count, 255, len(encoded)))
    spans = _chunk_ranges(len(encoded), count, rng)
    logical = [encoded[start:stop] for start, stop in spans]

    physical = list(range(count))
    if count > 1:
        rng.shuffle(physical)
    position = [0] * count
    for physical_index, logical_index in enumerate(physical):
        position[logical_index] = physical_index
    ordered = [logical[i] for i in physical]

    parts = [marker(token, "C"), f"{count:02X}", "".join(f"{index:02X}" for index in position)]
    for chunk in ordered:
        data = chunk.encode("ascii")
        if len(data) > 0xFFFF:
            raise ValueError("hidden chunk is too large")
        parts.append(f"{len(data):04X}{_chunk_checksum(data):08X}")
        parts.append(chunk)
    return ChunkedHidden("".join(parts), count, tuple(position))


def encode_hidden(
    program: BytecodeProgram,
    key: bytes,
    *,
    rng: random.Random | None = None,
    chunked: bool = True,
    token: int = 0,
) -> str:
    if not key:
        raise ValueError("encryption key must not be empty")
    plain = serialize_plain(program, token)
    compressed = deflate_compress(plain, token)
    encrypted = rc4(compressed, key)
    encoded = base85_encode(encrypted)
    if not chunked:
        return marker(token, "H") + encoded
    # Frame the alphabet as /xy/zw tokens, then chunk the slash stream: the
    # envelope keeps the readable token shape and still shuffles its pieces.
    return encode_chunked_hidden(slash_encode(encoded, token), rng or random.Random(), token).payload


def _decode_chunked(payload: str, token: int = 0) -> bytes:
    if len(payload) < 6:
        raise ValueError("truncated chunked payload")
    try:
        count = int(payload[4:6], 16)
    except ValueError as exc:
        raise ValueError("invalid chunk count") from exc
    if count < 1 or count > 255:
        raise ValueError("invalid chunk count")
    manifest_end = 6 + count * 2
    if manifest_end > len(payload):
        raise ValueError("truncated chunk manifest")
    order: list[int] = []
    seen: set[int] = set()
    for index in range(count):
        raw = payload[6 + index * 2:8 + index * 2]
        try:
            value = int(raw, 16)
        except ValueError as exc:
            raise ValueError("invalid chunk order") from exc
        if value >= count or value in seen:
            raise ValueError("invalid chunk order")
        seen.add(value)
        order.append(value)
    chunks: list[str] = []
    position = manifest_end
    for _ in range(count):
        if position + 12 > len(payload):
            raise ValueError("truncated chunk header")
        try:
            length = int(payload[position:position + 4], 16)
            expected = int(payload[position + 4:position + 12], 16)
        except ValueError as exc:
            raise ValueError("invalid chunk header") from exc
        position += 12
        end = position + length
        if end > len(payload):
            raise ValueError("truncated chunk data")
        chunk = payload[position:end]
        if _chunk_checksum(chunk.encode("ascii")) != expected:
            raise ValueError("chunk checksum mismatch")
        chunks.append(chunk)
        position = end
    if position != len(payload):
        raise ValueError("trailing chunk data")
    reassembled = "".join(chunks[index] for index in order)
    return base85_decode(slash_decode(reassembled, token))


def decode_hidden(payload: str, key: bytes, token: int = 0) -> BytecodeProgram:
    if not key:
        raise DeserializeError("decryption key must not be empty")
    chunked_prefix = marker(token, "C")
    hidden_prefix = marker(token, "H")
    try:
        if payload.startswith(chunked_prefix):
            encrypted = _decode_chunked(payload, token)
        elif payload.startswith(hidden_prefix):
            encrypted = base85_decode(payload[len(hidden_prefix):])
        else:
            raise DeserializeError("missing hidden payload marker")
        compressed = rc4(encrypted, key)
        if compressed.startswith(signature(token).encode("ascii")):
            plain = deflate_decompress(compressed, token)
        else:
            # Accept artifacts produced before the DEFLATE codec switch.
            plain = lz77_decompress(compressed)
    except ValueError as exc:
        raise DeserializeError(f"damaged hidden payload: {exc}") from exc
    return deserialize_plain(plain, token)


def hidden_chunk_count(payload: str, token: int = 0) -> int:
    if not payload.startswith(marker(token, "C")) or len(payload) < 6:
        return 0
    try:
        return int(payload[4:6], 16)
    except ValueError:
        return 0


def hidden_report(payload: str) -> dict[str, object]:
    raw = payload.encode("ascii", errors="replace")
    return {
        "hidden_chars": len(payload),
        "hidden_sha256": hashlib.sha256(raw).hexdigest(),
        "hidden_prefix": payload[:4],
        "hidden_chunks": hidden_chunk_count(payload),
    }
