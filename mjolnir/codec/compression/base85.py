"""Base85 (Ascii85) encoding used by the hidden payload envelope.

The alphabet is deliberately restricted to printable characters that need no
escaping inside a Lua double-quoted string.  In particular it excludes double
quote, backslash and tilde (the hidden-envelope marker), so a complete
payload can be embedded as a plain ASCII literal without \\ddd or \\"
expansion.  The 4-to-5 byte ratio is unchanged.
"""

from __future__ import annotations

# Printable ASCII 33..126 minus '"', '/', '\\' and '~'. Slash is reserved
# for the slash-token payload framing, so no encoded digit can collide with
# a token separator.
ALPHABET = bytes(
    value for value in range(33, 127) if value not in (34, 47, 92, 126)
)[:85]
assert len(ALPHABET) == 85

_DIGIT = {value: index for index, value in enumerate(ALPHABET)}


def _encode_block(value: int) -> list[int]:
    out = [0] * 5
    for index in range(4, -1, -1):
        value, digit = divmod(value, 85)
        out[index] = ALPHABET[digit]
    return out


def encode(data: bytes) -> str:
    out = bytearray()
    for offset in range(0, len(data), 4):
        chunk = data[offset:offset + 4]
        count = len(chunk)
        padded = chunk + b"\x00" * (4 - count)
        value = int.from_bytes(padded, "big")
        block = _encode_block(value)
        out.extend(block[:count + 1])
    return out.decode("ascii")


def decode(text: str | bytes) -> bytes:
    if isinstance(text, str):
        raw = text.encode("ascii")
    else:
        raw = bytes(text)
    out = bytearray()
    index = 0
    length = len(raw)
    while index < length:
        count = min(5, length - index)
        if count < 2:
            raise ValueError("invalid base85 tail")
        value = 0
        for offset in range(count):
            byte = raw[index + offset]
            digit = _DIGIT.get(byte)
            if digit is None:
                raise ValueError("invalid base85 character")
            value = value * 85 + digit
        missing = 5 - count
        value = value * (85 ** missing) + (85 ** missing - 1)
        block = value.to_bytes(4, "big")
        out.extend(block[:count - 1])
        index += count
    return bytes(out)
