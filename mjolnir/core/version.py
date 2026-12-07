"""Version and build metadata for Mjolnir."""

__version__ = "1.0.0"
CODENAME = "RAVEN"
BYTECODE_VERSION = 2
_NAME_ALPHABET = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"


def signature(token: int = 0) -> str:
    """Return the per-build three-character signature for *token*."""
    value = int(token) % 2147483647
    if value == 0:
        value = 1
    chars: list[str] = []
    for _ in range(3):
        value = (value * 131 + 7) % 2147483647
        index = (value // 32) % 62
        if index < 26:
            chars.append(chr(97 + index))
        elif index < 52:
            chars.append(chr(65 + index - 26))
        else:
            chars.append(chr(48 + index - 52))
    return "".join(chars)


def payload_magic(token: int = 0) -> bytes:
    return ("~" + signature(token)).encode("ascii")


PAYLOAD_MAGIC = payload_magic(0)
BODY_MAGIC = b"MJ"
