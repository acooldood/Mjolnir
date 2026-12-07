"""Short, collision-free identifier allocation."""

from __future__ import annotations

import random
import secrets

from mjolnir.tokens import KEYWORDS


_FIRST = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
_REST = _FIRST + "0123456789"


def _encode(index: int) -> str:
    """Encode 0 -> A, 25 -> Z, 26 -> AA, 27 -> AB, ... with tight uppercase names."""
    if index < len(_FIRST):
        return _FIRST[index]
    index -= len(_FIRST)
    length = 2
    while index >= len(_FIRST) * (len(_REST) ** (length - 1)):
        index -= len(_FIRST) * (len(_REST) ** (length - 1))
        length += 1
    first_index, remainder = divmod(index, len(_REST) ** (length - 1))
    digits: list[str] = []
    for _ in range(length - 1):
        remainder, digit = divmod(remainder, len(_REST))
        digits.append(_REST[digit])
    return _FIRST[first_index] + "".join(reversed(digits))


class ShortNameGenerator:
    """Yield random short names that never collide with a reserved word."""

    def __init__(self, reserved: set[str], rng: random.Random | None = None) -> None:
        self.used = set(reserved)
        # Short random names preserve the minifier's size profile while
        # making every obfuscation pass produce a different identifier map.
        # The entropy is process-local, so rebuilding the same input does not
        # revive the previous names.
        self._rng = rng or random.Random(secrets.randbits(128))

    def next(self) -> str:
        while True:
            length = self._rng.choices((1, 2, 3), weights=(4, 4, 3))[0]
            candidate = self._rng.choice(_FIRST)
            if length > 1:
                candidate += "".join(self._rng.choice(_REST) for _ in range(length - 1))
            if candidate in self.used or candidate in KEYWORDS:
                continue
            self.used.add(candidate)
            return candidate
