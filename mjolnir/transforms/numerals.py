"""Luau binary numeral formatting and numeric literal validation."""

from __future__ import annotations

import re
import random

from ..core.errors import MjolnirError
from ..core.lexer import tokenize


class NumericLiteralError(MjolnirError):
    pass


_DECIMAL_INTEGER = re.compile(r"[0-9][0-9_]*\Z")


def binary_literal(value: int) -> str:
    """Return a Luau binary literal in the requested 0B_11_00 style."""
    if value < 0:
        raise ValueError("binary literal formatting requires a non-negative value")
    bits = bin(value)[2:]
    groups: list[str] = []
    while len(bits) > 2:
        groups.append(bits[-2:])
        bits = bits[:-2]
    groups.append(bits)
    groups.reverse()
    return "0B_" + "_".join(groups)


def validate_numeric_literals(source: str, mode: str) -> int:
    """Check every numeric token can be represented by the selected runtime.

    Lua mode rejects Luau-only binary literals.  Luau mode verifies the exact
    decoded value of every binary literal.  This check is intentionally
    build-time only, so it costs nothing while the artifact runs.
    """
    checked = 0
    for token in tokenize(source, "<numeric-check>", mode):
        if token.kind != "number":
            continue
        checked += 1
        raw = token.raw
        lowered = raw.lower()
        if lowered.startswith("0b"):
            if mode != "luau":
                raise NumericLiteralError("binary literals are only valid in Luau mode")
            digits = raw.replace("_", "")[2:]
            try:
                expected = int(digits, 2)
            except ValueError as exc:
                raise NumericLiteralError(f"malformed binary literal {raw!r}") from exc
            if token.value != expected:
                raise NumericLiteralError(f"binary literal {raw!r} decoded incorrectly")
        elif lowered.startswith("0x"):
            digits = raw.replace("_", "")
            try:
                if "." in digits or "p" in digits.lower():
                    expected = float.fromhex(digits)
                else:
                    expected = int(digits, 16)
            except ValueError as exc:
                raise NumericLiteralError(f"malformed hexadecimal literal {raw!r}") from exc
            if token.value != expected:
                raise NumericLiteralError(f"hexadecimal literal {raw!r} decoded incorrectly")
    return checked


def inject_luau_binary_numerals(
    source: str,
    rng: random.Random,
    probability: float = 0.17,
) -> tuple[str, int]:
    """Rewrite a random 17% of decimal integer literals as binary literals.

    Numeric tokens are replaced from their exact lexer spans, so numbers inside
    strings and comments are never touched.  Binary literals are compile-time
    constants in Luau: runtime speed is unchanged.
    """
    if probability <= 0:
        return source, 0
    try:
        tokens = tokenize(source, "<binary-numerals>", "luau")
    except MjolnirError:
        return source, 0
    edits: list[tuple[int, int, str]] = []
    for token in tokens:
        if token.kind != "number" or not _DECIMAL_INTEGER.match(token.raw):
            continue
        if rng.random() >= probability:
            continue
        value = int(token.raw.replace("_", ""))
        edits.append((token.start, token.end, binary_literal(value)))
    if not edits:
        return source, 0
    for start, end, replacement in reversed(edits):
        source = source[:start] + replacement + source[end:]
    return source, len(edits)
