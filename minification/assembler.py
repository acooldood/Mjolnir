"""Token assembly and boundary validation for minified output."""

from __future__ import annotations

import re
from dataclasses import dataclass

from mjolnir.errors import MjolnirError
from mjolnir.lexer import Lexer
from mjolnir.tokens import Token

from .errors import MinifyError


# Multi-character tokens that must not be accidentally created by glueing
# two originally separate tokens together.
_GLUE_OPS = (
    "...", "..=", "//=", "<<=", ">>=",
    "==", "~=", "<=", ">=", "..", "//", "<<", ">>",
    "+=", "-=", "*=", "/=", "%=", "^=", "->", "::",
    "--", "/*", "[[",
)
_LONG_OPEN = re.compile(r"\[=*\[")
_WORD_KINDS = frozenset({"name", "kw", "number"})


@dataclass
class Assembly:
    text: str
    token_count: int
    separator_count: int
    used_fallback: bool = False


def _raw_for(token: Token, replacements: dict[int, str]) -> str:
    return replacements.get(id(token), token.raw)


def needs_separator(previous: Token, previous_raw: str, current: Token, current_raw: str) -> bool:
    """Return True if glueing these two token spellings would change the stream."""
    if previous.kind in _WORD_KINDS and current.kind in _WORD_KINDS:
        return True
    if previous.kind == "number" and current_raw.startswith("."):
        return True
    if previous_raw.endswith(".") and current_raw.startswith("."):
        return True
    if previous_raw == "[" and current_raw.startswith("["):
        return True
    combined = previous_raw + current_raw
    if _LONG_OPEN.match(combined):
        return True
    if previous.kind == "op" and current.kind == "op":
        for operator in _GLUE_OPS:
            # Only a *new* operator spanning the boundary forces a separator.
            # If the previous token already ends with that whole operator, the
            # match starts inside it and gluing cannot lengthen the lexeme
            # (e.g. `...` followed by `)` does not need a space).
            if combined.startswith(operator) and not previous_raw.endswith(operator):
                return True
    return False


def _assemble(tokens: list[Token], replacements: dict[int, str], conservative: bool = False) -> tuple[str, int]:
    parts: list[str] = []
    separators = 0
    previous: Token | None = None
    previous_raw = ""
    for token in tokens:
        if token.kind == "eof":
            continue
        raw = _raw_for(token, replacements)
        if previous is not None:
            separate = conservative or needs_separator(previous, previous_raw, token, raw)
            if separate:
                parts.append(" ")
                separators += 1
        parts.append(raw)
        previous = token
        previous_raw = raw
    return "".join(parts), separators


def _expected(tokens: list[Token], replacements: dict[int, str]) -> list[tuple[str, str]]:
    return [
        (token.kind, _raw_for(token, replacements))
        for token in tokens
        if token.kind != "eof"
    ]


def _actual(text: str, mode: str) -> list[tuple[str, str]]:
    try:
        tokens = Lexer(text, "<minified>", mode).tokenize()
    except MjolnirError as exc:
        raise MinifyError(f"minified output is not lexically valid: {exc}") from exc
    return [(token.kind, token.raw) for token in tokens if token.kind != "eof"]


def assemble(tokens: list[Token], replacements: dict[int, str], mode: str) -> Assembly:
    """Join tokens with the minimum whitespace and verify the token stream."""
    expected = _expected(tokens, replacements)
    text, separators = _assemble(tokens, replacements)
    actual = _actual(text, mode)
    used_fallback = False
    if actual != expected:
        # A rare boundary case: separating every token is always safe and
        # keeps the output usable even if a new lexical form is encountered.
        text, separators = _assemble(tokens, replacements, conservative=True)
        actual = _actual(text, mode)
        used_fallback = True
    if actual != expected:
        for index, (want, got) in enumerate(zip(expected, actual)):
            if want != got:
                raise MinifyError(
                    "could not preserve token boundaries at token "
                    f"{index}: expected {want!r}, got {got!r}"
                )
        raise MinifyError(
            f"token stream length changed from {len(expected)} to {len(actual)}"
        )
    return Assembly(
        text=text,
        token_count=len(expected),
        separator_count=separators,
        used_fallback=used_fallback,
    )
