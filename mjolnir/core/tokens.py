"""Token definitions shared by the lexer, parser, and minifier."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


KEYWORDS = frozenset({
    "and", "break", "do", "else", "elseif", "end", "false", "for",
    "function", "if", "in", "local", "nil", "not", "or", "repeat",
    "return", "then", "true", "until", "while", "goto",
    # Luau additions
    "continue", "type", "export",
})


@dataclass(frozen=True)
class Token:
    kind: str
    value: Any
    raw: str
    line: int
    column: int
    start: int
    end: int

    def is_(self, value: str) -> bool:
        return self.kind in ("kw", "op") and self.value == value

    def __str__(self) -> str:
        return self.raw or self.kind


def is_identifier_start(ch: str) -> bool:
    return ch == "_" or ch.isalpha()


def is_identifier_part(ch: str) -> bool:
    return ch == "_" or ch.isalnum()
