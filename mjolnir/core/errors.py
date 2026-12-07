"""Exception hierarchy used by the Mjolnir toolchain."""

from __future__ import annotations

from dataclasses import dataclass


class MjolnirError(Exception):
    """Base class for all user-facing Mjolnir failures."""


class LexError(MjolnirError):
    def __init__(self, message: str, line: int, column: int, filename: str = "<input>") -> None:
        self.message = message
        self.line = line
        self.column = column
        self.filename = filename
        super().__init__(f"{filename}:{line}:{column}: lexer error: {message}")


class ParseError(MjolnirError):
    def __init__(self, message: str, line: int, column: int, filename: str = "<input>") -> None:
        self.message = message
        self.line = line
        self.column = column
        self.filename = filename
        super().__init__(f"{filename}:{line}:{column}: parse error: {message}")


class ResolveError(MjolnirError):
    pass


class CompileError(MjolnirError):
    pass


class SerializeError(MjolnirError):
    pass


class DeserializeError(MjolnirError):
    pass


class VerifyError(MjolnirError):
    pass


@dataclass(frozen=True)
class SourceLocation:
    line: int = 1
    column: int = 1

    def __str__(self) -> str:
        return f"{self.line}:{self.column}"
