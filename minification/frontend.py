"""Lexing/parsing glue for the source minifier."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from mjolnir.ast import Chunk
from mjolnir.errors import MjolnirError
from mjolnir.lexer import Lexer
from mjolnir.parser import Parser
from mjolnir.resolver import FunctionInfo, resolve
from mjolnir.tokens import Token


@dataclass
class FrontendResult:
    chunk: Chunk
    info: FunctionInfo
    tokens: list[Token]
    mode: str
    type_names: set[str]


def _candidates(filename: str, mode: str) -> list[str]:
    requested = mode.lower()
    if requested not in {"auto", "lua", "luau"}:
        raise ValueError("mode must be auto, lua, or luau")
    if requested != "auto":
        return [requested]
    if Path(filename).suffix.lower() == ".luau":
        return ["luau"]
    return ["lua", "luau"]


def parse_source(source: str, filename: str = "<input>", mode: str = "auto") -> FrontendResult:
    """Tokenize and parse *source*, retrying with Luau in auto mode."""
    last_error: MjolnirError | None = None
    for candidate in _candidates(filename, mode):
        try:
            tokens = Lexer(source, filename, candidate).tokenize()
            # The parser may split >> for nested Luau generics.  Give it a
            # private list so the original token stream stays intact for output.
            parser = Parser(list(tokens), filename, candidate)
            chunk = parser.parse()
            info = resolve(chunk)
            return FrontendResult(
                chunk=chunk,
                info=info,
                tokens=tokens,
                mode=candidate,
                type_names=set(parser.type_names),
            )
        except MjolnirError as exc:
            last_error = exc
    if last_error is not None:
        raise last_error
    raise MjolnirError("could not determine Lua mode")


def tokenize_source(source: str, filename: str = "<input>", mode: str = "auto") -> tuple[list[Token], str]:
    """Tokenize without parsing, for callers that disable renaming."""
    last_error: MjolnirError | None = None
    for candidate in _candidates(filename, mode):
        try:
            return Lexer(source, filename, candidate).tokenize(), candidate
        except MjolnirError as exc:
            last_error = exc
    if last_error is not None:
        raise last_error
    raise MjolnirError("could not determine Lua mode")
