"""Lua 5.1-5.4 and Luau lexer.

The lexer is intentionally independent from the parser so the minifier can reuse
it to make safe whitespace decisions.  String and number tokens carry decoded
values; ``raw`` always contains the exact source spelling.
"""

from __future__ import annotations

import math
import re
from typing import Iterator, Any

from .errors import LexError
from .tokens import KEYWORDS, Token, is_identifier_part, is_identifier_start


_MULTI_OPS = (
    "...", "..=", "//=", "<<=", ">>=",
    "==", "~=", "<=", ">=", "..", "//", "<<", ">>",
    "+=", "-=", "*=", "/=", "%=", "^=", "->", "::",
)

_SINGLE_OPS = set("+-*/%^#<>=(){}[];:,.") | {"?", "&", "|", "~"}

_ESCAPE_SIMPLE = {
    "a": 7, "b": 8, "f": 12, "n": 10, "r": 13, "t": 9, "v": 11,
    "\\": 92, "\"": 34, "\'": 39,
}


_LONG_OPEN_RE = re.compile(r"\[(=*)\[")
_CONTEXTUAL_KEYWORDS = frozenset({"continue", "type", "export"})
_HEX_RE = re.compile(r"0[xX][0-9a-fA-F_]+(?:\.[0-9a-fA-F_]*)?(?:[pP][+-]?[0-9]+)?")
_BIN_RE = re.compile(r"0[bB][01_]+")
_DEC_RE = re.compile(r"(?:[0-9][0-9_]*(?:\.[0-9_]*)?|\.[0-9][0-9_]*)(?:[eE][+-]?[0-9]+)?")


def _is_digit(ch: str) -> bool:
    return "0" <= ch <= "9"


class Lexer:
    """Turn source text into a list of :class:`Token` objects."""

    def __init__(self, source: str, filename: str = "<input>", mode: str = "lua") -> None:
        if source.startswith("\ufeff"):
            source = source[1:]
        self.source = source
        self.filename = filename
        self.mode = mode.lower()
        self.pos = 0
        self.line = 1
        self.column = 1
        self.length = len(source)

    # ------------------------------------------------------------------
    # character helpers
    # ------------------------------------------------------------------
    def _peek(self, offset: int = 0) -> str:
        p = self.pos + offset
        return self.source[p] if p < self.length else ""

    def _advance(self, count: int = 1) -> str:
        chunk = self.source[self.pos:self.pos + count]
        for index, ch in enumerate(chunk):
            if ch == "\r":
                self.line += 1
                self.column = 1
            elif ch == "\n":
                previous = self.source[self.pos + index - 1] if self.pos + index > 0 else ""
                if previous != "\r":
                    self.line += 1
                self.column = 1
            else:
                self.column += 1
        self.pos += count
        return chunk

    def _consume_newline(self) -> None:
        first = self._peek()
        if not first or first not in "\r\n":
            return
        self._advance()
        second = self._peek()
        if second and second in "\r\n" and second != first:
            self._advance()

    def _error(self, message: str, line: int | None = None, column: int | None = None) -> None:
        raise LexError(message, line or self.line, column or self.column, self.filename)

    # ------------------------------------------------------------------
    # public API
    # ------------------------------------------------------------------
    def tokenize(self) -> list[Token]:
        tokens: list[Token] = []
        if self.source.startswith("#!"):
            while self.pos < self.length and self._peek() not in "\r\n":
                self._advance()
        while True:
            self._skip_space_and_comments()
            if self.pos >= self.length:
                tokens.append(Token("eof", "", "", self.line, self.column, self.pos, self.pos))
                return tokens
            tokens.append(self._next_token())

    def __iter__(self) -> Iterator[Token]:
        return iter(self.tokenize())

    # ------------------------------------------------------------------
    # whitespace and comments
    # ------------------------------------------------------------------
    def _skip_space_and_comments(self) -> None:
        while self.pos < self.length:
            ch = self._peek()
            if ch in " \t\r\n\v\f":
                self._advance()
                continue
            if ch == "-" and self._peek(1) == "-":
                self._advance(2)
                if self._peek() == "[":
                    lvl = self._long_bracket_level(self.pos)
                    if lvl is not None:
                        self._read_long_bracket(lvl)
                        continue
                while self.pos < self.length and self._peek() not in "\r\n":
                    self._advance()
                continue
            if ch == "/" and self._peek(1) == "*" and self.mode == "luau":
                # Luau tolerates C-style block comments in some tools; accepting
                # them costs nothing and makes the front-end friendlier.
                self._advance(2)
                depth = 1
                while self.pos < self.length and depth:
                    if self._peek() == "/" and self._peek(1) == "*":
                        depth += 1
                        self._advance(2)
                    elif self._peek() == "*" and self._peek(1) == "/":
                        depth -= 1
                        self._advance(2)
                    else:
                        self._advance()
                if depth:
                    self._error("unfinished block comment")
                continue
            return

    def _long_bracket_level(self, pos: int) -> int | None:
        match = _LONG_OPEN_RE.match(self.source, pos)
        if not match:
            return None
        return len(match.group(1))

    def _read_long_bracket(self, level: int) -> bytes:
        start_line, start_col = self.line, self.column
        match = _LONG_OPEN_RE.match(self.source, self.pos)
        assert match is not None
        self._advance(len(match.group(0)))
        # One newline sequence immediately after the opening bracket is discarded.
        if self._peek() and self._peek() in "\r\n":
            self._consume_newline()
        close = "]" + "=" * level + "]"
        end = self.source.find(close, self.pos)
        if end < 0:
            self._error("unfinished long string", start_line, start_col)
        chunk = self.source[self.pos:end]
        normalized = chunk.replace("\r\n", "\n").replace("\n\r", "\n").replace("\r", "\n")
        data = normalized.encode("utf-8")
        self._advance(end - self.pos + len(close))
        return data

    # ------------------------------------------------------------------
    # token dispatch
    # ------------------------------------------------------------------
    def _next_token(self) -> Token:
        start = self.pos
        line, col = self.line, self.column
        ch = self._peek()

        if ch == "[" and self._long_bracket_level(self.pos) is not None:
            level = self._long_bracket_level(self.pos)
            assert level is not None
            data = self._read_long_bracket(level)
            return Token("string", data, self.source[start:self.pos], line, col, start, self.pos)

        if ch in "'\"":
            value = self._read_short_string(ch)
            return Token("string", value, self.source[start:self.pos], line, col, start, self.pos)

        if ch == "`":
            value = self._read_interp_string()
            return Token("interp", value, self.source[start:self.pos], line, col, start, self.pos)

        if _is_digit(ch) or (ch == "." and _is_digit(self._peek(1))):
            value, raw = self._read_number()
            return Token("number", value, raw, line, col, start, self.pos)

        if is_identifier_start(ch):
            while is_identifier_part(self._peek()):
                self._advance()
            raw = self.source[start:self.pos]
            # `type`, `export` and `continue` are contextual in Luau, not
            # reserved everywhere: `type(x)` is an ordinary global call.
            kind = "kw" if raw in KEYWORDS and raw not in _CONTEXTUAL_KEYWORDS else "name"
            return Token(kind, raw, raw, line, col, start, self.pos)

        for op in _MULTI_OPS:
            if self.source.startswith(op, self.pos):
                self._advance(len(op))
                return Token("op", op, op, line, col, start, self.pos)

        if ch in _SINGLE_OPS:
            self._advance()
            return Token("op", ch, ch, line, col, start, self.pos)

        self._error(f"unexpected character {ch!r}")
        raise AssertionError("unreachable")

    # ------------------------------------------------------------------
    # numbers
    # ------------------------------------------------------------------
    def _read_number(self) -> tuple[int | float, str]:
        start = self.pos
        source = self.source
        if source.startswith(("0x", "0X"), self.pos):
            match = _HEX_RE.match(source, self.pos)
            if not match:
                self._error("malformed hexadecimal number")
            raw = match.group(0)
            self._advance(len(raw))
            cleaned = raw.replace("_", "")
            try:
                if "p" in cleaned.lower() or "." in cleaned:
                    value: int | float = float.fromhex(cleaned)
                else:
                    value = int(cleaned, 16)
            except ValueError:
                self._error("malformed hexadecimal number", self.line, self.column)
            return value, raw
        if source.startswith(("0b", "0B"), self.pos):
            match = _BIN_RE.match(source, self.pos)
            if not match:
                self._error("malformed binary number")
            raw = match.group(0)
            self._advance(len(raw))
            try:
                return int(raw.replace("_", "")[2:], 2), raw
            except ValueError:
                self._error("malformed binary number")
        match = _DEC_RE.match(source, self.pos)
        if not match:
            self._error("malformed number")
        raw = match.group(0)
        self._advance(len(raw))
        cleaned = raw.replace("_", "")
        try:
            if any(c in cleaned for c in ".eE"):
                return float(cleaned), raw
            return int(cleaned), raw
        except ValueError:
            self._error("malformed number", self.line, self.column)
        raise AssertionError("unreachable")

    # ------------------------------------------------------------------
    # strings
    # ------------------------------------------------------------------
    def _read_short_string(self, quote: str) -> bytes:
        start_line, start_col = self.line, self.column
        self._advance()
        out = bytearray()
        while self.pos < self.length:
            ch = self._peek()
            if ch == quote:
                self._advance()
                return bytes(out)
            if ch == "\n" or ch == "\r":
                self._error("unfinished string", start_line, start_col)
            if ch != "\\":
                out.extend(ch.encode("utf-8"))
                self._advance()
                continue
            self._advance()
            esc = self._peek()
            if not esc:
                self._error("unfinished escape sequence", start_line, start_col)
            if esc in _ESCAPE_SIMPLE:
                out.append(_ESCAPE_SIMPLE[esc])
                self._advance()
            elif esc == "\n" or esc == "\r":
                out.append(10)
                self._consume_newline()
            elif esc == "z":
                self._advance()
                while self._peek() in " \t\r\n\v\f" and self.pos < self.length:
                    self._advance()
            elif esc == "x":
                self._advance()
                digits = self.source[self.pos:self.pos + 2]
                if len(digits) < 2 or not all(c in "0123456789abcdefABCDEF" for c in digits):
                    self._error("hexadecimal escape must have two digits")
                out.append(int(digits, 16))
                self._advance(2)
            elif esc == "u":
                self._advance()
                if self._peek() != "{":
                    self._error("unicode escape must use \\u{...}")
                self._advance()
                digits = []
                while self._peek() and self._peek() != "}":
                    digits.append(self._peek())
                    self._advance()
                if self._peek() != "}" or not digits:
                    self._error("malformed unicode escape")
                self._advance()
                try:
                    codepoint = int("".join(digits), 16)
                    out.extend(chr(codepoint).encode("utf-8"))
                except (ValueError, UnicodeEncodeError):
                    self._error("invalid unicode codepoint")
            elif esc.isdigit():
                digits = []
                for _ in range(3):
                    if self._peek().isdigit():
                        digits.append(self._peek())
                        self._advance()
                    else:
                        break
                value = int("".join(digits), 10)
                if value > 255:
                    self._error("decimal escape too large")
                out.append(value)
            else:
                # Lua 5.1 passes unknown escapes through; 5.3 rejects them.
                # Being permissive keeps old scripts working.
                out.extend(esc.encode("utf-8"))
                self._advance()
        self._error("unfinished string", start_line, start_col)
        raise AssertionError("unreachable")

    def _read_interp_string(self) -> list[tuple[str, Any]]:
        start_line, start_col = self.line, self.column
        self._advance()  # backtick
        parts: list[tuple[str, Any]] = []
        text = bytearray()
        while self.pos < self.length:
            ch = self._peek()
            if ch == "`":
                self._advance()
                if text:
                    parts.append(("text", bytes(text)))
                return parts
            if ch == "\\":
                self._advance()
                esc = self._peek()
                if esc == "{":
                    text.append(ord("{"))
                    self._advance()
                elif esc == "}":
                    text.append(ord("}"))
                    self._advance()
                elif esc == "`":
                    text.append(ord("`"))
                    self._advance()
                elif esc in "\\r\\n":
                    text.append(10)
                    self._consume_newline()
                elif esc in _ESCAPE_SIMPLE:
                    text.append(_ESCAPE_SIMPLE[esc])
                    self._advance()
                elif esc == "n":
                    text.append(10)
                    self._advance()
                elif esc == "t":
                    text.append(9)
                    self._advance()
                else:
                    text.extend(esc.encode("utf-8"))
                    self._advance()
                continue
            if ch == "{":
                if text:
                    parts.append(("text", bytes(text)))
                    text.clear()
                self._advance()
                expr_start = self.pos
                expr_line = self.line
                depth = 1
                while self.pos < self.length and depth:
                    c = self._peek()
                    if c in "'\"":
                        quote = c
                        self._advance()
                        while self.pos < self.length:
                            if self._peek() == "\\":
                                self._advance(2)
                            elif self._peek() == quote:
                                self._advance()
                                break
                            else:
                                self._advance()
                    elif c == "[" and self._long_bracket_level(self.pos) is not None:
                        level = self._long_bracket_level(self.pos)
                        assert level is not None
                        self._read_long_bracket(level)
                    elif c == "-" and self._peek(1) == "-":
                        self._advance(2)
                        if self._peek() == "[":
                            level = self._long_bracket_level(self.pos)
                            if level is not None:
                                self._read_long_bracket(level)
                                continue
                        while self.pos < self.length and self._peek() not in "\r\n":
                            self._advance()
                    elif c == "/" and self._peek(1) == "*" and self.mode == "luau":
                        comment_line, comment_col = self.line, self.column
                        self._advance(2)
                        comment_depth = 1
                        while self.pos < self.length and comment_depth:
                            if self._peek() == "/" and self._peek(1) == "*":
                                comment_depth += 1
                                self._advance(2)
                            elif self._peek() == "*" and self._peek(1) == "/":
                                comment_depth -= 1
                                self._advance(2)
                            else:
                                self._advance()
                        if comment_depth:
                            self._error("unfinished block comment", comment_line, comment_col)
                    elif c == "`":
                        self._read_interp_string()
                    elif c == "{":
                        depth += 1
                        self._advance()
                    elif c == "}":
                        depth -= 1
                        if depth == 0:
                            expr_src = self.source[expr_start:self.pos]
                            self._advance()
                            break
                        self._advance()
                    else:
                        self._advance()
                if depth:
                    self._error("unfinished interpolation expression", start_line, start_col)
                parts.append(("expr", (expr_src, expr_line)))
                continue
            if ch == "\n" or ch == "\r":
                text.append(10)
                self._consume_newline()
                continue
            text.extend(ch.encode("utf-8"))
            self._advance()
        self._error("unfinished interpolated string", start_line, start_col)
        raise AssertionError("unreachable")


def tokenize(source: str, filename: str = "<input>", mode: str = "lua") -> list[Token]:
    return Lexer(source, filename, mode).tokenize()
