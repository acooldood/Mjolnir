"""Conservative Lua/Luau minifier.

The scanner is deliberately lexical rather than regex based so comments and
strings are handled correctly.  It removes comments and blank lines and
collapses horizontal whitespace, which is enough to keep generated files small
without risking token pasting.
"""

from __future__ import annotations


def _long_bracket(source: str, index: int) -> tuple[int, int] | None:
    """Return (level, content_start) if source[index] opens a long bracket."""
    if index >= len(source) or source[index] != "[":
        return None
    cursor = index + 1
    level = 0
    while cursor < len(source) and source[cursor] == "=":
        level += 1
        cursor += 1
    if cursor < len(source) and source[cursor] == "[":
        return level, cursor + 1
    return None


def _skip_long_bracket(source: str, start: int, level: int) -> int:
    closing = "]" + "=" * level + "]"
    found = source.find(closing, start)
    if found < 0:
        return len(source)
    return found + len(closing)


def minify_lua(source: str, keep_newlines: bool = True) -> str:
    out: list[str] = []
    i = 0
    length = len(source)
    while i < length:
        char = source[i]
        if char == "-" and i + 1 < length and source[i + 1] == "-":
            bracket = _long_bracket(source, i + 2)
            if bracket is not None:
                level, content = bracket
                i = _skip_long_bracket(source, content, level)
            else:
                newline = source.find("\n", i)
                i = length if newline < 0 else newline
            continue
        if char in ("'", '"'):
            quote = char
            out.append(char)
            i += 1
            while i < length:
                c = source[i]
                out.append(c)
                if c == "\\":
                    i += 1
                    if i < length:
                        out.append(source[i])
                        i += 1
                    continue
                i += 1
                if c == quote:
                    break
            continue
        if char == "[":
            bracket = _long_bracket(source, i)
            if bracket is not None:
                level, content = bracket
                end = _skip_long_bracket(source, content, level)
                out.append(source[i:end])
                i = end
                continue
        if char in (" ", "\t", "\r"):
            while i < length and source[i] in (" ", "\t", "\r"):
                i += 1
            if out and out[-1] not in (" ", "\n"):
                out.append(" ")
            continue
        if char == "\n":
            out.append("\n" if keep_newlines else " ")
            i += 1
            while i < length and source[i] in (" ", "\t", "\r"):
                i += 1
            continue
        out.append(char)
        i += 1
    text = "".join(out)
    if keep_newlines:
        lines = [line.strip() for line in text.splitlines()]
        return "\n".join(line for line in lines if line)
    return " ".join(text.split())


def minify_source(source: str) -> str:
    return minify_lua(source, keep_newlines=True)
