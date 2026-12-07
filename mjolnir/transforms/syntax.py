"""Token/AST-aware syntax hardening: semicolons at statement boundaries."""

from __future__ import annotations

import random

from ..core import ast
from ..core.parser import parse
from .astwalker import iter_nodes


def inject_semicolons(
    source: str,
    rng: random.Random,
    probability: float = 1.0,
    mode: str = "lua",
) -> tuple[str, int]:
    try:
        chunk = parse(source, "<semicolon-pass>", mode)
    except Exception:
        return source, 0
    positions: set[int] = set()
    statements = 0
    for node in iter_nodes(chunk):
        if isinstance(node, ast.EmptyStmt):
            continue
        if not hasattr(node, "span"):
            continue
        span = getattr(node, "span", None)
        if span is None:
            continue
        start, end = span
        statements += 1
        if not (0 <= end <= len(source)):
            continue
        if end > 0 and source[end - 1] == ";":
            continue
        cursor = end
        while cursor < len(source) and source[cursor] in " \t\r\n":
            cursor += 1
        if cursor < len(source) and source[cursor] == ";":
            continue
        if rng.random() <= probability:
            positions.add(end)
    if not positions:
        return source, 0
    out = source
    for position in sorted(positions, reverse=True):
        out = out[:position] + ";" + out[position:]
        # A semicolon is already a complete separator. Drop whitespace that
        # followed the statement so repeated minification stays idempotent.
        cursor = position + 1
        while cursor < len(out) and out[cursor] in " \t\r\n":
            cursor += 1
        if cursor > position + 1:
            out = out[:position + 1] + out[cursor:]
    try:
        parse(out, "<semicolon-check>", mode)
    except Exception:
        return source, 0
    return out, len(positions)
