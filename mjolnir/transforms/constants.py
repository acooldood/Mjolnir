"""Numeric constant pooling with one-time-pad source encryption.

Every finite nonzero numeric literal is replaced by a table lookup.  The table
is built once at startup from per-constant random pads, so constants are hidden
before the string-encryption stage encrypts the pads again with ChaCha20.  There
is no per-use decode: repeated constants cost one table index.
"""

from __future__ import annotations

import math
import random

from ..core import ast
from ..core.parser import parse
from .astwalker import transform


_TEMPLATE = """local function {helper}(value, pad)
  local byte, char, concat, parse = string.byte, string.char, table.concat, tonumber
  local out = {{}}
  for i = 1, #value do
    out[i] = char((byte(value, i) - byte(pad, i)) % 256)
  end
  return parse(concat(out))
end
local {pool} = {{{entries}}}"""


def _fresh_name(used: set[str], rng: random.Random, prefix: str) -> str:
    while True:
        name = prefix + "".join(rng.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(8))
        if name not in used:
            used.add(name)
            return name


def _lua_bytes(data: bytes) -> str:
    return '"' + "".join("\\%03d" % value for value in data) + '"'


def _numeric_text(value: int | float) -> str | None:
    """Return an ASCII spelling that round-trips under Lua numeric parsing."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    # Lua 5.1 folds -0.0 through its constant table, so rewriting any zero as a
    # pooled lookup would change signed-zero behaviour.  Leave zeros literal.
    if value == 0:
        return None
    if isinstance(value, float):
        if not math.isfinite(value):
            return None
        text = repr(value)
        try:
            parsed = float(text)
        except ValueError:
            return None
        if parsed != value or repr(parsed) != text:
            return None
        return text
    text = str(value)
    try:
        parsed = float(text)
    except (OverflowError, ValueError):
        return None
    if not math.isfinite(parsed):
        return None
    if abs(value) <= 2 ** 53:
        if parsed != value:
            return None
    elif parsed != float(value):
        return None
    return text


def _pad_encrypt(plain: bytes, pad: bytes) -> bytes:
    if len(plain) != len(pad):
        raise ValueError("numeric constant pad length mismatch")
    return bytes((byte + mask) % 256 for byte, mask in zip(plain, pad))


def _pad_decrypt(cipher: bytes, pad: bytes) -> bytes:
    if len(cipher) != len(pad):
        raise ValueError("numeric constant pad length mismatch")
    return bytes((byte - mask) % 256 for byte, mask in zip(cipher, pad))


def encrypt_numeric_constants(chunk: ast.Chunk, rng: random.Random) -> int:
    """Replace numeric literals with encrypted table entries.

    The returned count is the number of literal occurrences rewritten.  The
    helper and table are inserted before the anti-tamper guard, matching the
    existing native string decoder placement.
    """
    used = {
        node.id for node in _walk_names(chunk)
    }
    helper_name = _fresh_name(used, rng, "_mj_c_")
    pool_name = _fresh_name(used, rng, "_mj_k_")
    entries: list[tuple[bytes, bytes]] = []
    locations: dict[str, int] = {}
    count = 0

    def visit(node: ast.Node) -> ast.Node:
        nonlocal count
        if not isinstance(node, ast.Literal) or node.kind != "number":
            return node
        text = _numeric_text(node.value)
        if text is None:
            return node
        location = locations.get(text)
        if location is None:
            plain = text.encode("ascii")
            pad = bytes(rng.getrandbits(8) for _ in range(len(plain)))
            cipher = _pad_encrypt(plain, pad)
            if _pad_decrypt(cipher, pad) != plain:
                raise ValueError("numeric constant encryption check failed")
            entries.append((cipher, pad))
            location = len(entries)
            locations[text] = location
        count += 1
        index = ast.Literal(value=location, kind="number", raw="", line=node.line, column=node.column)
        setattr(index, "_mj_generated", True)
        return ast.Index(
            obj=ast.Name(id=pool_name, line=node.line, column=node.column),
            key=index,
            line=node.line,
            column=node.column,
        )

    transform(chunk, visit)
    if not entries:
        return 0
    entry_source = ",".join(
        f"{helper_name}({_lua_bytes(cipher)}, {_lua_bytes(pad)})"
        for cipher, pad in entries
    )
    template = _TEMPLATE.format(
        helper=helper_name,
        pool=pool_name,
        entries=entry_source,
    )
    snippet = parse(template, "<numeric-constants>", "lua")
    chunk.body.statements[0:0] = list(snippet.body.statements)
    return count


def _walk_names(chunk: ast.Chunk):
    from .astwalker import iter_nodes

    for node in iter_nodes(chunk):
        if isinstance(node, ast.Name):
            yield node
