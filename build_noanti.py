
"""Build a Luau artifact without the anti-tamper stage (diagnostic only)."""
from __future__ import annotations

import sys
from pathlib import Path

import mjolnir.direction as direction
from mjolnir.pipeline import ObfuscationOptions, obfuscate_source
from mjolnir.security.crypto import rc4


def _no_anti_tamper(ctx) -> None:
    ctx.ensure_key()
    ctx.token_value = 0
    ctx.token_name = "0"
    ctx.encoded_key = rc4(ctx.ensure_key(), b"0")
    ctx.stats["anti_tamper"] = False
    ctx.stats["anti_tamper_mode"] = ctx.mode
    ctx.stats["anti_tamper_statements"] = 0


def main() -> int:
    if len(sys.argv) < 3:
        print("usage: python build_noanti.py INPUT.lua OUTPUT.luau [seed]")
        return 2
    seed = int(sys.argv[3]) if len(sys.argv) > 3 else 2026
    src = Path(sys.argv[1])
    out = Path(sys.argv[2])
    original = direction.STAGES["anti_tamper"]
    direction.STAGES["anti_tamper"] = _no_anti_tamper
    try:
        result = obfuscate_source(
            src.read_text(encoding="utf-8"),
            src.name,
            ObfuscationOptions(seed=seed, mode="luau"),
        )
    finally:
        direction.STAGES["anti_tamper"] = original
    out.write_text(result.source, encoding="utf-8", newline="\n")
    data = out.read_bytes()
    assert data.startswith(b"return({function(...)"), data[:24]
    assert b"\n" not in data, "not single line"
    print(out.as_posix(), "bytes", len(data), "head", data[:24].decode())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
