"""Public API for the standalone Lua/Luau source minifier."""

from __future__ import annotations

import random
from dataclasses import dataclass
from pathlib import Path

from .assembler import assemble
from .errors import MinifyError
from .frontend import parse_source, tokenize_source
from .scopes import RenamePlan, plan_renames


@dataclass
class MinifyOptions:
    mode: str = "auto"
    rename: bool = True
    semicolons: bool = True
    seed: int | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.mode, str) or self.mode.lower() not in {"auto", "lua", "luau"}:
            raise ValueError("mode must be auto, lua, or luau")
        self.mode = self.mode.lower()


@dataclass
class MinifyResult:
    source: str
    mode: str
    input_chars: int
    output_chars: int
    saved_chars: int
    token_count: int
    renamed_bindings: int
    renamed_tokens: int
    used_fallback: bool
    semicolons: int = 0


def minify_source(
    source: str,
    filename: str = "<input>",
    options: MinifyOptions | None = None,
) -> MinifyResult:
    """Minify a complete Lua or Luau source string."""
    if not isinstance(source, str):
        raise TypeError("source must be a string")
    opts = options or MinifyOptions()
    if opts.rename:
        front = parse_source(source, filename, opts.mode)
        plan = plan_renames(
        front.chunk, front.info, front.tokens, front.type_names,
        rng=random.Random(opts.seed) if opts.seed is not None else None,
    )
        tokens = front.tokens
        mode = front.mode
    else:
        tokens, mode = tokenize_source(source, filename, opts.mode)
        plan = RenamePlan()
    assembly = assemble(tokens, plan.replacements, mode)
    output = assembly.text
    semicolons = 0
    if opts.semicolons and output:
        # This pass is deliberately after token minimization: adding a semicolon
        # at every statement boundary is safe, and it never rewrites CFF filler
        # because size padding is emitted later.
        from mjolnir.transforms.syntax import inject_semicolons

        output, semicolons = inject_semicolons(output, random.Random(0), 1.0, mode)
    return MinifyResult(
        source=output,
        mode=mode,
        input_chars=len(source),
        output_chars=len(output),
        saved_chars=len(source) - len(output),
        token_count=assembly.token_count,
        renamed_bindings=plan.renamed_bindings,
        renamed_tokens=plan.renamed_tokens,
        used_fallback=assembly.used_fallback,
        semicolons=semicolons,
    )


def minify_file(
    input_path: str | Path,
    output_path: str | Path,
    options: MinifyOptions | None = None,
) -> MinifyResult:
    source_path = Path(input_path)
    output = Path(output_path)
    result = minify_source(
        source_path.read_text(encoding="utf-8"),
        str(source_path),
        options,
    )
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(result.source, encoding="utf-8", newline="")
    return result
