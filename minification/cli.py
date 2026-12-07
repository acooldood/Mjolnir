"""Command line interface for the standalone source minifier."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from mjolnir.errors import MjolnirError

from .api import MinifyOptions, minify_source


def _eprint(message: str = "") -> None:
    print(message, file=sys.stderr)


def _default_output(path: str) -> Path:
    source_path = Path(path)
    suffix = source_path.suffix or ".lua"
    return source_path.with_name(source_path.stem + ".min" + suffix)


def _read_source(path: str) -> tuple[str, str]:
    if path == "-":
        return sys.stdin.read(), "<stdin>"
    source_path = Path(path)
    return source_path.read_text(encoding="utf-8"), str(source_path)


def _write_output(path: str, text: str) -> None:
    if path == "-":
        sys.stdout.write(text)
        return
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8", newline="")


def cmd_minify(args: argparse.Namespace) -> int:
    source, filename = _read_source(args.input)
    result = minify_source(
        source,
        filename,
        MinifyOptions(
            mode=args.mode,
            rename=not args.no_rename,
            semicolons=not args.no_semicolons,
        ),
    )
    if args.stdout:
        output = "-"
    elif args.output:
        output = args.output
    elif args.input == "-":
        output = "-"
    else:
        output = str(_default_output(args.input))
    _write_output(output, result.source)

    if args.json:
        print(
            json.dumps(
                {
                    "input": filename,
                    "output": output,
                    "mode": result.mode,
                    "input_chars": result.input_chars,
                    "output_chars": result.output_chars,
                    "saved_chars": result.saved_chars,
                    "tokens": result.token_count,
                    "renamed_bindings": result.renamed_bindings,
                    "renamed_tokens": result.renamed_tokens,
                    "fallback_spacing": result.used_fallback,
                    "semicolons": result.semicolons,
                },
                indent=2,
                sort_keys=True,
            ),
            file=sys.stderr,
        )
    elif not args.quiet and output != "-":
        _eprint(
            f"[mjolnir-minify] wrote {output}  mode={result.mode}  "
            f"{result.input_chars} -> {result.output_chars} chars  "
            f"renamed={result.renamed_bindings} bindings"
        )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mjolnir-minify",
        description="Remove comments/whitespace and rename local bindings in Lua or Luau source.",
    )
    parser.add_argument("input", help="source file, or - for stdin")
    parser.add_argument("-o", "--output", help="output file (default: <name>.min.<ext>)")
    parser.add_argument("--stdout", action="store_true", help="write minified source to stdout")
    parser.add_argument("--mode", choices=["auto", "lua", "luau"], default="auto")
    parser.add_argument("--no-rename", action="store_true", help="only remove trivia, keep identifiers")
    parser.add_argument("--no-semicolons", action="store_true", help="do not add statement semicolons")
    parser.add_argument("--json", action="store_true", help="print statistics as JSON")
    parser.add_argument("--quiet", action="store_true", help="suppress the size summary")
    parser.add_argument("--debug", action="store_true", help="show Python tracebacks")
    parser.set_defaults(func=cmd_minify)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except KeyboardInterrupt:
        _eprint("mjolnir-minify: interrupted")
        return 130
    except (MjolnirError, OSError, UnicodeError, ValueError) as exc:
        if args.debug:
            raise
        _eprint(f"mjolnir-minify: error: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
