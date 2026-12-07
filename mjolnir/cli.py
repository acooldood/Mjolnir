"""Command line interface for the Mjolnir obfuscator."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .security.anti_tamper import verify_integrity
from .compilers.bytecode import BytecodeProgram
from .inspection.disassembler import (
    DisassemblyOptions,
    disassemble_payload,
    disassemble_source,
    format_disassembly,
    load_disassembly,
)
from .core.errors import MjolnirError
from .compilers.ir import format_ir
from .orchestration.pipeline import ObfuscationOptions, obfuscate_source
from .core.version import BYTECODE_VERSION, CODENAME, __version__
from minification import MinifyOptions, minify_source


PAYLOAD_SUFFIXES = {".mjvm", ".mj", ".mjv", ".payload", ".bin"}


def _eprint(message: str = "") -> None:
    print(message, file=sys.stderr)


def _read_source(path: str) -> tuple[str, str]:
    if path == "-":
        return sys.stdin.read(), "<stdin>"
    source_path = Path(path)
    return source_path.read_text(encoding="utf-8"), str(source_path)


def _default_output(path: str) -> Path:
    source_path = Path(path)
    return source_path.with_name(source_path.stem + ".obf.lua")


def _default_minified_output(path: str) -> Path:
    source_path = Path(path)
    suffix = source_path.suffix or ".lua"
    return source_path.with_name(source_path.stem + ".min" + suffix)


def _write_output(path: str, text: str) -> None:
    if path == "-":
        sys.stdout.write(text)
        if not text.endswith("\n"):
            sys.stdout.write("\n")
        return
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8", newline="\n")


def parse_key(value: str) -> bytes:
    cleaned = value.strip().replace(" ", "").replace("_", "").replace(":", "")
    if cleaned.lower().startswith("0x"):
        cleaned = cleaned[2:]
    if not cleaned:
        raise ValueError("key cannot be empty")
    if len(cleaned) % 2:
        raise ValueError("key hex must contain an even number of digits")
    try:
        key = bytes.fromhex(cleaned)
    except ValueError as exc:
        raise ValueError("key must be hexadecimal") from exc
    if not key:
        raise ValueError("key cannot be empty")
    return key


def _program_summary(program: BytecodeProgram) -> dict[str, Any]:
    constants = sum(len(fn.constants) for fn in program.functions)
    return {
        "filename": program.filename,
        "mode": program.mode,
        "functions": len(program.functions),
        "instructions": program.instruction_count(),
        "constants": constants,
        "operand_mask": program.operand_mask,
        "opcode_map": program.opcode_map,
    }


def _print_summary(program: BytecodeProgram) -> None:
    summary = _program_summary(program)
    _eprint(
        f"[mjolnir] {summary['mode']}  functions={summary['functions']}  "
        f"instructions={summary['instructions']}  constants={summary['constants']}"
    )


def cmd_build(args: argparse.Namespace) -> int:
    source, filename = _read_source(args.input)
    options = ObfuscationOptions(
        mode=args.mode,
        optimize=not args.no_optimize,
        shuffle_opcodes=not args.no_shuffle,
        minify=not args.no_minify,
        seed=args.seed,
        key_size=args.key_size,
        banner=args.banner,
        verify=not args.no_verify,
        cff=not args.no_cff,
        encrypt_constants=not args.no_encrypt_constants,
        encrypt_strings=not args.no_encrypt_strings,
        rename_identifiers=not args.no_rename,
        instruction_mutation=not args.no_instruction_mutation,
        dead_code=not args.no_dead_code,
        semicolons=not args.no_semicolons,
        size_padding=not args.no_size_padding,
        luau_binary_literals=not args.no_luau_binary,
        luau_binary_chance=args.luau_binary_chance,
        hidden_payload=not args.no_hidden_payload,
        final_minify=not args.no_final_minify,
        stages=args.stages.split(",") if args.stages else None,
    )
    result = obfuscate_source(source, filename, options)
    output = "-" if args.stdout else (args.output or str(_default_output(args.input)))
    if args.input == "-" and not args.output:
        output = "-"
    _write_output(output, result.source)

    if args.json or args.stats:
        payload = dict(result.stats)
        payload["output"] = output
        if args.json:
            print(json.dumps(payload, indent=2, sort_keys=True), file=sys.stderr)
        if args.stats:
            if args.stats == "-":
                print(json.dumps(payload, indent=2, sort_keys=True), file=sys.stderr)
            else:
                stats_path = Path(args.stats)
                stats_path.parent.mkdir(parents=True, exist_ok=True)
                stats_path.write_text(
                    json.dumps(payload, indent=2, sort_keys=True) + "\n",
                    encoding="utf-8",
                )
    elif output != "-":
        _eprint(
            f"[mjolnir] wrote {output}  mode={result.mode}  "
            f"instructions={result.stats['instructions']}  "
            f"payload={result.stats['payload_bytes']} bytes  "
            f"fingerprint={result.fingerprint}"
        )
    if args.disasm:
        print(format_disassembly(result.bytecode), file=sys.stderr)
    if args.ir:
        ir_text = format_ir(result.ir)
        if args.ir == "-":
            print(ir_text, file=sys.stderr)
        else:
            _write_output(args.ir, ir_text)
    return 0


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
        output = str(_default_minified_output(args.input))
    _write_output(output, result.source)

    if args.json:
        payload = {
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
        }
        print(json.dumps(payload, indent=2, sort_keys=True), file=sys.stderr)
    elif not args.quiet and output != "-":
        _eprint(
            f"[mjolnir] minified {output}  mode={result.mode}  "
            f"{result.input_chars} -> {result.output_chars} chars  "
            f"renamed={result.renamed_bindings} bindings"
        )
    return 0


def _load_program(args: argparse.Namespace) -> BytecodeProgram:
    key = parse_key(args.key_hex) if args.key_hex else None
    if args.input == "-":
        if args.payload:
            if key is None:
                raise ValueError("--payload on stdin requires --key-hex")
            return disassemble_payload(sys.stdin.buffer.read(), key)
        return disassemble_source(
            sys.stdin.read(), "<stdin>", args.mode, optimize=not args.no_optimize
        )
    if args.payload:
        if key is None:
            raise ValueError("--payload requires --key-hex")
        return disassemble_payload(Path(args.input).read_bytes(), key)
    return load_disassembly(
        args.input,
        key,
        args.mode,
        optimize=not args.no_optimize,
    )


def cmd_disasm(args: argparse.Namespace) -> int:
    program = _load_program(args)
    options = DisassemblyOptions(
        show_constants=not args.no_constants,
        annotations=not args.raw,
        show_raw=args.raw,
    )
    text = format_disassembly(program, options)
    _write_output(args.output, text)
    return 0


def cmd_inspect(args: argparse.Namespace) -> int:
    key = parse_key(args.key_hex) if args.key_hex else None
    payload_mode = args.payload or (
        args.input != "-" and Path(args.input).suffix.lower() in PAYLOAD_SUFFIXES
    )
    data: dict[str, Any]
    if payload_mode:
        if key is None:
            raise ValueError("inspecting an encrypted payload requires --key-hex")
        raw = sys.stdin.buffer.read() if args.input == "-" else Path(args.input).read_bytes()
        report = verify_integrity(raw, key)
        program = disassemble_payload(raw, key)
        data = {
            **_program_summary(program),
            "payload_bytes": len(raw),
            "checksum": f"{report.checksum:08x}",
            "fingerprint": report.fingerprint,
            "encrypted": True,
        }
    else:
        if args.input == "-":
            source, filename = sys.stdin.read(), "<stdin>"
        else:
            source, filename = _read_source(args.input)
        program = disassemble_source(
            source,
            filename,
            args.mode,
            optimize=not args.no_optimize,
        )
        data = {**_program_summary(program), "encrypted": False}
    if args.json:
        print(json.dumps(data, indent=2, sort_keys=True))
    else:
        for key_name, value in data.items():
            print(f"{key_name}: {value}")
    return 0


def cmd_version(_args: argparse.Namespace) -> int:
    print(f"mjolnir {__version__} ({CODENAME})  bytecode v{BYTECODE_VERSION}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mjolnir",
        description="Mjolnir: a custom Lua/Luau bytecode VM obfuscator.",
    )
    parser.add_argument("--debug", action="store_true", help="show Python tracebacks")
    parser.add_argument(
        "--version",
        action="version",
        version=f"mjolnir {__version__} ({CODENAME})",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    build = subparsers.add_parser(
        "build",
        aliases=["obfuscate", "compile"],
        help="compile and encrypt a Lua/Luau source file",
    )
    build.add_argument("input", help="source file, or - for stdin")
    build.add_argument("-o", "--output", help="output file (default: <name>.obf.lua)")
    build.add_argument("--stdout", action="store_true", help="write generated Lua to stdout")
    build.add_argument("--mode", choices=["auto", "lua", "luau"], default="auto")
    build.add_argument("--seed", type=int, default=None, help="seed for deterministic transform/opcode choices")
    build.add_argument("--key-size", type=int, default=16, help="RC4 key size in bytes")
    build.add_argument("--banner", default=None, help="deprecated and ignored; banner injection has been removed")
    build.add_argument("--no-optimize", action="store_true")
    build.add_argument("--no-shuffle", action="store_true")
    build.add_argument("--no-minify", action="store_true", help="do not minify the embedded VM runtime")
    build.add_argument("--no-verify", action="store_true", help=argparse.SUPPRESS)
    build.add_argument("--no-cff", action="store_true", help="disable control-flow flattening")
    build.add_argument("--no-encrypt-constants", action="store_true", help="disable constant encryption")
    build.add_argument("--no-encrypt-strings", action="store_true", help="disable string encryption")
    build.add_argument("--no-rename", action="store_true", help="disable identifier renaming")
    build.add_argument("--no-instruction-mutation", action="store_true", help="disable operand masking")
    build.add_argument("--no-dead-code", action="store_true", help="disable dead-code injection")
    build.add_argument("--no-semicolons", action="store_true", help="disable semicolon noise")
    build.add_argument("--no-size-padding", action="store_true", help="disable exact 4.8x size padding")
    build.add_argument("--no-luau-binary", action="store_true", help="disable Luau binary numeral rewriting")
    build.add_argument(
        "--luau-binary-chance",
        type=float,
        default=0.17,
        help="chance of rewriting a Luau integer literal as binary (default: 0.17)",
    )
    build.add_argument("--no-hidden-payload", action="store_true", help="use the legacy RC4 payload envelope")
    build.add_argument(
        "--no-final-minify",
        action="store_true",
        help="keep formatting in the emitted wrapper instead of fully minifying it",
    )
    build.add_argument(
        "--stages",
        default=None,
        help="comma-separated transformation order (e.g. cff,lz77,base85,final_output)",
    )
    build.add_argument("--json", action="store_true", help="print build statistics as JSON")
    build.add_argument("--stats", metavar="PATH", help="write build statistics to a JSON file")
    build.add_argument("--disasm", action="store_true", help="print generated bytecode to stderr")
    build.add_argument("--ir", metavar="PATH", help="write stack IR to PATH (or - for stderr)")
    build.set_defaults(func=cmd_build)

    minify = subparsers.add_parser(
        "minify",
        help="remove comments/whitespace and rename local bindings",
    )
    minify.add_argument("input", help="source file, or - for stdin")
    minify.add_argument("-o", "--output", help="output file (default: <name>.min.<ext>)")
    minify.add_argument("--stdout", action="store_true", help="write minified source to stdout")
    minify.add_argument("--mode", choices=["auto", "lua", "luau"], default="auto")
    minify.add_argument("--no-rename", action="store_true", help="only remove trivia")
    minify.add_argument("--no-semicolons", action="store_true", help="do not add statement semicolons")
    minify.add_argument("--json", action="store_true", help="print statistics as JSON")
    minify.add_argument("--quiet", action="store_true", help="suppress the size summary")
    minify.set_defaults(func=cmd_minify)

    disasm = subparsers.add_parser("disasm", help="disassemble source or an encrypted payload")
    disasm.add_argument("input", help="source/payload file, or - for stdin")
    disasm.add_argument("-o", "--output", default="-", help="output file (default: stdout)")
    disasm.add_argument("--mode", choices=["auto", "lua", "luau"], default="auto")
    disasm.add_argument("--key-hex", help="payload key as hexadecimal")
    disasm.add_argument("--payload", action="store_true", help="force encrypted payload input")
    disasm.add_argument("--no-optimize", action="store_true")
    disasm.add_argument("--no-constants", action="store_true")
    disasm.add_argument("--raw", action="store_true", help="disable operand annotations")
    disasm.set_defaults(func=cmd_disasm)

    inspect = subparsers.add_parser("inspect", help="show bytecode summary and payload integrity")
    inspect.add_argument("input", help="source/payload file, or - for stdin")
    inspect.add_argument("--mode", choices=["auto", "lua", "luau"], default="auto")
    inspect.add_argument("--key-hex", help="payload key as hexadecimal")
    inspect.add_argument("--payload", action="store_true", help="force encrypted payload input")
    inspect.add_argument("--no-optimize", action="store_true")
    inspect.add_argument("--json", action="store_true")
    inspect.set_defaults(func=cmd_inspect)

    version = subparsers.add_parser("version", help="print version information")
    version.set_defaults(func=cmd_version)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except KeyboardInterrupt:
        _eprint("mjolnir: interrupted")
        return 130
    except (MjolnirError, OSError, UnicodeError, ValueError) as exc:
        if getattr(args, "debug", False):
            raise
        _eprint(f"mjolnir: error: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
