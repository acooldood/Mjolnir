"""End-to-end tests for the standalone Lua/Luau source minifier."""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from minification import MinifyOptions, minify_source
from mjolnir.pipeline import ObfuscationOptions, obfuscate_source
from run_tests import CASES, LUAU_CASES, find_lua


def run_lua(lua: Path, script: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(lua), str(script)],
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        timeout=30,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", action="append", help="only run a named Lua or Luau case")
    parser.add_argument("--seed", type=int, default=17)
    parser.add_argument("--keep", action="store_true")
    parser.add_argument("--no-luau", action="store_true")
    parser.add_argument("--no-rename", action="store_true", help="only remove whitespace/comments")
    args = parser.parse_args(argv)

    lua = find_lua()
    output_dir = ROOT / "tests" / "_min_out"
    output_dir.mkdir(exist_ok=True)
    options = MinifyOptions(rename=not args.no_rename)

    if args.case:
        requested = list(dict.fromkeys(args.case))
        unknown = [name for name in requested if name not in CASES and name not in LUAU_CASES]
        lua_names = [name for name in requested if name in CASES]
        luau_names = [] if args.no_luau else [name for name in requested if name in LUAU_CASES]
    else:
        unknown = []
        lua_names = list(CASES)
        luau_names = [] if args.no_luau else list(LUAU_CASES)

    failures = 0
    total = len(lua_names) + len(luau_names) + len(unknown)
    for name in unknown:
        print(f"[?] unknown case {name}")
        failures += 1

    for name in lua_names:
        source = CASES[name].strip() + "\n"
        original = output_dir / f"{name}.lua"
        minified = output_dir / f"{name}.min.lua"
        original.write_text(source, encoding="utf-8")
        try:
            result = minify_source(source, f"{name}.lua", options)
        except Exception as exc:
            failures += 1
            print(f"[!] {name}: minification failed: {type(exc).__name__}: {exc}")
            continue
        minified.write_text(result.source, encoding="utf-8")
        before = run_lua(lua, original)
        after = run_lua(lua, minified)
        if before.returncode != 0 or after.returncode != 0 or before.stdout != after.stdout:
            failures += 1
            print(f"[!] {name}: output mismatch or runtime failure")
            if before.stderr:
                print(f"    original: {before.stderr.strip()}")
            if after.stderr:
                print(f"    minified: {after.stderr.strip()}")
            continue
        print(
            f"[ok] {name:<20} {result.output_chars:5} chars  "
            f"renamed={result.renamed_bindings:<3} fallback={result.used_fallback}"
        )

    for name in luau_names:
        source, expected = LUAU_CASES[name]
        try:
            result = minify_source(source.strip() + "\n", f"{name}.luau", MinifyOptions(mode="luau", rename=not args.no_rename))
            generated = obfuscate_source(
                result.source,
                f"{name}.min.luau",
                ObfuscationOptions(mode="luau", seed=args.seed),
            )
        except Exception as exc:
            failures += 1
            print(f"[!] luau:{name}: {type(exc).__name__}: {exc}")
            continue
        script = output_dir / f"{name}.luau.obf.lua"
        script.write_text(generated.source, encoding="utf-8")
        after = run_lua(lua, script)
        if after.returncode != 0 or after.stdout != expected:
            failures += 1
            print(f"[!] luau:{name}: output mismatch or runtime failure")
            if after.stderr:
                print(f"    minified: {after.stderr.strip()}")
            continue
        print(
            f"[ok-luau] {name:<18} {result.output_chars:5} chars  "
            f"renamed={result.renamed_bindings:<3} fallback={result.used_fallback}"
        )

    print(f"\n{total - failures}/{total} passed")
    if args.keep or failures:
        print(f"kept outputs in {output_dir}")
    else:
        shutil.rmtree(output_dir, ignore_errors=True)
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
