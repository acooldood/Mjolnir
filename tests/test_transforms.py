"""Transformation and runtime regression tests for the overhauled pipeline."""

from __future__ import annotations

import random
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

from mjolnir.codec.compression import (
    base85_decode,
    base85_encode,
    deflate_compress,
    deflate_decompress,
    lz77_compress,
    lz77_decompress,
)
from mjolnir.codec.payload import (
    CHUNKED_PREFIX,
    HIDDEN_PREFIX,
    decode_hidden,
    encode_hidden,
    hidden_chunk_count,
    SLASH_PREFIX,
    slash_decode,
    slash_encode,
)
from mjolnir.compilers.bytecode import lower_program
from mjolnir.compilers.compiler import compile_chunk
from mjolnir.core.errors import DeserializeError
from mjolnir.core.parser import parse
try:
    from lua_stub import roblox_stub
except ImportError:
    from tests.lua_stub import roblox_stub
from mjolnir.core.resolver import resolve
from mjolnir.direction import parse_stage_order
from mjolnir.pipeline import ObfuscationOptions, obfuscate_source
from mjolnir.transforms.astwalker import iter_nodes
from mjolnir.transforms.rename import rename_identifiers
from mjolnir.transforms.size import apply_size_padding

ROOT = Path(__file__).resolve().parents[1]
LUA = ROOT / "tools" / "lua51" / "lua.exe"
_BINARY_NUMERAL = re.compile(r"0B_([01_]+)")


def _lua51_source(source: str) -> str:
    return _BINARY_NUMERAL.sub(
        lambda match: str(int(match.group(1).replace("_", ""), 2)), source
    )


def run_lua(path: Path) -> subprocess.CompletedProcess[str]:
    source = path.read_text(encoding="utf-8")
    if "0B_" in source:
        path.write_text(_lua51_source(source), encoding="utf-8")
    return subprocess.run(
        [str(LUA), str(path)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        cwd=ROOT,
        timeout=60,
    )


class CompressionTests(unittest.TestCase):
    def test_lz77_round_trip_shapes(self) -> None:
        for data in (b"", b"a", b"abcabcabc" * 4, bytes(range(256)) * 3, b"x" * 2048):
            with self.subTest(length=len(data)):
                self.assertEqual(lz77_decompress(lz77_compress(data)), data)

    def test_deflate_round_trip_shapes(self) -> None:
        for data in (b"", b"a", b"abcabcabc" * 40, bytes(range(256)) * 9, b"x" * 4096):
            with self.subTest(length=len(data)):
                self.assertEqual(deflate_decompress(deflate_compress(data)), data)
                self.assertLess(len(deflate_compress(data)), len(data) + 8)

    def test_base85_round_trip_shapes(self) -> None:
        for data in (b"", b"a", b"abcd", b"abcde", bytes(range(256)) * 2):
            with self.subTest(length=len(data)):
                self.assertEqual(base85_decode(base85_encode(data)), data)

    def test_base85_alphabet_is_lua_safe(self) -> None:
        encoded = base85_encode(bytes(range(256)) * 4)
        self.assertTrue(encoded)
        self.assertTrue(all(33 <= ord(ch) <= 126 for ch in encoded))
        self.assertNotIn('"', encoded)
        self.assertNotIn("\\", encoded)
        self.assertNotIn("~", encoded)

    def test_hidden_payload_marker_and_round_trip(self) -> None:
        self.assertTrue(HIDDEN_PREFIX.startswith("~"))
        self.assertTrue(CHUNKED_PREFIX.startswith("~"))
        chunk = parse("print(42)", "x.lua")
        program = lower_program(compile_chunk(chunk, resolve(chunk)))
        hidden = encode_hidden(program, b"0123456789abcdef", rng=random.Random(4))
        self.assertTrue(hidden.startswith(CHUNKED_PREFIX))
        # Chunks carry a slash-token Base85 stream: two digits per "/xy" token.
        chunks = hidden[6 + 2 * hidden_chunk_count(hidden):]
        first_length = int(chunks[:4], 16)
        stream = chunks[12:12 + first_length]
        self.assertTrue(stream.startswith(SLASH_PREFIX + "/"))
        self.assertGreater(stream.count("/"), 2)
        self.assertGreater(hidden_chunk_count(hidden), 1)
        decoded = decode_hidden(hidden, b"0123456789abcdef")
        self.assertEqual(decoded.instruction_count(), program.instruction_count())
        legacy = encode_hidden(program, b"0123456789abcdef", chunked=False)
        self.assertTrue(legacy.startswith(HIDDEN_PREFIX))
        self.assertEqual(decode_hidden(legacy, b"0123456789abcdef").instruction_count(), program.instruction_count())
        damaged = hidden[:-1] + ("A" if hidden[-1] != "A" else "B")
        with self.assertRaises(DeserializeError):
            decode_hidden(damaged, b"0123456789abcdef")


class StageTests(unittest.TestCase):
    def test_stage_dependencies_and_aliases(self) -> None:
        order = parse_stage_order("cff,final")
        self.assertEqual(order[-1], "final_output")
        self.assertLess(order.index("anti_tamper"), order.index("constant_encryption"))
        self.assertLess(order.index("virtualization"), order.index("control_flow_flattening"))
        self.assertLess(order.index("custom_bytecode_compilation"), order.index("instruction_mutation"))
        self.assertLess(order.index("dead_code_injection"), order.index("control_flow_flattening"))
        self.assertLess(order.index("lz77_compression"), order.index("base85_encoding"))
        self.assertEqual(parse_stage_order("deflate")[-1], "lz77_compression")
        self.assertEqual(
            parse_stage_order("final"),
            [
                "anti_tamper",
                "constant_encryption",
                "string_encryption",
                "identifier_renaming",
                "virtualization",
                "dead_code_injection",
                "custom_bytecode_compilation",
                "instruction_mutation",
                "lz77_compression",
                "base85_encoding",
                "final_output",
            ],
        )
        self.assertEqual(parse_stage_order("strings,rename")[:3], ["anti_tamper", "string_encryption", "identifier_renaming"])

    def test_unknown_stage_is_rejected(self) -> None:
        with self.assertRaises(Exception):
            parse_stage_order("cff,does-not-exist,final")

    def test_size_padding_target(self) -> None:
        source = "local x = 1\n" * 6000
        padded, info = apply_size_padding(source, len(source), random.Random(2))
        self.assertGreater(len(padded), len(source))
        self.assertEqual(info["size_ratio"], 4.8)
        self.assertEqual(len(padded.encode("utf-8")), int(len(source) * 4.8))
        self.assertTrue(info["size_target_met"])
        self.assertNotIn("--", padded)
        self.assertNotIn("Mjolnir", padded)
        self.assertNotIn("error(", padded)
        self.assertEqual(info["padding_kind"], "cff")
        self.assertIn("function(AP,AZ,AT,B0,B6", padded)
        self.assertNotIn("A_", padded)
        self.assertNotIn("a_", padded)
        self.assertIn("if AP==15", padded)
        self.assertIn("elseif AP==16", padded)
        self.assertGreater(info["cff_padding_functions"], 0)

    def test_size_padding_applies_below_old_threshold(self) -> None:
        source = "local x = 1\n" * 2000
        padded, info = apply_size_padding(source, len(source), random.Random(4))
        self.assertEqual(len(padded.encode("utf-8")), int(len(source) * 4.8))
        self.assertEqual(info["size_ratio"], 4.8)
        self.assertTrue(info["size_target_met"])
        self.assertEqual(info["padding_kind"], "cff")


    def test_size_padding_does_not_split_native_guard(self) -> None:
        source = (
            "return({function(...)"
            "local A,B=pcall(function()"
            + "local C=1;" * 20
            + "end);if not A or not B then return end;"
            "local R,S=(function()"
            + "local T=1;" * 100
            + "end)()"
            + "local U=2;" * 4000
        )
        padded, info = apply_size_padding(source, 60_000, random.Random(7))
        boundary = padded.index("=(function()")
        self.assertNotIn("do local F={", padded[:boundary])
        self.assertGreater(padded.count("do local F={"), 1)
        self.assertTrue(info["size_target_met"])

    def test_size_padding_preserves_wrapper_prefix(self) -> None:
        source = "return({function(...)\n" + ("local X=1;" * 1000) + "\nend})[1](...)\n"
        padded, info = apply_size_padding(source, 60_000, random.Random(3))
        self.assertTrue(padded.startswith("return({function(...)"))
        self.assertFalse(padded.startswith("return({function(...)\n"))
        self.assertTrue(info["size_target_met"])
        self.assertEqual(info["padding_kind"], "cff")
        self.assertGreater(info["cff_padding_blocks"], 1)
        self.assertGreater(padded.count("do local F={"), 1)

    def test_rename_function_names_are_deterministic(self) -> None:
        source = "local function outer()\n local function inner() return 1 end\n return inner()\nend\nprint(outer())\n"
        names = []
        for _ in range(2):
            chunk = parse(source, "rename.lua")
            info = resolve(chunk)
            rename_identifiers(chunk, info, random.Random(1))
            from mjolnir.core import ast
            labels = [
                node.fn_info.name
                for node in iter_nodes(chunk)
                if isinstance(node, ast.FunctionExpr) and node.fn_info and not node.fn_info.is_main
            ]
            names.append(labels)
        self.assertEqual(names[0], names[1])
        self.assertTrue(all(name.startswith("F") for name in names[0]))

    def test_legacy_payload_still_runs(self) -> None:
        source = "local x = 41 + 1\nprint(\"legacy\", x)\n"
        with tempfile.TemporaryDirectory(prefix="mjolnir_legacy_") as raw:
            directory = Path(raw)
            result = obfuscate_source(source, "legacy.lua", ObfuscationOptions(seed=9, hidden_payload=False))
            output = directory / "legacy.lua"
            output.write_text(result.source, encoding="utf-8")
            actual = run_lua(output)
            self.assertEqual(actual.returncode, 0, actual.stderr)
            self.assertEqual(actual.stdout.strip(), "legacy\t42")

    def test_implicit_self_is_renamed(self) -> None:
        source = "local t={v=3}\nfunction t:m(x) return self.v+x end\nprint(t:m(4))\n"
        chunk = parse(source, "self.lua")
        info = resolve(chunk)
        rename_identifiers(chunk, info, random.Random(1))
        from mjolnir.core import ast
        methods = [node for node in iter_nodes(chunk) if isinstance(node, ast.FunctionExpr)]
        self.assertEqual(len(methods), 1)
        self.assertNotIn("self", methods[0].params)
        names = [node.id for node in iter_nodes(chunk) if isinstance(node, ast.Name)]
        self.assertNotIn("self", names)


ADVANCED = r"""
local calls = 0
local function nextv(v)
    calls = calls + 1
    return v
end
local function classify(n)
    local out = 0
    if n < 0 then
        out = -1
    elseif n == 0 then
        out = 0
    else
        if n % 2 == 0 and (n > 2 or not nextv(false)) then
            out = 2
        else
            out = 3
        end
    end
    return out
end
local total = 0
for i = -2, 6 do
    total = total + classify(i)
end
local j = 0
while true do
    j = j + 1
    if j >= 5 then break end
end
repeat
    j = j - 1
until j <= 1 or nextv(false)
local parts = {}
for _, value in ipairs({"a", "b", "c"}) do
    parts[#parts + 1] = value
end
local function multi(a, b, ...)
    local x, y = a + b, a * b
    return x, y, ...
end
local x, y, z = multi(3, 4, "z")
print(total, j, calls, table.concat(parts, ""), x, y, z)
"""


class RuntimeTests(unittest.TestCase):
    @unittest.skipUnless(LUA.exists(), "bundled Lua interpreter is missing")
    def test_long_bracket_strings_normalize_newlines(self) -> None:
        source = (
            "local a=[=[\r\nx]=]\n"
            "local b=[=[x\r\ny]=]\n"
            "local c=[=[\n\rx]=]\n"
            "local d=[=[x\n\ry]=]\n"
            "print(#a,#b,string.byte(b,2),string.byte(b,3),#c,#d)\n"
        )
        with tempfile.TemporaryDirectory(prefix="mjolnir_newline_string_") as raw:
            directory = Path(raw)
            baseline = directory / "expected.lua"
            baseline.write_bytes(source.encode("utf-8"))
            expected = run_lua(baseline)
            self.assertEqual(expected.returncode, 0, expected.stderr)
            result = obfuscate_source(source, "newlines.lua", ObfuscationOptions(seed=35))
            output = directory / "actual.lua"
            output.write_text(result.source, encoding="utf-8")
            actual = run_lua(output)
        self.assertEqual(actual.returncode, 0, actual.stderr)
        self.assertEqual(actual.stdout, expected.stdout)

    @unittest.skipUnless(LUA.exists(), "bundled Lua interpreter is missing")
    def test_luau_interpolation_ignores_braces_in_long_comments(self) -> None:
        source = (
            "local n=3; print(`value {1 --[[ } ]] + n}`)\n"
            "print(`value {1 /* } */ + n}`)\n"
        )
        result = obfuscate_source(
            source,
            "comment_interpolation.luau",
            ObfuscationOptions(mode="luau", seed=34, cff=False, dead_code=False, size_padding=False),
        )
        with tempfile.TemporaryDirectory(prefix="mjolnir_interp_comment_") as raw:
            output = Path(raw) / "actual.lua"
            output.write_text(_lua51_source(result.source), encoding="utf-8")
            script = Path(raw) / "run.lua"
            script.write_text(
                roblox_stub()
                + "assert(loadfile(" + repr(output.as_posix()) + "))()\n",
                encoding="utf-8",
            )
            actual = run_lua(script)
        self.assertEqual(actual.returncode, 0, actual.stderr)
        self.assertEqual(actual.stdout, "value 4\nvalue 4\n")

    @unittest.skipUnless(LUA.exists(), "bundled Lua interpreter is missing")
    def test_advanced_control_flow_matches_with_and_without_cff(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mjolnir_cff_") as raw:
            directory = Path(raw)
            expected_path = directory / "expected.lua"
            expected_path.write_text(ADVANCED, encoding="utf-8")
            expected = run_lua(expected_path)
            self.assertEqual(expected.returncode, 0, expected.stderr)
            for cff in (True, False):
                with self.subTest(cff=cff):
                    result = obfuscate_source(ADVANCED, "advanced.lua", ObfuscationOptions(seed=11, cff=cff))
                    output = directory / f"advanced_{int(cff)}.lua"
                    output.write_text(result.source, encoding="utf-8")
                    actual = run_lua(output)
                    self.assertEqual(actual.returncode, 0, actual.stderr)
                    self.assertEqual(actual.stdout, expected.stdout)
                    if cff:
                        self.assertGreaterEqual(result.stats.get("cff_functions", 0), 2)

    @unittest.skipUnless(LUA.exists(), "bundled Lua interpreter is missing")
    def test_renaming_never_shadows_a_free_global(self) -> None:
        source = "local first = 1\ndo local second = 2\n print(a, first, second) end\nprint(a, first)\n"
        with tempfile.TemporaryDirectory(prefix="mjolnir_rename_") as raw:
            directory = Path(raw)
            baseline = directory / "expected.lua"
            baseline.write_text(source, encoding="utf-8")
            expected = run_lua(baseline)
            self.assertEqual(expected.returncode, 0, expected.stderr)
            result = obfuscate_source(source, "rename.lua", ObfuscationOptions(seed=13))
            output = directory / "actual.lua"
            output.write_text(result.source, encoding="utf-8")
            actual = run_lua(output)
            self.assertEqual(actual.returncode, 0, actual.stderr)
            self.assertEqual(actual.stdout, expected.stdout)

    @unittest.skipUnless(LUA.exists(), "bundled Lua interpreter is missing")
    def test_cff_handles_an_empty_tail_label(self) -> None:
        source = (
            "local i = 0\n"
            "::top::\n"
            "i = i + 1\n"
            "if i < 3 then goto top end\n"
            "::done::\n"
            "print(i)\n"
        )
        with tempfile.TemporaryDirectory(prefix="mjolnir_tail_") as raw:
            directory = Path(raw)
            result = obfuscate_source(source, "tail.lua", ObfuscationOptions(seed=17))
            output = directory / "tail.lua"
            output.write_text(result.source, encoding="utf-8")
            actual = run_lua(output)
            self.assertEqual(actual.returncode, 0, actual.stderr)
            self.assertEqual(actual.stdout.strip(), "3")

    @unittest.skipUnless(LUA.exists(), "bundled Lua interpreter is missing")
    def test_large_integer_folding_uses_lua_double_precision(self) -> None:
        source = (
            "local a = 9007199254740993\n"
            "local b = 9007199254740992\n"
            "print(a == b)\n"
            "print(string.format('%.0f', 9007199254740993 + 1))\n"
            "print(string.format('%.0f', 9007199254740995 % 3))\n"
        )
        with tempfile.TemporaryDirectory(prefix="mjolnir_integer_fold_") as raw:
            directory = Path(raw)
            baseline = directory / "expected.lua"
            baseline.write_text(source, encoding="utf-8")
            expected = run_lua(baseline)
            self.assertEqual(expected.returncode, 0, expected.stderr)
            result = obfuscate_source(
                source,
                "integer.lua",
                ObfuscationOptions(
                    seed=21,
                    encrypt_constants=False,
                    cff=False,
                    dead_code=False,
                    size_padding=False,
                ),
            )
            output = directory / "actual.lua"
            output.write_text(result.source, encoding="utf-8")
            actual = run_lua(output)
            self.assertEqual(actual.returncode, 0, actual.stderr)
            self.assertEqual(actual.stdout, expected.stdout)

    @unittest.skipUnless(LUA.exists(), "bundled Lua interpreter is missing")
    def test_float_constants_are_bit_exact(self) -> None:
        source = "".join([
            "local values = {0.1, 0.2, 0.3, 1/3, -0.0, 1e300, 1e-300, 3.141592653589793}\n",
            "for i = 1, #values do print(values[i] == ({0.1,0.2,0.3,1/3,-0.0,1e300,1e-300,3.141592653589793})[i]) end\n",
        ])
        with tempfile.TemporaryDirectory(prefix="mjolnir_float_") as raw:
            directory = Path(raw)
            baseline = directory / "expected.lua"
            baseline.write_text(source, encoding="utf-8")
            expected = run_lua(baseline)
            self.assertEqual(expected.returncode, 0, expected.stderr)
            result = obfuscate_source(source, "float.lua", ObfuscationOptions(seed=12))
            output = directory / "float.lua"
            output.write_text(result.source, encoding="utf-8")
            actual = run_lua(output)
            self.assertEqual(actual.returncode, 0, actual.stderr)
            self.assertEqual(actual.stdout, expected.stdout)


if __name__ == "__main__":
    unittest.main()


class SlashTokenTests(unittest.TestCase):
    def test_round_trip(self) -> None:
        for text in ("72x424", "a", "xx", "abcdefg"):
            encoded = slash_encode(text)
            self.assertTrue(encoded.startswith(SLASH_PREFIX + "/"))
            self.assertEqual(slash_decode(encoded), text)

    def test_tokens_are_two_digits(self) -> None:
        self.assertEqual(slash_encode("abcdefg"), SLASH_PREFIX + "/ab/cd/ef/g")

    def test_rejects_bad_streams(self) -> None:
        for bad in (SLASH_PREFIX, SLASH_PREFIX + "ab", SLASH_PREFIX + "/ab/"):
            with self.assertRaises(ValueError):
                slash_decode(bad)
