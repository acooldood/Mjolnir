"""Tests for Luau binary numerals, numeric checks, and constant pooling."""

from __future__ import annotations

import re
import subprocess
import tempfile
import unittest
from pathlib import Path

from mjolnir.core.parser import parse
from mjolnir.pipeline import ObfuscationOptions, obfuscate_source
from mjolnir.transforms.numerals import (
    NumericLiteralError,
    binary_literal,
    validate_numeric_literals,
)
try:
    from lua_stub import roblox_stub
except ImportError:
    from tests.lua_stub import roblox_stub

ROOT = Path(__file__).resolve().parents[1]
LUA = ROOT / "tools" / "lua51" / "lua.exe"
_BINARY_NUMERAL = re.compile(r"0B_([01_]+)")


def _lua51_source(source: str) -> str:
    return _BINARY_NUMERAL.sub(
        lambda match: str(int(match.group(1).replace("_", ""), 2)), source
    )


class NumericFeatureTests(unittest.TestCase):
    def test_binary_literal_style_and_validation(self) -> None:
        self.assertEqual(binary_literal(12), "0B_11_00")
        self.assertEqual(binary_literal(0), "0B_0")
        self.assertEqual(validate_numeric_literals("local x=0B_11_00\n", "luau"), 1)
        with self.assertRaises(NumericLiteralError):
            validate_numeric_literals("local x=0B_11_00\n", "lua")

    @unittest.skipUnless(LUA.exists(), "bundled Lua interpreter is missing")
    def test_numeric_constants_round_trip(self) -> None:
        values = (0, 1, -4, 3.5, 0.1, 1e20, 1e-9, 9007199254740992)
        source = "print(" + ",".join(repr(value) for value in values) + ")\n"
        with tempfile.TemporaryDirectory(prefix="mjolnir_numbers_base_") as raw:
            baseline = Path(raw) / "baseline.lua"
            baseline.write_text(source, encoding="utf-8")
            expected = subprocess.run(
                [str(LUA), str(baseline)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                cwd=ROOT,
                timeout=60,
            )
        self.assertEqual(expected.returncode, 0, expected.stderr)
        for mode, suffix in (("lua", ".lua"), ("luau", ".luau")):
            with self.subTest(mode=mode):
                result = obfuscate_source(
                    source,
                    "numbers" + suffix,
                    ObfuscationOptions(mode=mode, seed=101, size_padding=False),
                )
                self.assertTrue(result.stats.get("numeric_check"))
                self.assertGreater(result.stats.get("encrypted_constants", 0), 0)
                if mode == "lua":
                    self.assertNotIn("0B_", result.source)
                else:
                    self.assertGreater(result.stats.get("luau_binary_numerals", 0), 0)
                    self.assertIn("0B_", result.source)
                parse(result.source, "artifact" + suffix, mode)
                with tempfile.TemporaryDirectory(prefix="mjolnir_numbers_") as raw:
                    path = Path(raw) / "artifact.lua"
                    path.write_text(_lua51_source(result.source), encoding="utf-8")
                    script = Path(raw) / "run.lua"
                    script.write_text(
                        roblox_stub()
                        + "assert(loadfile(" + repr(path.as_posix()) + "))()\n",
                        encoding="utf-8",
                    )
                    actual = subprocess.run(
                        [str(LUA), str(script)],
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        cwd=ROOT,
                        timeout=60,
                    )
                self.assertEqual(actual.returncode, 0, actual.stderr)
                self.assertEqual(actual.stdout, expected.stdout)

    def test_binary_numerals_leave_strings_untouched(self) -> None:
        from mjolnir.transforms.numerals import inject_luau_binary_numerals
        import random

        source = 'print("0B_11_00", 12)\n'
        output, count = inject_luau_binary_numerals(source, random.Random(1), 1.0)
        self.assertEqual(count, 1)
        self.assertIn('"0B_11_00"', output)
        self.assertIn("0B_11_00", output)


if __name__ == "__main__":
    unittest.main()