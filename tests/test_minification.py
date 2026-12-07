"""Unit tests for the standalone source minifier."""

from __future__ import annotations

import contextlib
import io
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from minification import MinifyOptions, minify_source
from mjolnir.errors import MjolnirError
from minification.cli import main as minify_main


class MinifierTests(unittest.TestCase):
    def minify(self, source: str, mode: str = "lua"):
        result = minify_source(source, "case.lua", MinifyOptions(mode=mode))
        self.assertFalse(result.used_fallback)
        return result

    def run_lua(self, source: str) -> str:
        lua = ROOT / "tools" / "lua51" / "lua.exe"
        with tempfile.TemporaryDirectory() as directory:
            script = Path(directory) / "case.lua"
            script.write_text(source, encoding="utf-8")
            process = subprocess.run(
                [str(lua), str(script)],
                text=True,
                encoding="utf-8",
                capture_output=True,
                timeout=20,
            )
        self.assertEqual(process.returncode, 0, process.stderr)
        return process.stdout

    def test_removes_comments_whitespace_and_shebang(self):
        source = (
            "#!/usr/bin/lua\n"
            "-- line comment\n"
            "local value = 1  -- tail\n"
            "--[=[ block comment ]=]\n"
            "print(value)\n"
        )
        result = self.minify(source)
        self.assertNotIn("comment", result.source)
        self.assertNotIn("\n", result.source)
        self.assertNotIn("\t", result.source)
        self.assertIn("print", result.source)
        self.assertEqual(self.run_lua(result.source), "1\n")

    def test_adds_semicolons_at_every_safe_statement_boundary(self):
        source = "local a=1\nlocal b=2\nif a then b=b+1 end\nfor i=1,2 do b=b+i end\nprint(a,b)\n"
        result = self.minify(source)
        self.assertGreaterEqual(result.semicolons, 4)
        self.assertIn(";", result.source)
        self.assertNotIn("\n", result.source)
        self.assertEqual(self.run_lua(result.source), "1\t6\n")

    def test_short_names_are_tight_and_uppercase(self):
        from minification.names import _encode

        names = [_encode(i) for i in range(30)]
        self.assertEqual(names[:3], ["A", "B", "C"])
        self.assertEqual(names[25], "Z")
        self.assertEqual(names[26], "AA")
        self.assertTrue(all(name[0].isupper() for name in names))
        self.assertTrue(all(len(name) <= 2 for name in names))

    def test_renames_locals_params_and_keeps_globals(self):
        source = """
local value = 1
local function add(amount)
  local total = value + amount
  return total
end
print(add(2), value)
"""
        result = self.minify(source)
        self.assertNotIn("value", result.source)
        self.assertNotIn("amount", result.source)
        self.assertNotIn("total", result.source)
        self.assertIn("print", result.source)
        self.assertEqual(result.renamed_bindings, 4)
        self.assertEqual(self.run_lua(result.source), "3\t1\n")

    def test_shadowed_bindings_get_distinct_names(self):
        source = """
local x = 1
do
  local x = 2
  local function f() x = x + 1; return x end
  print(x, f(), f())
end
print(x)
"""
        result = self.minify(source)
        self.assertNotIn("x", result.source)
        self.assertEqual(self.run_lua(result.source), "2\t3\t4\n1\n")

    def test_upvalues_keep_binding_identity(self):
        source = """
local function counter()
  local n = 0
  return function() n = n + 1; return n end
end
local c = counter()
print(c(), c(), c())
"""
        result = self.minify(source)
        self.assertEqual(self.run_lua(result.source), "1\t2\t3\n")

    def test_implicit_method_self_is_preserved(self):
        source = """
local obj = {x = 1}
function obj:add(n)
  self.x = self.x + n
  return self.x
end
print(obj:add(4))
"""
        result = self.minify(source)
        self.assertIn("self", result.source)
        self.assertNotIn("obj", result.source)
        self.assertEqual(self.run_lua(result.source), "5\n")

    def test_fields_and_table_keys_are_not_renamed(self):
        source = """
local key = "field"
local t = {field = 1, [key] = 2}
print(t.field, t[key])
"""
        result = self.minify(source)
        self.assertIn("field", result.source)
        self.assertIn(".field", result.source)
        self.assertNotIn("key", result.source)
        self.assertEqual(self.run_lua(result.source), "2\t2\n")

    def test_labels_and_gotos_are_preserved(self):
        source = """
local n = 0
::again::
n = n + 1
if n < 2 then goto again end
print(n)
"""
        result = self.minify(source)
        self.assertIn("::again::", result.source)
        self.assertIn("goto again", result.source)

    def test_long_brackets_and_operator_boundaries(self):
        source = """
local t = {[ [[key]] ] = 1}
local a, b = 4, 5
print(a - -b, 1 .. 2, t[ [[key]] ])
"""
        result = self.minify(source)
        self.assertIn("[[key]]", result.source)
        self.assertEqual(self.run_lua(result.source), "9\t12\t1\n")

    def test_number_and_dot_boundaries(self):
        source = """
print(1 .. 2, 1.5 .. .5)
"""
        result = self.minify(source)
        self.assertEqual(self.run_lua(result.source), "12\t1.50.5\n")

    def test_luau_types_are_preserved(self):
        source = """
type Point = {x: number, y: number}
local value: Point = {x = 1, y = 2}
print(value.x + value.y)
"""
        result = self.minify(source, mode="luau")
        self.assertEqual(result.mode, "luau")
        self.assertIn("type Point", result.source)
        self.assertIn("number", result.source)
        self.assertRegex(result.source, r"local [A-Z][A-Z0-9]*:Point")

    def test_interpolation_expressions_keep_referenced_locals(self):
        source = """
local name = "world"
local n = 3
print(`hello {name} {n + 1}`)
"""
        result = self.minify(source, mode="luau")
        self.assertIn("name", result.source)
        self.assertIn("n", result.source)
        self.assertIn("`hello {name} {n + 1}`", result.source)

    def test_table_named_field_key_is_not_renamed(self):
        source = """
local x = 5
local t = {x = x}
print(t.x)
"""
        result = self.minify(source)
        self.assertEqual(self.run_lua(result.source), "5\n")

    def test_lowercase_type_alias_name_is_reserved(self):
        source = """
type point = {x: number}
local point: point = {x = 1}
print(point.x)
"""
        result = self.minify(source, mode="luau")
        self.assertIn("local point:point", result.source)

    def test_invalid_source_raises(self):
        with self.assertRaises(MjolnirError):
            minify_source("local =", "broken.lua")

    def test_no_rename_only_strips_trivia(self):
        source = "local long_name = 1\nprint(long_name)\n"
        result = minify_source(source, "case.lua", MinifyOptions(rename=False))
        self.assertEqual(result.renamed_bindings, 0)
        self.assertIn("long_name", result.source)
        self.assertNotIn("\n", result.source)
        self.assertEqual(self.run_lua(result.source), "1\n")

    def test_repeated_minification_preserves_behavior(self):
        source = """
local value = 1
local function add(n) return value + n end
print(add(2), value)
"""
        first = self.minify(source).source
        second = self.minify(first).source
        third = self.minify(second).source
        self.assertEqual(self.run_lua(first), "3\t1\n")
        self.assertEqual(self.run_lua(first), self.run_lua(second))
        self.assertEqual(self.run_lua(second), self.run_lua(third))

    def test_identifier_names_are_randomized_each_run(self):
        source = """
local value = 1
local function add(n) return value + n end
print(add(2), value)
"""
        first = self.minify(source).source
        second = self.minify(source).source
        self.assertNotEqual(first, second)
        self.assertEqual(self.run_lua(first), self.run_lua(second))

    def test_empty_and_comment_only_sources(self):
        self.assertEqual(self.minify("").source, "")
        self.assertEqual(self.minify("-- one\n--[=[ two ]=]\n").source, "")

    def test_cli_stdout(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "input.lua"
            path.write_text("local value = 2\nprint(value)\n", encoding="utf-8")
            buffer = io.StringIO()
            with contextlib.redirect_stdout(buffer):
                code = minify_main([str(path), "--stdout"])
        self.assertEqual(code, 0)
        self.assertEqual(self.run_lua(buffer.getvalue().rstrip("\n")), "2\n")


if __name__ == "__main__":
    unittest.main()
