"""Fast unit tests for Mjolnir's compiler and binary format."""

from __future__ import annotations

import unittest

from mjolnir.anti_tamper import open_sealed, verify_integrity
from mjolnir.bytecode import NUM_OPCODES, identity_opcode_map, lower_program
from mjolnir.compiler import compile_chunk
from mjolnir.core.lexer import tokenize
from mjolnir.deserializer import deserialize_plain, deserialize_program
from mjolnir.disassembler import DisassemblyOptions, format_disassembly
from mjolnir.emitter import emit_obfuscated, lua_bytes_parts
from mjolnir.errors import VerifyError
from mjolnir.minifier import minify_lua
from mjolnir.optimizer import optimize_program
from mjolnir.parser import parse
from mjolnir.pipeline import ObfuscationOptions, obfuscate_source
from mjolnir.resolver import resolve
from mjolnir.serializer import serialize_plain
from mjolnir.verifier import verify_program


SOURCE = """local function add(a, b)
  return a + b
end
local t = {x = 1, y = 2}
print(add(t.x, add(t.y, 3)))
"""


class CoreTests(unittest.TestCase):
    def build(self, source: str = SOURCE, seed: int = 123, **options):
        return obfuscate_source(
            source,
            "unit.lua",
            ObfuscationOptions(seed=seed, **options),
        )

    def test_pipeline_round_trip(self) -> None:
        result = self.build()
        program = deserialize_program(result.payload, result.key)
        verify_program(program)
        self.assertEqual(program.instruction_count(), result.bytecode.instruction_count())
        self.assertEqual(program.mode, "lua")
        self.assertEqual(program.opcode_map, result.opcode_map)
        # Functions holding native loops keep their shape (a flattened dispatcher
        # cannot preserve both loop edges), so every other function is flattened.
        self.assertGreaterEqual(result.stats['cff_functions'], result.stats['functions'] - 1)
        self.assertGreaterEqual(result.stats["cff_blocks"], result.stats["functions"])
        self.assertGreater(result.stats["superinstructions"], 0)
        self.assertTrue(result.stats["vm_handler_polymorphism"])
        self.assertEqual(sorted(result.stats["vm_handler_order"]), list(range(39)))
        self.assertEqual(sorted(result.stats["vm_handler_fused_order"]), list(range(39, 57)))
        self.assertGreater(result.stats["hidden_chunks"], 1)
        body = open_sealed(result.payload, result.key)
        # The body starts with a 32-bit VM seal, followed by the version byte.
        offset = 0
        while body[offset] & 0x80:
            offset += 1
        self.assertGreater(offset, 0)
        self.assertEqual(body[offset + 1], 2)
        self.assertEqual(
            verify_integrity(result.payload, result.key).checksum,
            verify_integrity(result.payload, result.key).checksum,
        )

    def test_final_output_is_fully_minified(self) -> None:
        result = self.build()
        self.assertNotIn("\n", result.source)
        self.assertGreater(result.stats["final_minify_saved"], 0)
        unminified = self.build(final_minify=False)
        self.assertIn("\n", unminified.source)

    def test_plain_round_trip(self) -> None:
        chunk = parse(SOURCE, "plain.lua", "lua")
        ir = optimize_program(compile_chunk(chunk, resolve(chunk)))
        program = lower_program(ir, identity_opcode_map())
        decoded = deserialize_plain(serialize_plain(program))
        verify_program(decoded)
        self.assertEqual(decoded.instruction_count(), program.instruction_count())

    def test_large_payload_is_split_for_lua_parser(self) -> None:
        data = bytes(range(256)) * 512
        parts = lua_bytes_parts(data)
        self.assertGreater(len(parts), 200)
        self.assertTrue(all(part.startswith('"') and part.endswith('"') for part in parts))
        source = emit_obfuscated(data, b"key", minify=False)
        self.assertIn("=table_lib[KS(", source)

    def test_corrupt_payload_is_rejected(self) -> None:
        result = self.build()
        damaged = bytearray(result.payload)
        damaged[-1] ^= 0xFF
        with self.assertRaises(VerifyError):
            open_sealed(bytes(damaged), result.key)

    def test_wrong_key_is_rejected(self) -> None:
        result = self.build()
        with self.assertRaises(VerifyError):
            open_sealed(result.payload, b"wrong-key")

    def test_opcode_map_is_a_permutation(self) -> None:
        first = self.build(seed=1)
        second = self.build(seed=2)
        self.assertEqual(sorted(first.opcode_map), list(range(NUM_OPCODES)))
        self.assertEqual(sorted(second.opcode_map), list(range(NUM_OPCODES)))
        self.assertNotEqual(first.opcode_map, second.opcode_map)

    def test_minifier_preserves_strings(self) -> None:
        source = 'local s = "not -- a comment"\n-- remove me\nprint(s)\n'
        output = minify_lua(source)
        self.assertIn('"not -- a comment"', output)
        self.assertNotIn("remove me", output)
        self.assertIn("print", output)

    def test_luau_contextual_type_keyword(self) -> None:
        source = 'local t = {type = "x"}\nprint(type(t), t.type)\n'
        result = self.build(source, mode="luau")
        self.assertEqual(result.mode, "luau")
        self.assertGreater(result.stats["instructions"], 0)

    def test_luau_front_end(self) -> None:
        source = """export type Point = {x: number, y: number}
local p: Point = {x = 1, y = 2}
local n = (p.x :: number) + 1
print(if n > 1 then "yes " .. n else "no")
"""
        result = obfuscate_source(
            source,
            "unit.luau",
            ObfuscationOptions(mode="luau", seed=5),
        )
        self.assertEqual(result.mode, "luau")
        verify_program(result.bytecode)

    def test_auto_luau_fallback(self) -> None:
        source = 'local name: string = "x"\nprint(name)\n'
        result = obfuscate_source(source, "auto.lua", ObfuscationOptions(seed=5))
        self.assertEqual(result.mode, "luau")

    def test_goto_front_end(self) -> None:
        source = """local i = 0
::top::
i = i + 1
if i < 3 then goto top end
print(i)
"""
        result = self.build(source)
        self.assertEqual(result.mode, "lua")
        verify_program(result.bytecode)

    def test_carriage_return_newlines_and_comments(self) -> None:
        tokens = tokenize("#!/usr/bin/lua\r-- comment\rlocal x=1\rprint(x)")
        local = next(token for token in tokens if token.raw == "local")
        printed = next(token for token in tokens if token.raw == "print")
        self.assertEqual(local.line, 3)
        self.assertEqual(printed.line, 4)

    def test_disassembly_annotations(self) -> None:
        result = self.build("local x = 1\nif x > 0 then print(x) end\n")
        text = format_disassembly(result.bytecode, DisassemblyOptions())
        self.assertIn("CONST", text)
        self.assertIn("-> L", text)
        self.assertIn("proto 0", text)

    def test_bad_key_size(self) -> None:
        with self.assertRaises(ValueError):
            ObfuscationOptions(key_size=0)
        with self.assertRaises(ValueError):
            ObfuscationOptions(key_size=257)


if __name__ == "__main__":
    unittest.main()
