"""ChaCha20 string-encryption tests."""

from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path

from mjolnir.pipeline import ObfuscationOptions, obfuscate_source
from mjolnir.security.chacha import chacha20_block, chacha20_xor

ROOT = Path(__file__).resolve().parents[1]
LUA = ROOT / "tools" / "lua51" / "lua.exe"


class ChaCha20Tests(unittest.TestCase):
    def test_rfc8439_block_vector(self) -> None:
        key = bytes(range(32))
        nonce = bytes.fromhex("000000090000004a00000000")
        expected = bytes.fromhex(
            "10f1e7e4d13b5915500fdd1fa32071c4"
            "c7d1f4c733c068030422aa9ac3d46c4e"
            "d2826446079faa0914c2d705d98b02a2"
            "b5129cd1de164eb9cbd083e8a2503c4e"
        )
        self.assertEqual(chacha20_block(key, nonce, 1), expected)

    def test_xor_round_trip(self) -> None:
        key = bytes(range(32))
        nonce = bytes(range(12))
        for length in (0, 1, 63, 64, 65, 513):
            data = bytes((index * 37 + 11) & 0xFF for index in range(length))
            with self.subTest(length=length):
                cipher = chacha20_xor(data, key, nonce)
                self.assertEqual(len(cipher), len(data))
                self.assertEqual(chacha20_xor(cipher, key, nonce), data)
                if length:
                    self.assertNotEqual(cipher, data)


class StringEncryptionTests(unittest.TestCase):
    def test_pipeline_deduplicates_and_hides_literals(self) -> None:
        marker = "unique-literal-4c2e9a7b"
        source = "\n".join(['local a = "%s"' % marker, "print(a)"] + ['print("%s")' % marker for _ in range(8)])
        result = obfuscate_source(source, "strings.lua", ObfuscationOptions(seed=5, cff=False))
        self.assertEqual(result.stats["string_cipher"], "chacha20-xor-256")
        self.assertGreater(result.stats["encrypted_strings"], 8)
        self.assertLess(result.stats["unique_encrypted_strings"], result.stats["encrypted_strings"])
        self.assertGreaterEqual(result.stats["string_cache_reuse"], 8)
        self.assertLessEqual(result.stats["string_pool_bytes"], result.stats["string_plaintext_bytes"])
        self.assertNotIn(marker, result.source)
        self.assertTrue(result.source.startswith("return({function(...)"))
        self.assertFalse(result.source.startswith("return({function(...)\n"))

    def test_long_and_binary_literals_run(self) -> None:
        source = (
            'local a = string.rep("AB12", 50)\n'
            "print(#a, a:sub(1, 8), a:sub(-8))\n"
            'print("", #"")\n'
            'print("a\\0b", #"a\\0b")\n'
            'print(("same"):rep(3))\n'
        )
        result = obfuscate_source(source, "long.lua", ObfuscationOptions(seed=6, cff=False))
        with tempfile.TemporaryDirectory(prefix="mjolnir_strings_") as raw:
            directory = Path(raw)
            original = directory / "original.lua"
            obfuscated = directory / "obfuscated.lua"
            original.write_text(source, encoding="utf-8", newline="\n")
            obfuscated.write_text(result.source, encoding="utf-8", newline="\n")
            expected = subprocess.run(
                [str(LUA), str(original)], capture_output=True, text=True, encoding="utf-8", cwd=ROOT, timeout=60
            )
            actual = subprocess.run(
                [str(LUA), str(obfuscated)], capture_output=True, text=True, encoding="utf-8", cwd=ROOT, timeout=60
            )
            self.assertEqual(actual.returncode, 0, actual.stderr)
            self.assertEqual(actual.stdout, expected.stdout)

    def test_strings_are_split_across_multiple_pools(self) -> None:
        markers = ["vault-%02d-%s" % (index, "x" * 40) for index in range(30)]
        source = "\n".join('print("%s")' % marker for marker in markers)
        result = obfuscate_source(source, "vault.lua", ObfuscationOptions(seed=9, cff=False))
        self.assertGreaterEqual(result.stats["string_pools"], 2)
        self.assertGreater(result.stats["string_fragments"], result.stats["string_pools"])
        self.assertNotIn(markers[0], result.source)
        with tempfile.TemporaryDirectory(prefix="mjolnir_vault_") as raw:
            directory = Path(raw)
            original = directory / "original.lua"
            obfuscated = directory / "obfuscated.lua"
            original.write_text(source, encoding="utf-8", newline="\n")
            obfuscated.write_text(result.source, encoding="utf-8", newline="\n")
            expected = subprocess.run(
                [str(LUA), str(original)], capture_output=True, text=True, encoding="utf-8", cwd=ROOT, timeout=60
            )
            actual = subprocess.run(
                [str(LUA), str(obfuscated)], capture_output=True, text=True, encoding="utf-8", cwd=ROOT, timeout=60
            )
            self.assertEqual(actual.returncode, 0, actual.stderr)
            self.assertEqual(actual.stdout, expected.stdout)


if __name__ == "__main__":
    unittest.main()
