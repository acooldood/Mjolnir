"""CLI smoke tests, including generated-output execution."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from mjolnir.pipeline import ObfuscationOptions, obfuscate_source


ROOT = Path(__file__).resolve().parents[1]
LUA = ROOT / "tools" / "lua51" / "lua.exe"


def run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "mjolnir", *args],
        cwd=str(ROOT),
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        timeout=60,
    )


class CliTests(unittest.TestCase):
    def test_version(self) -> None:
        result = run_cli("version")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("mjolnir 1.0.0", result.stdout)

    def test_build_and_run(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "sample.lua"
            target = Path(tmp) / "sample.obf.lua"
            source.write_text(
                "local function twice(x) return x * 2 end\nprint(twice(21))\n",
                encoding="utf-8",
            )
            result = run_cli("build", str(source), "-o", str(target), "--seed", "11")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(target.exists())
            executed = subprocess.run(
                [str(LUA), str(target)],
                cwd=tmp,
                text=True,
                encoding="utf-8",
                errors="replace",
                capture_output=True,
                timeout=30,
            )
            self.assertEqual(executed.returncode, 0, executed.stderr)
            self.assertEqual(executed.stdout, "42\n")

    def test_minify_and_run(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "sample.lua"
            target = Path(tmp) / "sample.min.lua"
            source.write_text(
                "local function twice(x) return x * 2 end\nprint(twice(21))\n",
                encoding="utf-8",
            )
            result = run_cli("minify", str(source))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(target.exists())
            text = target.read_text(encoding="utf-8")
            self.assertNotIn("\n", text)
            self.assertNotIn("twice", text)
            executed = subprocess.run(
                [str(LUA), str(target)],
                cwd=tmp,
                text=True,
                encoding="utf-8",
                errors="replace",
                capture_output=True,
                timeout=30,
            )
            self.assertEqual(executed.returncode, 0, executed.stderr)
            self.assertEqual(executed.stdout, "42\n")

    def test_payload_inspect(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            result = obfuscate_source(
                "print(1 + 2)\n",
                "sample.lua",
                ObfuscationOptions(seed=9),
            )
            payload_path = Path(tmp) / "sample.mjvm"
            payload_path.write_bytes(result.payload)
            report = run_cli(
                "inspect",
                str(payload_path),
                "--payload",
                "--key-hex",
                result.key.hex(),
                "--json",
            )
            self.assertEqual(report.returncode, 0, report.stderr)
            data = json.loads(report.stdout)
            self.assertTrue(data["encrypted"])
            self.assertEqual(data["instructions"], result.stats["instructions"])


if __name__ == "__main__":
    unittest.main()
