"""Regression tests for VM error hiding and deflate edge cases."""

from __future__ import annotations

import re
import subprocess
import tempfile
import unittest
from pathlib import Path

from mjolnir.pipeline import ObfuscationOptions, obfuscate_source
from mjolnir.security.anti_tamper import guard_source, luau_native_guard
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


def _prepare_lua51(path: Path) -> None:
    if path.parent == ROOT:
        return
    for candidate in path.parent.glob("*.lua"):
        source = candidate.read_text(encoding="utf-8")
        if "0B_" in source:
            candidate.write_text(_lua51_source(source), encoding="utf-8")


def _run(path: Path) -> subprocess.CompletedProcess[str]:
    _prepare_lua51(path)
    return subprocess.run(
        [str(LUA), str(path)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        cwd=ROOT,
        timeout=60,
    )


def _fixed_code(symbol: int) -> tuple[int, int]:
    if symbol <= 143:
        return 0x30 + symbol, 8
    if symbol <= 255:
        return 0x190 + symbol - 144, 9
    if symbol <= 279:
        return symbol - 256, 7
    return 0xC0 + symbol - 280, 8


class _Bits:
    def __init__(self) -> None:
        self.out = bytearray()
        self.value = 0
        self.count = 0

    def bits(self, value: int, count: int, msb: bool = False) -> None:
        for index in range(count):
            if msb:
                bit = (value >> (count - 1 - index)) & 1
            else:
                bit = (value >> index) & 1
            self.value |= bit << self.count
            self.count += 1
            if self.count == 8:
                self.out.append(self.value)
                self.value = 0
                self.count = 0

    def align(self) -> None:
        if self.count:
            self.out.append(self.value)
            self.value = 0
            self.count = 0

    def symbol(self, symbol: int) -> None:
        value, count = _fixed_code(symbol)
        self.bits(value, count, msb=True)


def _stored_then_fixed() -> bytes:
    bits = _Bits()
    # Final=0, BTYPE=00 (stored), padded to the next byte.
    bits.bits(0, 1)
    bits.bits(0, 2)
    bits.align()
    payload = b"XYZ"
    bits.out += len(payload).to_bytes(2, "little")
    bits.out += ((~len(payload)) & 0xFFFF).to_bytes(2, "little")
    bits.out += payload
    # Final=1, BTYPE=01 (fixed Huffman): "AB" then copy 3 bytes at distance 5.
    bits.bits(1, 1)
    bits.bits(1, 2)
    for char in b"AB":
        bits.symbol(char)
    bits.symbol(257)  # length 3, no extra bits
    bits.bits(4, 5, msb=True)  # fixed distance code 4: base 5
    bits.bits(0, 1)            # one extra bit -> distance 5
    bits.symbol(256)  # end of block
    bits.align()
    return bytes(bits.out)


class VmAuditTests(unittest.TestCase):
    def test_runtime_hides_script_errors(self) -> None:
        result = obfuscate_source(
            'error("leak-marker")\n',
            "error_probe.lua",
            ObfuscationOptions(seed=17),
        )
        with tempfile.TemporaryDirectory(prefix="mjolnir_error_") as raw:
            output = Path(raw) / "error_probe.lua"
            output.write_text(result.source, encoding="utf-8")
            actual = _run(output)
        self.assertEqual(actual.returncode, 0, actual.stderr)
        combined = actual.stdout + actual.stderr
        self.assertNotIn("leak-marker", combined)
        self.assertNotIn("Mjolnir", combined)
        self.assertNotIn("traceback", combined.lower())

    def test_runtime_hides_bad_payloads(self) -> None:
        script = (
            "local R=assert(loadfile('mjolnir/vm/runtime.lua'))()\n"
            "local ok, value=pcall(R, 'not-a-payload', 'k')\n"
            "print(ok, value==nil)\n"
        )
        with tempfile.TemporaryDirectory(prefix="mjolnir_bad_") as raw:
            output = Path(raw) / "bad.lua"
            output.write_text(script, encoding="utf-8")
            actual = _run(output)
        self.assertEqual(actual.returncode, 0, actual.stderr)
        self.assertEqual(actual.stdout.strip(), "true\ttrue")
        self.assertEqual(actual.stderr, "")

    def test_deflate_stored_block_then_backreference(self) -> None:
        raw = _stored_then_fixed()
        with tempfile.TemporaryDirectory(prefix="mjolnir_inflate_") as tmp:
            directory = Path(tmp)
            stream = directory / "stream.bin"
            stream.write_bytes(raw)
            script = directory / "inflate.lua"
            script.write_text(
                "local R=assert(loadfile('mjolnir/vm/runtime.lua'))()\n"
                "local inflate\n"
                "for i=1,30 do local n,v=debug.getupvalue(R,i); "
                "if n=='inflate' then inflate=v; break end end\n"
                "local f=assert(io.open(" + repr(stream.as_posix()) + ", 'rb'))\n"
                "local data=f:read('*a'); f:close()\n"
                "local out=inflate(data)\n"
                "io.write(out)\n",
                encoding="utf-8",
            )
            actual = _run(script)
        self.assertEqual(actual.returncode, 0, actual.stderr)
        self.assertEqual(actual.stdout, "XYZABXYZ")

    def test_wrapper_preserves_multiple_returns(self) -> None:
        result = obfuscate_source(
            "return 1, nil, 3\n",
            "returns.lua",
            ObfuscationOptions(seed=19),
        )
        with tempfile.TemporaryDirectory(prefix="mjolnir_returns_") as raw:
            directory = Path(raw)
            output = directory / "returns.lua"
            output.write_text(result.source, encoding="utf-8")
            script = directory / "check.lua"
            script.write_text(
                "local f=assert(loadfile(" + repr(output.as_posix()) + "))\n"
                "local a,b,c= f()\n"
                "print(a==1, b==nil, c==3, select('#', f()))\n",
                encoding="utf-8",
            )
            actual = _run(script)
        self.assertEqual(actual.returncode, 0, actual.stderr)
        self.assertEqual(actual.stdout.strip(), "true\ttrue\ttrue\t3")


    def test_anti_tamper_guard_injects_no_banner(self) -> None:
        from mjolnir.core import ast
        from mjolnir.core.parser import parse
        from mjolnir.security.anti_tamper import inject_anti_tamper

        for mode in ("lua", "luau"):
            chunk = parse("print('ok')", "guard.lua", mode)
            count = inject_anti_tamper(chunk, mode)
            self.assertEqual(count, 2)
            first = chunk.body.statements[0]
            self.assertFalse(
                isinstance(first, ast.LocalStmt) and first.names == ["MJOLNIR"]
            )

    def test_anti_tamper_output_is_encrypted_and_guarded(self) -> None:
        from mjolnir.security.anti_tamper import BANNER

        result = obfuscate_source(
            "print('guard-ok')\n",
            "guard.luau",
            ObfuscationOptions(seed=23, mode="luau"),
        )
        self.assertTrue(result.source.startswith("return({function(...)"))
        self.assertFalse(result.source.startswith("return({function(...)\n"))
        self.assertNotIn(BANNER, result.source)
        self.assertNotIn("lunefs", result.source)
        self.assertTrue(result.stats.get("anti_tamper_ast"))
        self.assertEqual(result.stats.get("anti_tamper_statements"), 2)
        with tempfile.TemporaryDirectory(prefix="mjolnir_guard_") as raw:
            directory = Path(raw)
            output = directory / "guard.lua"
            output.write_text(result.source, encoding="utf-8")
            script = directory / "run.lua"
            script.write_text(
                roblox_stub()
                + "assert(loadfile(" + repr(output.as_posix()) + "))()\n",
                encoding="utf-8",
            )
            actual = _run(script)
        self.assertEqual(actual.returncode, 0, actual.stderr)
        self.assertEqual(actual.stdout.strip(), "guard-ok")

    def _run_with_player(self, username: str, extra: str = "") -> subprocess.CompletedProcess[str]:
        result = obfuscate_source(
            "print('ALLOWED')\n",
            "players.luau",
            ObfuscationOptions(seed=29, mode="luau"),
        )
        with tempfile.TemporaryDirectory(prefix="mjolnir_players_") as raw:
            directory = Path(raw)
            output = directory / "players.lua"
            output.write_text(result.source, encoding="utf-8")
            script = directory / "mock.lua"
            script.write_text(
                roblox_stub(username=username, extra=extra)
                + "assert(loadfile(" + repr(output.as_posix()) + "))()\n",
                encoding="utf-8",
            )
            return _run(script)


    def _run_with_client(self, is_client: bool) -> subprocess.CompletedProcess[str]:
        result = obfuscate_source(
            "print('ALLOWED')\n",
            "client.luau",
            ObfuscationOptions(seed=31, mode="luau"),
        )
        with tempfile.TemporaryDirectory(prefix="mjolnir_client_") as raw:
            directory = Path(raw)
            output = directory / "client.lua"
            output.write_text(result.source, encoding="utf-8")
            script = directory / "mock.lua"
            script.write_text(
                roblox_stub(client=is_client, server=not is_client)
                + "assert(loadfile(" + repr(output.as_posix()) + "))()\n",
                encoding="utf-8",
            )
            return _run(script)

    def test_luau_artifact_rejects_non_roblox_host(self) -> None:
        result = obfuscate_source(
            "print('SHOULD_NOT_RUN')\n",
            "plain.luau",
            ObfuscationOptions(seed=41, mode="luau", size_padding=False),
        )
        with tempfile.TemporaryDirectory(prefix="mjolnir_plain_") as raw:
            output = Path(raw) / "plain.lua"
            output.write_text(result.source, encoding="utf-8")
            actual = _run(output)
        self.assertEqual(actual.returncode, 0, actual.stderr)
        self.assertEqual(actual.stdout, "")
        self.assertEqual(actual.stderr, "")

    def test_luau_guard_blocks_server_context(self) -> None:
        actual = self._run_with_client(False)
        self.assertEqual(actual.returncode, 0, actual.stderr)
        self.assertEqual(actual.stdout, "")
        self.assertEqual(actual.stderr, "")

    def test_luau_guard_allows_studio_without_user_id(self) -> None:
        result = obfuscate_source(
            "print('STUDIO_OK')\n",
            "studio.luau",
            ObfuscationOptions(seed=37, mode="luau"),
        )
        with tempfile.TemporaryDirectory(prefix="mjolnir_studio_") as raw:
            directory = Path(raw)
            output = directory / "studio.lua"
            output.write_text(result.source, encoding="utf-8")
            script = directory / "mock.lua"
            script.write_text(
                roblox_stub(studio=True, user_id=None, place_id=0, game_id=0, job_id="")
                + "assert(loadfile(" + repr(output.as_posix()) + "))()\n",
                encoding="utf-8",
            )
            actual = _run(script)
        self.assertEqual(actual.returncode, 0, actual.stderr)
        self.assertEqual(actual.stdout.strip(), "STUDIO_OK")
    def test_luau_guard_blocks_lunefs_player(self) -> None:
        actual = self._run_with_player("lunefs")
        self.assertEqual(actual.returncode, 0, actual.stderr)
        self.assertEqual(actual.stdout, "")
        self.assertEqual(actual.stderr, "")

    def test_luau_guard_allows_normal_player(self) -> None:
        actual = self._run_with_player("normal_player")
        self.assertEqual(actual.returncode, 0, actual.stderr)
        self.assertEqual(actual.stdout.strip(), "ALLOWED")

    def test_luau_guard_allows_executor_globals(self) -> None:
        actual = self._run_with_player("normal_player", "getgenv=function() end\n")
        self.assertEqual(actual.returncode, 0, actual.stderr)
        self.assertEqual(actual.stdout.strip(), "ALLOWED")

    def test_luau_guard_runs_with_roblox_instance_semantics(self) -> None:
        result = obfuscate_source(
            "print('ROBLOX_OK')\n",
            "roblox.luau",
            ObfuscationOptions(seed=43, mode="luau", size_padding=False),
        )
        with tempfile.TemporaryDirectory(prefix="mjolnir_roblox_") as raw:
            directory = Path(raw)
            output = directory / "roblox.lua"
            output.write_text(result.source, encoding="utf-8")
            script = directory / "mock.lua"
            script.write_text(
                roblox_stub(faithful=True)
                + "assert(loadfile(" + repr(output.as_posix()) + "))()\n",
                encoding="utf-8",
            )
            actual = _run(script)
        self.assertEqual(actual.returncode, 0, actual.stderr)
        self.assertEqual(actual.stdout.strip(), "ROBLOX_OK")

    def test_luau_guard_runs_in_executor_proxy_environment(self) -> None:
        result = obfuscate_source(
            "print('EXECUTOR_OK')\n",
            "executor.luau",
            ObfuscationOptions(seed=44, mode="luau", size_padding=False),
        )
        with tempfile.TemporaryDirectory(prefix="mjolnir_executor_") as raw:
            directory = Path(raw)
            output = directory / "executor.lua"
            output.write_text(result.source, encoding="utf-8")
            script = directory / "mock.lua"
            script.write_text(
                roblox_stub(faithful=True, executor=True)
                + "assert(loadfile(" + repr(output.as_posix()) + "))()\n",
                encoding="utf-8",
            )
            actual = _run(script)
        self.assertEqual(actual.returncode, 0, actual.stderr)
        self.assertEqual(actual.stdout.strip(), "EXECUTOR_OK")

    def test_runtime_source_has_no_readable_vm_errors(self) -> None:
        from mjolnir.vm.emitter import load_runtime_source

        source = load_runtime_source()
        self.assertNotIn("Mjolnir VM", source)
        self.assertNotIn("damaged build", source)
        self.assertNotIn('error("Mjolnir', source)
        self.assertNotIn("error", source)

    def test_guard_does_not_leak_diagnostics(self) -> None:
        guard = guard_source("run", "payload", "key")
        self.assertNotIn("Mjolnir", guard)
        self.assertNotIn("error(", guard)
        self.assertIn("then return end", guard)

    def test_luau_guard_hides_roblox_semantics(self) -> None:
        guard = luau_native_guard()
        for token in (
            "ClassName", "DataModel", "return game;", "return workspace;",
            "gethook", "string.byte", "Q(", "68,97,116,97",
        ):
            self.assertNotIn(token, guard)


if __name__ == "__main__":
    unittest.main()
