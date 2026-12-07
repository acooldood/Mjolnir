"""Emit self-contained, encrypted Lua/Luau files."""

from __future__ import annotations

import random
from pathlib import Path

from ..security.anti_tamper import guard_source
from ..compilers.bytecode import BytecodeProgram
from .minifier import minify_lua
from ..codec.serializer import serialize_program
from ..core.version import signature


_RUNTIME_PATH = Path(__file__).with_name("runtime.lua")


def lua_bytes_parts(data: bytes, chunk_size: int = 240) -> list[str]:
    """Return escaped Lua string literals for each payload chunk."""
    return [
        '"' + "".join("\\%03d" % byte for byte in data[offset:offset + chunk_size]) + '"'
        for offset in range(0, len(data), chunk_size)
    ]


def _escape_lua_text(text: str) -> str:
    out: list[str] = []
    for char in text:
        if char == "\\":
            out.append("\\\\")
        elif char == '"':
            out.append('\\"')
        elif char == "\n":
            out.append("\\n")
        elif char == "\r":
            out.append("\\r")
        elif char == "\t":
            out.append("\\t")
        else:
            out.append(char)
    return "".join(out)


def lua_text_parts(text: str, chunk_size: int = 4000) -> list[str]:
    """Return safe Lua string literals for an ASCII payload."""
    return [
        '"' + _escape_lua_text(text[offset:offset + chunk_size]) + '"'
        for offset in range(0, len(text), chunk_size)
    ]


def lua_bytes_literal(data: bytes, chunk_size: int = 240) -> str:
    if not data:
        return '""'
    # Small literals are convenient for keys and tests.  Large payloads use
    # lua_bytes_parts instead, because Lua 5.1 rejects very long concatenation
    # chains with "chunk has too many syntax levels".
    return "..".join(lua_bytes_parts(data, chunk_size))


def marker_text(rng: random.Random, token_value: int = 0) -> str:
    """Return the decoy envelope prefix for the current build signature."""
    sig = signature(token_value)
    return "~" + sig[:2] + "C"


def _random_name(rng: random.Random, prefix: str = "mj") -> str:
    alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
    digits = "0123456789"
    body = "".join(rng.choice(alphabet + digits) for _ in range(8))
    if not (body[0].isalpha() or body[0] == "_"):
        body = rng.choice(alphabet) + body[1:]
    return f"_{prefix}_{body}"


def load_runtime_source() -> str:
    return _RUNTIME_PATH.read_text(encoding="utf-8")


_WRAPPER_KEY_ORDER = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789"
_WRAPPER_KEY_INDEX = {ch: index + 1 for index, ch in enumerate(_WRAPPER_KEY_ORDER)}


def _wrapper_key_call(name: str) -> str:
    """Return a call that rebuilds *name* from the local character table."""
    return "KS(" + ",".join(str(_WRAPPER_KEY_INDEX[ch]) for ch in name) + ")"


def _wrapper_key_concat(name: str) -> str:
    """Return a direct KC concatenation for names longer than KS supports."""
    return "..".join(f"KC[{_WRAPPER_KEY_INDEX[ch]}]" for ch in name)


def _wrapper_key_prelude() -> str:
    chars = ",".join('"%s"' % ch for ch in _WRAPPER_KEY_ORDER)
    args = "abcdefghijklmnop"
    expression = "..".join(f'(KC[{ch}] or "")' for ch in args)
    return (
        f"local KC={{{chars}}}\n"
        f"local function KS({','.join(args)})\n"
        f"  return {expression}\n"
        f"end\n"
        f"local E=(getfenv and getfenv()) or _G\n"
        f"local TYPEOF=E[{_wrapper_key_call('type')}]"
    )


def emit_obfuscated(
    payload: bytes | str,
    key: bytes,
    *,
    runtime_source: str | None = None,
    minify: bool = True,
    rng: random.Random | None = None,
    encoded: bool = False,
    string_helper: str | None = None,
    native_guard: str | None = None,
    banner: str | None = None,
    decoys: bool = True,
    token_expr: str = "0",
    token_value: int = 0,
) -> str:
    rng = rng or random.Random()
    runtime = runtime_source if runtime_source is not None else load_runtime_source()
    if minify:
        runtime = minify_lua(runtime)
    run_name = _random_name(rng, "run")
    env_name = _random_name(rng, "env")
    key_name = _random_name(rng, "key")
    dec_name = _random_name(rng, "dec") if string_helper else None
    payload_name = _random_name(rng, "dat")
    payload_parts_name = _random_name(rng, "parts")
    decoy_name = _random_name(rng, "cfg")
    decoy_key_name = _random_name(rng, "iv")
    decoy_alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    decoy_text = marker_text(rng, token_value) + "".join(rng.choice(decoy_alphabet) for _ in range(192))
    decoy_key = bytes(rng.randrange(256) for _ in range(32))
    lines: list[str] = []
    # The whole artifact is a table expression so the very first bytes are
    # return({...}); the function is invoked through [1](...) and still receives
    # the chunk varargs.
    lines.append("return({function(...)")
    if native_guard:
        lines.append(native_guard)
    lines.append(_wrapper_key_prelude())
    if dec_name:
        lines.append(f"local {run_name},{dec_name}=(function()")
    else:
        lines.append(f"local {run_name}=(function()")
    lines.append(runtime)
    lines.append("end)()")
    getfenv_expr = f"E[{_wrapper_key_call('getfenv')}]"
    lines.append(f"local {env_name}=(({getfenv_expr} and {getfenv_expr}(1)) or E)")
    lines.append(f"local table_lib={env_name}[{_wrapper_key_call('table')}] or E[{_wrapper_key_call('table')}]")
    if dec_name and string_helper:
        lines.append(f'{env_name}[{_wrapper_key_concat(string_helper)}]={dec_name}')
    lines.append(f"local {key_name}={lua_bytes_literal(key, 32)}")
    if encoded:
        if not isinstance(payload, str):
            raise TypeError("encoded payload must be text")
        parts = lua_text_parts(payload)
    else:
        if not isinstance(payload, bytes):
            raise TypeError("raw payload must be bytes")
        parts = lua_bytes_parts(payload)
    lines.append(f"local {payload_parts_name}={{")
    for part in parts:
        lines.append(f"    {part},")
    lines.append("}")
    lines.append(f"local {payload_name}=table_lib[{_wrapper_key_call('concat')}]({payload_parts_name})")
    if decoys:
        lines.append(f"local {decoy_name}=" + lua_bytes_literal(decoy_text.encode("ascii"), 96))
        lines.append(f"local {decoy_key_name}=" + lua_bytes_literal(decoy_key, 32))
        lines.append(f"if (2+2==5) and #{decoy_name}>0 and #{decoy_key_name}>0 then return end")
    lines.append(guard_source(run_name, payload_name, key_name, type_expr="TYPEOF"))
    lines.append(f"return {run_name}({payload_name},{key_name},{env_name},{token_expr},...)")
    lines.append("end})[1](...)")
    text = "\n".join(lines) + "\n"
    # Keep the required return({...}) prefix and the first statement on the
    # same physical line: no newline immediately after the opening function.
    prefix = "return({function(...)\n"
    if text.startswith(prefix):
        text = "return({function(...)" + text[len(prefix):]
    return text


def emit_program(
    program: BytecodeProgram,
    key: bytes,
    **kwargs: object,
) -> str:
    return emit_obfuscated(serialize_program(program, key), key, **kwargs)


def write_obfuscated(path: str | Path, source: str) -> None:
    Path(path).write_text(source, encoding="utf-8", newline="\n")
