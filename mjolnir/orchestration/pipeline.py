"""High-level obfuscation pipeline driven by the direction controller."""

from __future__ import annotations

import hashlib
import random
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..security.anti_tamper import verify_integrity
from ..compilers.bytecode import NUM_OPCODES, BytecodeProgram
from ..core.errors import MjolnirError
from ..core.parser import parse
from ..codec.serializer import payload_summary, serialize_program
from ..vm.hardening import canonical_copy
from ..core.version import CODENAME, __version__
from ..direction import DirectionController, DirectionContext, parse_stage_order


@dataclass
class ObfuscationOptions:
    mode: str = "auto"
    optimize: bool = True
    shuffle_opcodes: bool = True
    minify: bool = True
    seed: int | None = None
    key_size: int = 16
    banner: str | None = None
    verify: bool = True
    cff: bool = True
    encrypt_constants: bool = True
    encrypt_strings: bool = True
    rename_identifiers: bool = True
    shuffle_registers: bool = True
    instruction_mutation: bool = True
    dead_code: bool = True
    semicolons: bool = True
    size_padding: bool = True
    hidden_payload: bool = True
    chunked_payload: bool = True
    handler_polymorphism: bool = True
    final_minify: bool = True
    luau_binary_literals: bool = True
    luau_binary_chance: float = 0.17
    decoys: bool = True
    stages: tuple[str, ...] | list[str] | str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.mode, str) or self.mode.lower() not in {"auto", "lua", "luau"}:
            raise ValueError("mode must be auto, lua, or luau")
        if (
            isinstance(self.key_size, bool)
            or not isinstance(self.key_size, int)
            or not 1 <= self.key_size <= 256
        ):
            raise ValueError("key_size must be an integer between 1 and 256 bytes")
        if self.stages is not None:
            try:
                parse_stage_order(self.stages)
            except MjolnirError as exc:
                raise ValueError(str(exc)) from exc


@dataclass
class ObfuscationResult:
    source: str
    bytecode: BytecodeProgram
    ir: object
    payload: bytes
    key: bytes
    opcode_map: list[int]
    mode: str
    stats: dict[str, Any] = field(default_factory=dict)
    fingerprint: str = ""
    hidden_payload: str = ""
    operand_mask: int = 0
    stages: list[str] = field(default_factory=list)


def make_opcode_map(rng: random.Random, shuffle: bool) -> list[int]:
    values = list(range(NUM_OPCODES))
    if shuffle:
        rng.shuffle(values)
    return values


def _parse_with_mode(source: str, filename: str, mode: str):
    requested = mode.lower()
    if requested not in {"auto", "lua", "luau"}:
        raise ValueError("mode must be auto, lua, or luau")
    if requested != "auto":
        return parse(source, filename, requested), requested
    if filename.lower().endswith(".luau"):
        return parse(source, filename, "luau"), "luau"
    try:
        return parse(source, filename, "lua"), "lua"
    except MjolnirError as first:
        try:
            return parse(source, filename, "luau"), "luau"
        except MjolnirError:
            raise first


def obfuscate_source(
    source: str,
    filename: str = "<input>",
    options: ObfuscationOptions | None = None,
) -> ObfuscationResult:
    options = options or ObfuscationOptions()
    controller = DirectionController(options.stages)
    ctx: DirectionContext = controller.run(source, filename, options, options.seed)
    program = ctx.program if ctx.program is not None else ctx.ensure_program()
    key = ctx.ensure_key()
    # The hardened layout remaps closures, so the reference payload keeps the
    # plain canonical layout.
    legacy_payload = serialize_program(canonical_copy(program), key)
    report = verify_integrity(legacy_payload, key)
    lua_source = ctx.source_out or ""
    summary = payload_summary(program)
    size_info = ctx.stats.get("size", {})
    if not isinstance(size_info, dict):
        size_info = {}
    stats = {
        **summary,
        "mode": ctx.mode,
        "source_chars": len(source),
        "source_bytes": len(source.encode("utf-8")),
        "output_chars": len(lua_source),
        "output_bytes": len(lua_source.encode("utf-8")),
        "payload_bytes": len(legacy_payload),
        "hidden_payload_chars": len(ctx.hidden or ""),
        "hidden_chunks": ctx.stats.get("hidden_chunks", 0),
        "hidden_chunked": ctx.stats.get("hidden_chunked", False),
        "vm_handler_polymorphism": ctx.stats.get("vm_handler_polymorphism", False),
        "vm_handler_order": ctx.stats.get("vm_handler_order", []),
        "vm_handler_fused_order": ctx.stats.get("vm_handler_fused_order", []),
        "operand_mask": program.operand_mask,
        "opcode_map": list(program.opcode_map),
        "opcode_shuffle": options.shuffle_opcodes,
        "stages": list(ctx.stage_order),
        "timings": ctx.stats.get("timings", {}),
        "compile_seconds": ctx.stats.get("compile_seconds", 0.0),
        "optimize_seconds": ctx.stats.get("optimize_seconds", 0.0),
        "lower_seconds": ctx.stats.get("lower_seconds", 0.0),
        "verify_seconds": ctx.stats.get("verify_seconds", 0.0),
        "cff_functions": ctx.stats.get("cff_functions", 0),
        "cff_blocks": ctx.stats.get("cff_blocks", 0),
        "cff_tree_functions": ctx.stats.get("cff_tree_functions", 0),
        "cff_hybrid_functions": ctx.stats.get("cff_hybrid_functions", 0),
        "cff_linear_functions": ctx.stats.get("cff_linear_functions", 0),
        "cff_offset_functions": ctx.stats.get("cff_offset_functions", 0),
        "bytecode_instructions_final": ctx.stats.get("bytecode_instructions_final", 0),
        "anti_tamper_ast": ctx.stats.get("anti_tamper_ast", False),
        "anti_tamper_mode": ctx.stats.get("anti_tamper_mode", ctx.mode),
        "anti_tamper_statements": ctx.stats.get("anti_tamper_statements", 0),
        "encrypted_constants": ctx.stats.get("encrypted_constants", 0),
        "encrypted_strings": ctx.stats.get("encrypted_strings", 0),
        "string_cipher": ctx.stats.get("string_cipher", "none"),
        "string_plaintext_bytes": ctx.stats.get("string_plaintext_bytes", 0),
        "string_pool_bytes": ctx.stats.get("string_pool_bytes", 0),
        "unique_encrypted_strings": ctx.stats.get("unique_encrypted_strings", 0),
        "string_cache_reuse": ctx.stats.get("string_cache_reuse", 0),
        "string_decoder": ctx.stats.get("string_decoder", ""),
        "string_pools": ctx.stats.get("string_pools", 0),
        "string_fragments": ctx.stats.get("string_fragments", 0),
        "string_key_shares": ctx.stats.get("string_key_shares", 0),
        "numeric_check": ctx.stats.get("numeric_check", False),
        "luau_binary_numerals": ctx.stats.get("luau_binary_numerals", 0),
        "renamed_tokens": ctx.stats.get("renamed_tokens", 0),
        "dead_functions": ctx.stats.get("dead_functions", 0),
        "dead_blocks": ctx.stats.get("dead_blocks", 0),
        "semicolons": ctx.stats.get("semicolons", 0),
        "final_minify_saved": ctx.stats.get("final_minify_saved", 0),
        "final_minify_renamed": ctx.stats.get("final_minify_renamed", 0),
        "plain_bytes": ctx.stats.get("plain_bytes", 0),
        "compression_bytes": ctx.stats.get("compression_bytes", 0),
        "compression_ratio": ctx.stats.get("compression_ratio", 0.0),
        "compression_format": ctx.stats.get("compression_format", "deflate"),
        "lz77_bytes": ctx.stats.get("lz77_bytes", 0),
        "size": size_info,
        "size_ratio": size_info.get("size_ratio", 0.0),
        "size_target_met": size_info.get("size_target_met", True),
        "version": __version__,
        "codename": CODENAME,
        "fingerprint": report.fingerprint,
        "sha256": hashlib.sha256(lua_source.encode("utf-8")).hexdigest(),
    }
    return ObfuscationResult(
        source=lua_source,
        bytecode=program,
        ir=ctx.ir,
        payload=legacy_payload,
        key=key,
        opcode_map=list(program.opcode_map),
        mode=ctx.mode,
        stats=stats,
        fingerprint=report.fingerprint,
        hidden_payload=ctx.hidden or "",
        operand_mask=program.operand_mask,
        stages=list(ctx.stage_order),
    )


def obfuscate_file(
    input_path: str | Path,
    output_path: str | Path,
    options: ObfuscationOptions | None = None,
) -> ObfuscationResult:
    source = Path(input_path).read_text(encoding="utf-8")
    result = obfuscate_source(source, str(input_path), options)
    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(result.source, encoding="utf-8", newline="\n")
    return result
