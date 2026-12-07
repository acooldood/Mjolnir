"""Direction controller: dependency-aware, reorderable transformation stages."""

from __future__ import annotations

from dataclasses import dataclass, field
import random
import time
from typing import Callable

from .codec.payload import chunked_prefix, encode_hidden, hidden_chunk_count
from .codec.compression import deflate_compress
from .codec.serializer import serialize_plain, serialize_program
from .compilers.bytecode import NUM_OPCODES, BytecodeProgram, lower_program
from .compilers.compiler import compile_chunk
from .compilers.ir import IRProgram
from .compilers.optimizer import optimize_program
from .compilers.verifier import verify_program
from .security.crypto import rc4
from .core.errors import MjolnirError
from .core.parser import parse
from .core.resolver import randomize_local_slots, resolve, resolve_all
from .transforms.constants import encrypt_numeric_constants
from .transforms.strings import encrypt_string_literals
from .transforms.rename import rename_identifiers
from .transforms.cff import flatten_program
from .transforms.deadcode import inject_dead_code
from .transforms.syntax import inject_semicolons
from .transforms.size import SIZE_RATIO_TOLERANCE, SIZE_TARGET_RATIO, apply_size_padding
from .vm.emitter import emit_obfuscated
from .vm.hardening import attach_program_secrets


class DirectionError(MjolnirError):
    pass


DEFAULT_ORDER = (
    "anti_tamper",
    "constant_encryption",
    "string_encryption",
    "identifier_renaming",
    "virtualization",
    "custom_bytecode_compilation",
    "dead_code_injection",
    "control_flow_flattening",
    "instruction_mutation",
    "lz77_compression",
    "base85_encoding",
    "final_output",
)

ALIASES = {
    "anti": "anti_tamper",
    "anti-tamper": "anti_tamper",
    "anti_tamper": "anti_tamper",
    "constants": "constant_encryption",
    "constant-encryption": "constant_encryption",
    "constant_encryption": "constant_encryption",
    "strings": "string_encryption",
    "string-encryption": "string_encryption",
    "string_encryption": "string_encryption",
    "rename": "identifier_renaming",
    "identifier-renaming": "identifier_renaming",
    "identifier_renaming": "identifier_renaming",
    "virtualization": "virtualization",
    "virtualize": "virtualization",
    "bytecode": "custom_bytecode_compilation",
    "custom-bytecode": "custom_bytecode_compilation",
    "custom_bytecode_compilation": "custom_bytecode_compilation",
    "cff": "control_flow_flattening",
    "control-flow-flattening": "control_flow_flattening",
    "control_flow_flattening": "control_flow_flattening",
    "mutation": "instruction_mutation",
    "instruction-mutation": "instruction_mutation",
    "instruction_mutation": "instruction_mutation",
    "deadcode": "dead_code_injection",
    "dead-code": "dead_code_injection",
    "dead_code_injection": "dead_code_injection",
    "lz77": "lz77_compression",
    "lz77-compression": "lz77_compression",
    "lz77_compression": "lz77_compression",
    "deflate": "lz77_compression",
    "deflate-compression": "lz77_compression",
    "base85": "base85_encoding",
    "base85-encoding": "base85_encoding",
    "base85_encoding": "base85_encoding",
    "final": "final_output",
    "output": "final_output",
    "final-output": "final_output",
    "final_output": "final_output",
}

DEPENDENCIES: dict[str, tuple[str, ...]] = {
    "anti_tamper": (),
    "constant_encryption": ("anti_tamper",),
    "string_encryption": ("anti_tamper",),
    "identifier_renaming": ("anti_tamper",),
    "virtualization": ("constant_encryption", "string_encryption", "identifier_renaming"),
    "custom_bytecode_compilation": ("virtualization",),
    "dead_code_injection": ("virtualization",),
    "control_flow_flattening": ("virtualization", "dead_code_injection"),
    "instruction_mutation": ("custom_bytecode_compilation",),
    "lz77_compression": (
        "dead_code_injection",
        "custom_bytecode_compilation",
        "instruction_mutation",
    ),
    "base85_encoding": ("lz77_compression",),
    "final_output": ("base85_encoding", "anti_tamper"),
}


def parse_stage_order(value: str | list[str] | tuple[str, ...] | None) -> list[str]:
    if value is None:
        requested = list(DEFAULT_ORDER)
    elif isinstance(value, str):
        requested = [part.strip() for part in value.split(",") if part.strip()]
    else:
        requested = [str(part).strip() for part in value if str(part).strip()]
    canonical: list[str] = []
    for name in requested:
        key = name.lower().replace(" ", "_")
        if key not in ALIASES:
            raise DirectionError(f"unknown transformation stage: {name}")
        canonical.append(ALIASES[key])
    if not canonical:
        raise DirectionError("at least one transformation stage is required")
    seen: set[str] = set()
    ordered: list[str] = []

    def add(name: str) -> None:
        if name in seen:
            return
        for dependency in DEPENDENCIES[name]:
            add(dependency)
        seen.add(name)
        ordered.append(name)

    for name in canonical:
        add(name)
    return ordered


@dataclass
class DirectionContext:
    source: str
    filename: str = "<input>"
    options: object | None = None
    rng: random.Random = field(default_factory=random.Random)
    mode: str = "lua"
    chunk: object | None = None
    main_info: object | None = None
    ir: IRProgram | None = None
    program: BytecodeProgram | None = None
    key: bytes | None = None
    token_name: str = ""
    token_value: int = 0
    encoded_key: bytes | None = None
    native_guard: str | None = None
    locks: dict[str, int] = field(default_factory=dict)
    opcode_map: list[int] | None = None
    operand_mask: int = 0
    plain: bytes | None = None
    compressed: bytes | None = None
    hidden: str | None = None
    source_out: str | None = None
    string_helper: str | None = None
    legacy_payload: bytes | None = None
    resolved: bool = False
    stats: dict[str, object] = field(default_factory=dict)
    stage_order: list[str] = field(default_factory=list)

    def option(self, name: str, default: object = True) -> object:
        return getattr(self.options, name, default) if self.options is not None else default

    def ensure_ast(self):
        if self.chunk is not None:
            return self.chunk
        requested = str(self.option("mode", "auto")).lower()
        if requested not in {"auto", "lua", "luau"}:
            raise DirectionError("mode must be auto, lua, or luau")
        if requested == "auto":
            if self.filename.lower().endswith(".luau"):
                requested = "luau"
            else:
                try:
                    self.chunk = parse(self.source, self.filename, "lua")
                    self.mode = "lua"
                    return self.chunk
                except MjolnirError:
                    requested = "luau"
        self.chunk = parse(self.source, self.filename, requested)
        self.mode = requested
        return self.chunk

    def ensure_resolved(self):
        chunk = self.ensure_ast()
        if not self.resolved or self.main_info is None:
            main, infos = resolve_all(chunk, register_pad=self.rng.randrange(1, 0x100000))
            if bool(self.option("shuffle_registers", True)):
                randomize_local_slots(infos, self.rng)
            self.main_info = main
            self.resolved = True
        return self.main_info

    def invalidate_ir(self) -> None:
        self.ir = None
        self.program = None
        self.plain = None
        self.compressed = None
        self.hidden = None
        self.source_out = None

    def invalidate_program(self) -> None:
        self.program = None
        self.plain = None
        self.compressed = None
        self.hidden = None
        self.source_out = None

    def invalidate_encoding(self) -> None:
        self.plain = None
        self.compressed = None
        self.hidden = None
        self.source_out = None

    def ensure_ir(self) -> IRProgram:
        if self.ir is None:
            info = self.ensure_resolved()
            started = time.perf_counter()
            ir = compile_chunk(self.chunk, info)
            compile_time = time.perf_counter() - started
            optimize_time = 0.0
            if bool(self.option("optimize", True)):
                started = time.perf_counter()
                ir = optimize_program(ir, fold_constants=not bool(self.option("encrypt_constants", True)))
                optimize_time = time.perf_counter() - started
            self.ir = ir
            self.stats["compile_seconds"] = self.stats.get("compile_seconds", 0.0) + compile_time
            self.stats["optimize_seconds"] = self.stats.get("optimize_seconds", 0.0) + optimize_time
        return self.ir

    def ensure_program(self) -> BytecodeProgram:
        if self.program is None:
            ir = self.ensure_ir()
            if self.opcode_map is None:
                self.opcode_map = self._make_opcode_map()
            started = time.perf_counter()
            program = lower_program(ir, self.opcode_map)
            lower_time = time.perf_counter() - started
            program.operand_mask = self.operand_mask
            attach_program_secrets(program, self.rng)
            verify_time = 0.0
            if bool(self.option("verify", True)):
                started = time.perf_counter()
                # Secrets shuffle functions and constants, so verify the exact layout
                # that will be written to disk.
                verify_program(program.serialized_view())
                verify_time = time.perf_counter() - started
            self.program = program
            self.stats["lower_seconds"] = self.stats.get("lower_seconds", 0.0) + lower_time
            self.stats["verify_seconds"] = self.stats.get("verify_seconds", 0.0) + verify_time
        return self.program

    def _make_opcode_map(self) -> list[int]:
        values = list(range(NUM_OPCODES))
        if bool(self.option("shuffle_opcodes", True)):
            self.rng.shuffle(values)
        return values

    def ensure_key(self) -> bytes:
        if self.key is None:
            size = int(self.option("key_size", 16))
            self.key = bytes(self.rng.randrange(256) for _ in range(size))
        return self.key

    def ensure_plain(self) -> bytes:
        if self.plain is None:
            self.plain = serialize_plain(self.ensure_program(), self.token_value)
        return self.plain

    def ensure_compressed(self) -> bytes:
        if self.compressed is None:
            self.compressed = deflate_compress(self.ensure_plain(), self.token_value)
        return self.compressed

    def ensure_encoded_key(self) -> bytes:
        if self.encoded_key is None:
            self.encoded_key = rc4(self.ensure_key(), str(self.token_value or 0).encode("ascii"))
        return self.encoded_key

    def ensure_hidden(self) -> str:
        if self.hidden is None:
            self.hidden = encode_hidden(
                self.ensure_program(),
                self.ensure_encoded_key(),
                rng=self.rng,
                chunked=bool(self.option("chunked_payload", True)),
            token=self.token_value,
            )
        return self.hidden


def _stat(ctx: DirectionContext, name: str, value: object) -> None:
    ctx.stats[name] = value


def stage_anti_tamper(ctx: DirectionContext) -> None:
    ctx.ensure_key()
    from .security.anti_tamper import inject_anti_tamper, luau_native_guard

    chunk = ctx.ensure_ast()
    # Luau mode prepends a native source guard that runs before the decoder and
    # the VM (see final_output). Re-running that guard inside the bytecode is
    # redundant, bloats the payload, and rejects sandboxes without a full
    # Roblox DataModel, so the in-VM guard is kept for plain Lua only.
    if ctx.mode == "luau":
        injected = 2
        locks: dict[str, int] = {}
        for option_name, lock_name in (
            ("lock_place", "place"),
            ("lock_game", "game"),
            ("lock_creator", "creator"),
            ("lock_user", "user"),
        ):
            value = ctx.option(option_name, None)
            if value is not None:
                locks[lock_name] = int(value)
        token_name = "_mj_" + "".join(ctx.rng.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(10))
        guard, token = luau_native_guard(rng=ctx.rng, token_name=token_name, locks=locks)
        ctx.native_guard = guard
        ctx.token_name = token_name
        ctx.token_value = token
        ctx.locks = locks
    else:
        injected = inject_anti_tamper(chunk, ctx.mode, rng=ctx.rng)
        ctx.token_value = 0
    ctx.encoded_key = rc4(ctx.ensure_key(), str(ctx.token_value).encode("ascii"))
    ctx.resolved = False
    ctx.main_info = None
    ctx.invalidate_ir()
    _stat(ctx, "anti_tamper", True)
    _stat(ctx, "anti_tamper_ast", True)
    _stat(ctx, "anti_tamper_mode", ctx.mode)
    _stat(ctx, "anti_tamper_statements", injected)
    _stat(ctx, "payload_key_bound", ctx.mode == "luau")
    _stat(ctx, "env_lock", sorted(ctx.locks))


def stage_constant_encryption(ctx: DirectionContext) -> None:
    ctx.ensure_ast()
    if bool(ctx.option("encrypt_constants", True)):
        count = encrypt_numeric_constants(ctx.chunk, ctx.rng)
        if count:
            ctx.resolved = False
            ctx.main_info = None
        ctx.invalidate_ir()
    else:
        count = 0
    _stat(ctx, "encrypted_constants", count)
    if count:
        _stat(ctx, "numeric_check", True)


def stage_string_encryption(ctx: DirectionContext) -> None:
    ctx.ensure_ast()
    if bool(ctx.option("encrypt_strings", True)):
        count, name, helper, info = encrypt_string_literals(ctx.chunk, ctx.rng)
        ctx.string_helper = helper
        ctx.resolved = False
        ctx.main_info = None
        ctx.invalidate_ir()
    else:
        count, name = 0, ""
        info = {}
    _stat(ctx, "encrypted_strings", count)
    _stat(ctx, "string_decoder", name)
    for stat_name, stat_value in info.items():
        _stat(ctx, stat_name, stat_value)


def stage_identifier_renaming(ctx: DirectionContext) -> None:
    info = ctx.ensure_resolved()
    if bool(ctx.option("rename_identifiers", True)):
        count = rename_identifiers(ctx.chunk, info, ctx.rng)
    else:
        count = 0
    ctx.invalidate_ir()
    _stat(ctx, "renamed_tokens", count)


def stage_virtualization(ctx: DirectionContext) -> None:
    ir = ctx.ensure_ir()
    _stat(ctx, "ir_functions", sum(1 for _ in ir.walk()))
    _stat(ctx, "ir_instructions", sum(len(fn.instructions) for fn in ir.walk()))


def stage_custom_bytecode_compilation(ctx: DirectionContext) -> None:
    program = ctx.ensure_program()
    _stat(ctx, "bytecode_functions", len(program.functions))
    _stat(ctx, "bytecode_instructions", program.instruction_count())
    _stat(ctx, "opcode_map", list(program.opcode_map))


def stage_control_flow_flattening(ctx: DirectionContext) -> None:
    ir = ctx.ensure_ir()
    if bool(ctx.option("cff", True)):
        functions, blocks = flatten_program(ir, ctx.rng, 0, ctx.stats)
    else:
        functions, blocks = 0, 0
    ctx.invalidate_program()
    _stat(ctx, "cff_functions", functions)
    _stat(ctx, "cff_blocks", blocks)


def stage_instruction_mutation(ctx: DirectionContext) -> None:
    program = ctx.ensure_program()
    _stat(ctx, "bytecode_instructions_final", program.instruction_count())
    _stat(ctx, "superinstructions", getattr(program, "superinstructions", 0))
    if bool(ctx.option("instruction_mutation", True)):
        ctx.operand_mask = ctx.rng.randrange(1, 0x3FFFFFFF)
    else:
        ctx.operand_mask = 0
    program.operand_mask = ctx.operand_mask
    ctx.opcode_map = list(program.opcode_map)
    ctx.invalidate_encoding()
    _stat(ctx, "operand_mask", ctx.operand_mask)


def stage_dead_code_injection(ctx: DirectionContext) -> None:
    ir = ctx.ensure_ir()
    if bool(ctx.option("dead_code", True)):
        functions, blocks = inject_dead_code(ir, ctx.rng)
    else:
        functions, blocks = 0, 0
    ctx.invalidate_program()
    _stat(ctx, "dead_functions", functions)
    _stat(ctx, "dead_blocks", blocks)


def stage_lz77_compression(ctx: DirectionContext) -> None:
    plain = ctx.ensure_plain()
    compressed = ctx.ensure_compressed()
    _stat(ctx, "plain_bytes", len(plain))
    _stat(ctx, "compression_bytes", len(compressed))
    _stat(ctx, "compression_ratio", round(len(compressed) / max(1, len(plain)), 3))
    # Keep the historical keys for stats consumers while reporting DEFLATE.
    _stat(ctx, "lz77_bytes", len(compressed))
    _stat(ctx, "lz77_ratio", round(len(compressed) / max(1, len(plain)), 3))


def stage_base85_encoding(ctx: DirectionContext) -> None:
    ctx.ensure_hidden()
    hidden = ctx.hidden or ""
    _stat(ctx, "hidden_chars", len(hidden))
    _stat(ctx, "hidden_chunks", hidden_chunk_count(hidden))
    _stat(ctx, "hidden_chunked", hidden.startswith(chunked_prefix(ctx.token_value)))
    _stat(ctx, "compression_format", "deflate")


def stage_final_output(ctx: DirectionContext) -> None:
    ctx.ensure_key()
    runtime_source = None
    if bool(ctx.option("handler_polymorphism", True)):
        from .vm.emitter import load_runtime_source
        from .vm.polymorph import polymorph_runtime

        layout = polymorph_runtime(load_runtime_source(), ctx.rng, ctx.ensure_program())
        if layout is not None:
            runtime_source = layout.source
            _stat(ctx, "vm_handler_polymorphism", True)
            _stat(ctx, "vm_handler_order", list(layout.regular_order))
            _stat(ctx, "vm_handler_fused_order", list(layout.fused_order))
        else:
            _stat(ctx, "vm_handler_polymorphism", False)
    native_guard = ctx.native_guard if ctx.mode == "luau" else None
    if bool(ctx.option("hidden_payload", True)):
        payload_text = ctx.ensure_hidden()
        source_out = emit_obfuscated(
            payload_text, ctx.key, minify=bool(ctx.option("minify", True)), rng=ctx.rng,
            banner=ctx.option("banner", None), encoded=True,
            string_helper=ctx.string_helper, runtime_source=runtime_source,
            native_guard=native_guard,
            token_value=ctx.token_value,
        token_expr=ctx.token_name if ctx.mode == "luau" else "0",
 decoys=bool(ctx.option("decoys", True)),
        )
    else:
        payload_text = serialize_program(ctx.ensure_program(), ctx.ensure_encoded_key(), ctx.token_value)
        source_out = emit_obfuscated(
            payload_text, ctx.key, minify=bool(ctx.option("minify", True)), rng=ctx.rng,
            banner=ctx.option("banner", None),
            string_helper=ctx.string_helper, runtime_source=runtime_source,
            native_guard=native_guard,
            token_value=ctx.token_value,
        token_expr=ctx.token_name if ctx.mode == "luau" else "0",
 decoys=bool(ctx.option("decoys", True)),
        )
    if bool(ctx.option("semicolons", True)):
        source_out, semicolons = inject_semicolons(source_out, ctx.rng, 1.0)
    else:
        semicolons = 0
    _stat(ctx, "semicolons", semicolons)
    if bool(ctx.option("final_minify", True)):
        from minification import MinifyOptions, minify_source

        before_chars = len(source_out)
        minified = minify_source(
            source_out,
            "<mjolnir-generated>",
            MinifyOptions(mode="lua", rename=True, seed=ctx.rng.randrange(0, 1 << 63)),
        )
        source_out = minified.source
        _stat(ctx, "final_minify_saved", before_chars - len(source_out))
        _stat(ctx, "final_minify_renamed", minified.renamed_bindings)
    if ctx.mode == "luau" and bool(ctx.option("luau_binary_literals", True)):
        from .transforms.numerals import inject_luau_binary_numerals
        source_out, binary_count = inject_luau_binary_numerals(
        source_out, ctx.rng, float(ctx.option("luau_binary_chance", 0.17))
        )
        _stat(ctx, "luau_binary_numerals", binary_count)
        # The banner is never emitted: the artifact stays hidden and carries no
# branding, regardless of the banner option.
    source_bytes = len(ctx.source.encode("utf-8"))
    if bool(ctx.option("size_padding", True)):
        source_out, size_info = apply_size_padding(source_out, source_bytes, ctx.rng)
    else:
        output_bytes = len(source_out.encode("utf-8"))
        ratio = output_bytes / max(1, source_bytes)
        size_info = {
            "source_bytes": source_bytes,
            "output_bytes": output_bytes,
            "padded_bytes": 0,
            "size_ratio": round(ratio, 3),
            "size_target_met": source_bytes <= 50_000 or abs(ratio - SIZE_TARGET_RATIO) <= SIZE_RATIO_TOLERANCE,
        }
    ctx.source_out = source_out
    _stat(ctx, "size", size_info)


STAGES: dict[str, Callable[[DirectionContext], None]] = {
    "anti_tamper": stage_anti_tamper,
    "constant_encryption": stage_constant_encryption,
    "string_encryption": stage_string_encryption,
    "identifier_renaming": stage_identifier_renaming,
    "virtualization": stage_virtualization,
    "custom_bytecode_compilation": stage_custom_bytecode_compilation,
    "control_flow_flattening": stage_control_flow_flattening,
    "instruction_mutation": stage_instruction_mutation,
    "dead_code_injection": stage_dead_code_injection,
    "lz77_compression": stage_lz77_compression,
    "base85_encoding": stage_base85_encoding,
    "final_output": stage_final_output,
}


class DirectionController:
    def __init__(self, order: str | list[str] | tuple[str, ...] | None = None) -> None:
        self.order = parse_stage_order(order)

    def run(
        self,
        source: str,
        filename: str = "<input>",
        options: object | None = None,
        seed: int | None = None,
    ) -> DirectionContext:
        ctx = DirectionContext(
            source=source,
            filename=filename,
            options=options,
            rng=random.Random(seed),
        )
        ctx.stage_order = list(self.order)
        timings = ctx.stats.setdefault("timings", {})
        for name in self.order:
            started = time.perf_counter()
            STAGES[name](ctx)
            timings[name] = round(time.perf_counter() - started, 4)
        if ctx.source_out is None:
            raise DirectionError("final_output stage did not produce source")
        return ctx


def run_direction(
    source: str,
    filename: str = "<input>",
    options: object | None = None,
    order: str | list[str] | tuple[str, ...] | None = None,
    seed: int | None = None,
) -> DirectionContext:
    return DirectionController(order).run(source, filename, options, seed)
