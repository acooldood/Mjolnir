"""Human-readable disassembly for Mjolnir bytecode.

The disassembler is deliberately independent from the emitter: it can annotate
compiler output, an encrypted payload, or a serialized program loaded from
disk.  It never executes untrusted bytecode.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..security.anti_tamper import verify_integrity
from ..compilers.bytecode import (
    BINARY_BY_CODE,
    OP_SPECS,
    UNARY_BY_CODE,
    BytecodeFunction,
    BytecodeProgram,
    Op,
    identity_opcode_map,
    lower_program,
    render_constant,
)
from ..compilers.compiler import compile_chunk
from ..codec.deserializer import deserialize_program
from ..core.errors import MjolnirError
from ..compilers.optimizer import optimize_program
from ..core.parser import parse
from ..core.resolver import resolve
from ..compilers.verifier import verify_program


PAYLOAD_SUFFIXES = {".mjvm", ".mj", ".mjv", ".payload", ".bin"}


@dataclass
class DisassemblyOptions:
    show_constants: bool = True
    annotations: bool = True
    show_raw: bool = False
    verify: bool = True


def _constant_at(fn: BytecodeFunction, operand: int) -> Any:
    if 0 <= operand < len(fn.constants):
        return fn.constants[operand]
    return None


def _constant_operand(fn: BytecodeFunction, operand: int) -> str:
    if 0 <= operand < len(fn.constants):
        return f"{operand} ({render_constant(fn.constants[operand])})"
    return f"{operand} (invalid)"


def _upvalue_name(fn: BytecodeFunction, operand: int) -> str:
    if 0 <= operand < len(fn.upvalues):
        desc = fn.upvalues[operand]
        if desc.from_parent_local is not None:
            return f"{operand} ({desc.name} <- local {desc.from_parent_local})"
        if desc.from_parent_upvalue is not None:
            return f"{operand} ({desc.name} <- upvalue {desc.from_parent_upvalue})"
        return f"{operand} ({desc.name})"
    return f"{operand} (invalid)"


def _jump_target(target: int) -> str:
    return f"L{target:04d}"


def annotate_instruction(
    fn: BytecodeFunction,
    pc: int,
    options: DisassemblyOptions | None = None,
) -> str:
    options = options or DisassemblyOptions()
    instruction = fn.code[pc]
    op = Op(instruction[0])
    name, argc = OP_SPECS[op]
    operands = list(instruction[1:1 + argc])
    text = name
    if operands:
        text += " " + ", ".join(str(value) for value in operands)
    if not options.annotations:
        return text

    details: list[str] = []
    if op == Op.CONST and operands:
        details.append(render_constant(_constant_at(fn, operands[0])))
    elif op in {Op.GLOBAL, Op.STORE_GLOBAL} and operands:
        value = _constant_at(fn, operands[0])
        details.append(repr(value))
    elif op in {Op.UPVAL, Op.STORE_UPVAL} and operands:
        details.append(_upvalue_name(fn, operands[0]))
    elif op == Op.BINARY and operands:
        details.append(BINARY_BY_CODE.get(operands[0], f"<{operands[0]}>"))
    elif op in {Op.LCBIN, Op.LLBIN} and len(operands) >= 3:
        details.append(BINARY_BY_CODE.get(operands[2], f"<{operands[2]}>"))
    elif op == Op.LCMP_JF and len(operands) >= 3:
        details.append(BINARY_BY_CODE.get(operands[2], f"<{operands[2]}>"))
    elif op in {Op.LCONST, Op.LGET} and len(operands) >= 2:
        details.append(_constant_operand(fn, operands[1]))
    elif op in {Op.CSTORE, Op.CSTORE_JMP} and operands:
        details.append(_constant_operand(fn, operands[0]))
    elif op == Op.UNARY and operands:
        details.append(UNARY_BY_CODE.get(operands[0], f"<{operands[0]}>"))
    elif op == Op.CLOSURE and operands:
        details.append(f"proto {operands[0]}")
    elif op in {Op.JUMP, Op.JF, Op.JT, Op.JFK, Op.JTK, Op.JNIL} and operands:
        details.append(f"-> {_jump_target(operands[0])}")
    elif op == Op.LCMP_JF and len(operands) >= 4:
        details.append(f"-> {_jump_target(operands[3])}")
    elif op == Op.CSTORE_JMP and len(operands) >= 3:
        details.append(f"-> {_jump_target(operands[2])}")
    elif op == Op.CALL and len(operands) >= 3:
        details.append(
            f"base={operands[0]} nargs={operands[1]} nresults={operands[2]}"
        )
    elif op == Op.RETURN and len(operands) >= 2:
        details.append(f"base={operands[0]} count={operands[1]}")
    elif op == Op.TAPPEND and len(operands) >= 4:
        details.append(
            f"table={operands[0]} base={operands[1]} index={operands[2]} count={operands[3]}"
        )
    elif op == Op.VARARG and operands:
        details.append(f"count={operands[0]}")
    elif op == Op.CHECK_STEP and operands:
        details.append(f"step={operands[0]}")
    if details:
        text += "  ; " + ", ".join(details)
    return text


def format_disassembly(
    program: BytecodeProgram,
    options: DisassemblyOptions | None = None,
) -> str:
    options = options or DisassemblyOptions()
    lines: list[str] = [
        f"; Mjolnir disassembly: {program.filename} ({program.mode})",
        f"; functions={len(program.functions)} instructions={program.instruction_count()}",
        f"; opcode-map={program.opcode_map}",
    ]
    for index, fn in enumerate(program.functions):
        flags = " main" if fn.is_main else ""
        lines.append("")
        lines.append(
            f"proto {index} {fn.name} params={fn.params} locals={fn.num_locals} "
            f"stack={fn.max_stack} vararg={int(fn.vararg)}{flags}"
        )
        if fn.upvalues:
            rendered = []
            for up_index, desc in enumerate(fn.upvalues):
                source = (
                    f"L{desc.from_parent_local}"
                    if desc.from_parent_local is not None
                    else f"U{desc.from_parent_upvalue}"
                )
                rendered.append(f"{up_index}:{desc.name}<-{source}")
            lines.append("  upvalues: " + ", ".join(rendered))
        if options.show_constants and fn.constants:
            lines.append(
                "  constants: "
                + ", ".join(
                    f"{const_index}:{render_constant(value)}"
                    for const_index, value in enumerate(fn.constants)
                )
            )
        for pc in range(len(fn.code)):
            lines.append(f"  {pc:04d}  {annotate_instruction(fn, pc, options)}")
    return "\n".join(lines)


def disassemble_source(
    source: str,
    filename: str = "<input>",
    mode: str = "auto",
    *,
    optimize: bool = True,
    options: DisassemblyOptions | None = None,
) -> BytecodeProgram:
    requested = mode.lower()
    if requested not in {"auto", "lua", "luau"}:
        raise ValueError("mode must be auto, lua, or luau")
    if requested == "auto":
        if filename.lower().endswith(".luau"):
            chunk = parse(source, filename, "luau")
            actual_mode = "luau"
        else:
            try:
                chunk = parse(source, filename, "lua")
                actual_mode = "lua"
            except MjolnirError:
                chunk = parse(source, filename, "luau")
                actual_mode = "luau"
    else:
        chunk = parse(source, filename, requested)
        actual_mode = requested
    info = resolve(chunk)
    ir = compile_chunk(chunk, info)
    if optimize:
        ir = optimize_program(ir)
    program = lower_program(ir, identity_opcode_map())
    program.mode = actual_mode
    if (options or DisassemblyOptions()).verify:
        verify_program(program)
    return program


def disassemble_payload(
    payload: bytes,
    key: bytes,
    *,
    options: DisassemblyOptions | None = None,
) -> BytecodeProgram:
    options = options or DisassemblyOptions()
    if options.verify:
        verify_integrity(payload, key)
    program = deserialize_program(payload, key)
    if options.verify:
        verify_program(program)
    return program


def load_disassembly(
    path: str | Path,
    key: bytes | None = None,
    mode: str = "auto",
    *,
    optimize: bool = True,
    options: DisassemblyOptions | None = None,
) -> BytecodeProgram:
    source_path = Path(path)
    data = source_path.read_bytes()
    is_payload = key is not None or source_path.suffix.lower() in PAYLOAD_SUFFIXES
    if is_payload:
        if key is None:
            raise ValueError("a key is required to disassemble an encrypted payload")
        return disassemble_payload(data, key, options=options)
    source = data.decode("utf-8")
    return disassemble_source(
        source,
        str(source_path),
        mode,
        optimize=optimize,
        options=options,
    )
