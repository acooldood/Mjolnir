"""Mjolnir's stack-based intermediate representation.

The IR is intentionally close to the bytecode but still symbolic: labels are
unresolved names, constants are Python values, and nested functions are object
references.  This makes optimization and inspection straightforward while the
bytecode lowering step owns encoding details.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..core.resolver import UpvalueDesc


@dataclass
class IRInstr:
    op: str
    args: tuple[Any, ...] = ()
    line: int = 0

    def __str__(self) -> str:
        if not self.args:
            return self.op
        rendered = ", ".join(_render_arg(a) for a in self.args)
        return f"{self.op} {rendered}"


def _render_arg(value: Any) -> str:
    if isinstance(value, IRFunction):
        return f"<fn {value.name}>"
    if isinstance(value, bytes):
        return repr(value)
    if isinstance(value, str):
        return repr(value)
    return repr(value)


@dataclass
class IRFunction:
    name: str
    params: int
    vararg: bool
    num_locals: int
    upvalues: list[UpvalueDesc] = field(default_factory=list)
    instructions: list[IRInstr] = field(default_factory=list)
    max_stack: int = 0
    line: int = 0
    is_main: bool = False
    debug_name: str = ""

    def label_names(self) -> set[str]:
        return {ins.args[0] for ins in self.instructions if ins.op == "label"}


@dataclass
class IRProgram:
    main: IRFunction
    filename: str = "<input>"
    mode: str = "lua"
    source_chars: int = 0

    def walk(self) -> list[IRFunction]:
        result: list[IRFunction] = []
        seen: set[int] = set()

        def visit(fn: IRFunction) -> None:
            key = id(fn)
            if key in seen:
                return
            seen.add(key)
            result.append(fn)
            for ins in fn.instructions:
                if ins.op == "closure":
                    visit(ins.args[0])

        visit(self.main)
        return result


def format_ir(program: IRProgram) -> str:
    lines: list[str] = []
    lines.append(f"; IR for {program.filename} ({program.mode})")
    for fn in program.walk():
        flags = ["vararg"] if fn.vararg else []
        if fn.is_main:
            flags.append("main")
        header = f"function {fn.name} params={fn.params} locals={fn.num_locals} stack={fn.max_stack}"
        if flags:
            header += " [" + ",".join(flags) + "]"
        lines.append("")
        lines.append(header)
        if fn.upvalues:
            desc = ", ".join(
                f"{u.name}<-" + (f"L{u.from_parent_local}" if u.from_parent_local is not None else f"U{u.from_parent_upvalue}")
                for u in fn.upvalues
            )
            lines.append(f"  ; upvalues: {desc}")
        for index, ins in enumerate(fn.instructions):
            marker = f"{index:04d}"
            line = f"  {marker}  {ins}"
            if ins.line:
                line += f"  ; line {ins.line}"
            lines.append(line)
    return "\n".join(lines)
