"""Lexical scope resolution and closure conversion metadata.

The resolver annotates every Name node with a binding and builds the upvalue
descriptor chain used by the virtual machine.  Captured locals are marked so the
IR compiler boxes them into one-element cells.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from . import ast
from .errors import ResolveError


@dataclass
class LocalBinding:
    name: str
    slot: int
    captured: bool = False
    is_param: bool = False
    kind: str = "local"


@dataclass
class UpvalueBinding:
    name: str
    index: int
    kind: str = "upvalue"


@dataclass
class GlobalBinding:
    name: str
    kind: str = "global"


@dataclass
class UpvalueDesc:
    name: str
    from_parent_local: int | None = None
    from_parent_upvalue: int | None = None


@dataclass
class FunctionInfo:
    name: str
    vararg: bool
    parent: "FunctionInfo | None" = None
    params: list[LocalBinding] = field(default_factory=list)
    locals: list[LocalBinding] = field(default_factory=list)
    upvalues: list[UpvalueDesc] = field(default_factory=list)
    next_slot: int = 0
    max_slots: int = 0
    node: ast.FunctionExpr | None = None
    is_main: bool = False
    labels: set[str] = field(default_factory=set)
    gotos: list[tuple[str, int, int]] = field(default_factory=list)

    def allocate_slot(self) -> int:
        slot = self.next_slot
        self.next_slot += 1
        if self.next_slot > self.max_slots:
            self.max_slots = self.next_slot
        return slot


class FunctionResolver:
    def __init__(self, resolver: "Resolver", info: FunctionInfo, parent: "FunctionResolver | None") -> None:
        self.resolver = resolver
        self.info = info
        self.parent = parent
        self.scopes: list[dict[str, LocalBinding]] = []
        self.loop_depth = 0
        self.upvalue_cache: dict[Any, UpvalueBinding] = {}

    # ------------------------------------------------------------------
    # scopes
    # ------------------------------------------------------------------
    def open_scope(self) -> None:
        self.scopes.append({})

    def close_scope(self) -> None:
        self.scopes.pop()

    def declare(self, name: str, is_param: bool = False) -> LocalBinding:
        if not self.scopes:
            self.open_scope()
        binding = LocalBinding(name=name, slot=self.info.allocate_slot(), is_param=is_param)
        self.scopes[-1][name] = binding
        self.info.locals.append(binding)
        if is_param:
            self.info.params.append(binding)
        return binding

    def lookup_local(self, name: str) -> LocalBinding | None:
        for scope in reversed(self.scopes):
            if name in scope:
                return scope[name]
        return None

    # ------------------------------------------------------------------
    # name resolution
    # ------------------------------------------------------------------
    def resolve_name(self, node: ast.Name) -> Any:
        local = self.lookup_local(node.id)
        if local is not None:
            node.binding = local
            return local
        upvalue = self.resolve_upvalue(node.id)
        if upvalue is not None:
            node.binding = upvalue
            return upvalue
        binding = GlobalBinding(node.id)
        node.binding = binding
        return binding

    def resolve_upvalue(self, name: str) -> UpvalueBinding | None:
        if self.parent is None:
            return None
        local = self.parent.lookup_local(name)
        if local is not None:
            local.captured = True
            key: Any = ("local", id(local))
            cached = self.upvalue_cache.get(key)
            if cached is not None:
                return cached
            desc = UpvalueDesc(name=name, from_parent_local=local.slot)
        else:
            parent_up = self.parent.resolve_upvalue(name)
            if parent_up is None:
                return None
            key = ("upvalue", id(parent_up))
            cached = self.upvalue_cache.get(key)
            if cached is not None:
                return cached
            desc = UpvalueDesc(name=name, from_parent_upvalue=parent_up.index)
        index = len(self.info.upvalues)
        self.info.upvalues.append(desc)
        binding = UpvalueBinding(name=name, index=index)
        self.upvalue_cache[key] = binding
        return binding

    # ------------------------------------------------------------------
    # walkers
    # ------------------------------------------------------------------
    def resolve_function(self, func: ast.FunctionExpr, name: str = "") -> FunctionInfo:
        info = FunctionInfo(
            name=name or func.name or "anonymous",
            vararg=func.vararg,
            parent=self.info,
            node=func,
        )
        func.fn_info = info
        child = FunctionResolver(self.resolver, info, self)
        child.open_scope()
        for param in func.params:
            child.declare(param, is_param=True)
        pad = self.resolver.register_pad_for()
        if pad:
            info.next_slot += pad
            info.max_slots = max(info.max_slots, info.next_slot)
        child.open_scope()
        child.resolve_statements(func.body.statements)
        child.close_scope()
        child.close_scope()
        info.max_slots = max(info.max_slots, info.next_slot)
        for label, line, col in info.gotos:
            if label not in info.labels:
                raise ResolveError(f"{self.resolver.filename}:{line}:{col}: no visible label {label!r}")
        self.resolver.infos.append(info)
        return info

    def resolve_block(self, block: ast.Block) -> None:
        self.open_scope()
        self.resolve_statements(block.statements)
        self.close_scope()

    def resolve_statements(self, statements: list[ast.Node]) -> None:
        for stmt in statements:
            self.resolve_statement(stmt)

    def resolve_statement(self, stmt: ast.Node) -> None:
        if isinstance(stmt, (ast.EmptyStmt, ast.TypeAliasStmt)):
            return
        if isinstance(stmt, ast.LocalStmt):
            for value in stmt.values:
                self.resolve_expr(value)
            for name in stmt.names:
                stmt.bindings.append(self.declare(name))
            return
        if isinstance(stmt, ast.LocalFunctionStmt):
            stmt.binding = self.declare(stmt.name)
            self.resolve_function(stmt.func, stmt.name)
            return
        if isinstance(stmt, ast.AssignStmt):
            for target in stmt.targets:
                self.resolve_expr(target)
            for value in stmt.values:
                self.resolve_expr(value)
            return
        if isinstance(stmt, ast.CompoundAssignStmt):
            self.resolve_expr(stmt.target)
            self.resolve_expr(stmt.value)
            return
        if isinstance(stmt, ast.IfStmt):
            for cond, body in stmt.branches:
                self.resolve_expr(cond)
                self.resolve_block(body)
            if stmt.else_block is not None:
                self.resolve_block(stmt.else_block)
            return
        if isinstance(stmt, ast.WhileStmt):
            self.resolve_expr(stmt.cond)
            self.loop_depth += 1
            self.resolve_block(stmt.body)
            self.loop_depth -= 1
            return
        if isinstance(stmt, ast.RepeatStmt):
            self.loop_depth += 1
            self.open_scope()
            self.resolve_statements(stmt.body.statements)
            self.resolve_expr(stmt.cond)
            self.close_scope()
            self.loop_depth -= 1
            return
        if isinstance(stmt, ast.NumericForStmt):
            self.resolve_expr(stmt.start)
            self.resolve_expr(stmt.limit)
            if stmt.step is not None:
                self.resolve_expr(stmt.step)
            self.open_scope()
            stmt.binding = self.declare(stmt.var)
            self.loop_depth += 1
            self.resolve_block(stmt.body)
            self.loop_depth -= 1
            self.close_scope()
            return
        if isinstance(stmt, ast.GenericForStmt):
            for expr in stmt.exprs:
                self.resolve_expr(expr)
            stmt.generalized = (
                self.resolver.mode == "luau"
                and len(stmt.exprs) == 1
                and isinstance(stmt.exprs[0], (ast.Name, ast.Index, ast.Table))
            )
            self.open_scope()
            for name in stmt.vars:
                stmt.bindings.append(self.declare(name))
            self.loop_depth += 1
            self.resolve_block(stmt.body)
            self.loop_depth -= 1
            self.close_scope()
            return
        if isinstance(stmt, ast.DoStmt):
            self.resolve_block(stmt.body)
            return
        if isinstance(stmt, ast.ReturnStmt):
            for value in stmt.values:
                self.resolve_expr(value)
            return
        if isinstance(stmt, ast.BreakStmt):
            if self.loop_depth <= 0:
                raise ResolveError(f"{self.resolver.filename}:{stmt.line}:{stmt.column}: break outside loop")
            return
        if isinstance(stmt, ast.ContinueStmt):
            if self.loop_depth <= 0:
                raise ResolveError(f"{self.resolver.filename}:{stmt.line}:{stmt.column}: continue outside loop")
            return
        if isinstance(stmt, ast.LabelStmt):
            if stmt.label in self.info.labels:
                raise ResolveError(f"{self.resolver.filename}:{stmt.line}:{stmt.column}: duplicate label {stmt.label!r}")
            self.info.labels.add(stmt.label)
            return
        if isinstance(stmt, ast.GotoStmt):
            self.info.gotos.append((stmt.label, stmt.line, stmt.column))
            return
        if isinstance(stmt, (ast.Call, ast.MethodCall)):
            self.resolve_expr(stmt)
            return
        raise ResolveError(f"unsupported statement node {type(stmt).__name__}")

    def resolve_expr(self, node: ast.Node) -> None:
        if isinstance(node, ast.Name):
            self.resolve_name(node)
            return
        if isinstance(node, ast.Literal):
            return
        if isinstance(node, ast.Vararg):
            if not self.info.vararg:
                raise ResolveError(f"{self.resolver.filename}:{node.line}:{node.column}: cannot use '...' outside a vararg function")
            return
        if isinstance(node, ast.Unary):
            self.resolve_expr(node.operand)
            return
        if isinstance(node, ast.Binary):
            self.resolve_expr(node.left)
            self.resolve_expr(node.right)
            return
        if isinstance(node, ast.Paren):
            self.resolve_expr(node.expr)
            return
        if isinstance(node, ast.Index):
            self.resolve_expr(node.obj)
            self.resolve_expr(node.key)
            return
        if isinstance(node, ast.Call):
            self.resolve_expr(node.func)
            for arg in node.args:
                self.resolve_expr(arg)
            return
        if isinstance(node, ast.MethodCall):
            self.resolve_expr(node.obj)
            for arg in node.args:
                self.resolve_expr(arg)
            return
        if isinstance(node, ast.Table):
            for field in node.fields:
                if field.kind == "key":
                    self.resolve_expr(field.key)
                self.resolve_expr(field.value)
            return
        if isinstance(node, ast.FunctionExpr):
            self.resolve_function(node, node.name)
            return
        if isinstance(node, ast.IfExpr):
            self.resolve_expr(node.cond)
            self.resolve_expr(node.then_expr)
            self.resolve_expr(node.else_expr)
            return
        raise ResolveError(f"unsupported expression node {type(node).__name__}")


class Resolver:
    def __init__(self, filename: str = "<input>", mode: str = "lua", register_pad: int = 0) -> None:
        self.filename = filename
        self.mode = mode.lower()
        self.register_pad = int(register_pad)
        self._pad_counter = 0
        self.infos: list[FunctionInfo] = []
        self.main_info: FunctionInfo | None = None


    def register_pad_for(self) -> int:
        if not self.register_pad:
            return 0
        self._pad_counter += 1
        return 1 + ((self.register_pad * 1103515245 + self._pad_counter * 12345) % 16)

    def resolve(self, chunk: ast.Chunk) -> FunctionInfo:
        info = FunctionInfo(name="<main>", vararg=True, is_main=True)
        self.main_info = info
        self.infos.append(info)
        resolver = FunctionResolver(self, info, None)
        resolver.open_scope()
        resolver.open_scope()
        pad = self.register_pad_for()
        if pad:
            info.next_slot += pad
            info.max_slots = max(info.max_slots, info.next_slot)
        resolver.resolve_statements(chunk.body.statements)
        resolver.close_scope()
        resolver.close_scope()
        for label, line, col in info.gotos:
            if label not in info.labels:
                raise ResolveError(f"{self.filename}:{line}:{col}: no visible label {label!r}")
        info.max_slots = max(info.max_slots, info.next_slot)
        return info


def resolve(chunk: ast.Chunk, register_pad: int = 0) -> FunctionInfo:
    return Resolver(chunk.filename, chunk.mode, register_pad).resolve(chunk)


def resolve_all(chunk: ast.Chunk, register_pad: int = 0) -> tuple[FunctionInfo, list[FunctionInfo]]:
    resolver = Resolver(chunk.filename, chunk.mode, register_pad)
    info = resolver.resolve(chunk)
    return info, resolver.infos


def randomize_local_slots(infos: list[FunctionInfo], rng: Any) -> None:
    # Permute declared local slots per function before code is generated.
    # Only named (non-parameter) locals move: parameters keep their canonical
    # slots because the calling convention fixes them. Upvalue descriptors are
    # rewritten with the same mapping so closures read the right parent slot.
    # Every operand is emitted from binding.slot after this pass runs, so no
    # post-compilation rewriting is needed and execution cost stays the same.
    mappings: dict[int, dict[int, int]] = {}
    for info in infos:
        named = [binding for binding in info.locals if not binding.is_param]
        slots = [binding.slot for binding in named]
        if len(slots) < 2 or len(set(slots)) != len(slots):
            continue
        shuffled = list(slots)
        rng.shuffle(shuffled)
        mapping = dict(zip(slots, shuffled))
        for binding in named:
            binding.slot = mapping[binding.slot]
        mappings[id(info)] = mapping
    for info in infos:
        parent = info.parent
        if parent is None:
            continue
        mapping = mappings.get(id(parent))
        if not mapping:
            continue
        for desc in info.upvalues:
            if desc.from_parent_local is not None:
                desc.from_parent_local = mapping.get(desc.from_parent_local, desc.from_parent_local)
