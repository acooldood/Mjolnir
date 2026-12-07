"""Scope-aware identifier renaming for the source minifier."""

from __future__ import annotations

import random
import re
from dataclasses import dataclass, field

from mjolnir import ast
from mjolnir.resolver import (
    FunctionInfo,
    GlobalBinding,
    LocalBinding,
    UpvalueBinding,
)
from mjolnir.tokens import Token

from .errors import MinifyError
from .names import ShortNameGenerator


_INTERP_WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


@dataclass
class RenamePlan:
    replacements: dict[int, str] = field(default_factory=dict)
    renamed_bindings: int = 0
    renamed_tokens: int = 0
    reserved_names: set[str] = field(default_factory=set)
    no_rename_names: set[str] = field(default_factory=set)


class _Planner:
    def __init__(self, info: FunctionInfo, tokens: list[Token], type_names: set[str], body: ast.Block, rng: random.Random | None = None) -> None:
        self.main_info = info
        self.body = body
        self.tokens = tokens
        self.type_names = set(type_names)
        self.positions = {id(token): index for index, token in enumerate(tokens)}
        self.declarations: dict[int, LocalBinding] = {}
        self.decl_tokens: dict[int, Token] = {}
        self.references: list[tuple[Token, LocalBinding]] = []
        self.global_names: set[str] = set()
        self.upvalue_cache: dict[tuple[int, int], LocalBinding | None] = {}
        self.rng = rng

    # ------------------------------------------------------------------
    # public planning entry point
    # ------------------------------------------------------------------
    def build(self) -> RenamePlan:
        self._walk_block(self.body, self.main_info)

        interp_names: set[str] = set()
        for token in self.tokens:
            if token.kind != "interp":
                continue
            for kind, payload in token.value:
                if kind == "expr":
                    expression, _line = payload
                    interp_names.update(_INTERP_WORD.findall(expression))

        no_rename = self.type_names | interp_names | {"self", "_ENV"}
        skipped_names = {
            binding.name
            for key, binding in self.declarations.items()
            if binding.name in no_rename
        }
        # A generated local may reuse the name of an original local because
        # every declaration/reference of that binding is rewritten.  It must
        # never collide with a free global, a skipped (type/self) local, or a
        # name observed in a Luau type/interpolation expression.
        reserved = self.global_names | no_rename | skipped_names

        generator = ShortNameGenerator(reserved, rng=self.rng)
        new_names: dict[int, str] = {}
        for key, binding in self.declarations.items():
            if binding.name in no_rename:
                continue
            new_names[key] = generator.next()

        replacements: dict[int, str] = {}
        for key, token in self.decl_tokens.items():
            if key in new_names:
                replacements[id(token)] = new_names[key]
        for token, canonical in self.references:
            key = id(canonical)
            if key in new_names:
                replacements[id(token)] = new_names[key]

        return RenamePlan(
            replacements=replacements,
            renamed_bindings=len(new_names),
            renamed_tokens=len(replacements),
            reserved_names=reserved,
            no_rename_names=no_rename,
        )


    # ------------------------------------------------------------------
    # declaration and reference recording
    # ------------------------------------------------------------------
    def _record_decl(self, binding: object, token: Token | None) -> None:
        if not isinstance(binding, LocalBinding) or token is None:
            return
        if id(token) not in self.positions:
            return
        key = id(binding)
        if key not in self.declarations:
            self.declarations[key] = binding
            self.decl_tokens[key] = token

    def _record_ref(self, node: ast.Name, info: FunctionInfo | None) -> None:
        token = getattr(node, "token", None)
        if token is None or id(token) not in self.positions:
            return
        binding = node.binding
        canonical = self._canonical(binding, info)
        if canonical is not None:
            self.references.append((token, canonical))
            return
        # Free names and any unresolved binding must stay untouched and must
        # also be unavailable to generated local names.
        if isinstance(binding, GlobalBinding):
            self.global_names.add(binding.name)
        else:
            self.global_names.add(token.value)

    def _canonical(self, binding: object, info: FunctionInfo | None) -> LocalBinding | None:
        if isinstance(binding, LocalBinding):
            return binding
        if isinstance(binding, UpvalueBinding):
            return self._upvalue_local(info, binding.index)
        return None

    def _find_local(self, info: FunctionInfo | None, slot: int) -> LocalBinding | None:
        if info is None:
            return None
        for binding in info.locals:
            if binding.slot == slot:
                return binding
        for binding in info.params:
            if binding.slot == slot:
                return binding
        return None

    def _upvalue_local(self, info: FunctionInfo | None, index: int) -> LocalBinding | None:
        if info is None or index < 0 or index >= len(info.upvalues):
            return None
        key = (id(info), index)
        if key in self.upvalue_cache:
            return self.upvalue_cache[key]
        desc = info.upvalues[index]
        parent = info.parent
        if parent is None:
            result = None
        elif desc.from_parent_local is not None:
            result = self._find_local(parent, desc.from_parent_local)
        elif desc.from_parent_upvalue is not None:
            result = self._upvalue_local(parent, desc.from_parent_upvalue)
        else:
            result = None
        self.upvalue_cache[key] = result
        return result

    # ------------------------------------------------------------------
    # AST walkers
    # ------------------------------------------------------------------
    def _walk_block(self, block: ast.Block, info: FunctionInfo | None) -> None:
        for statement in block.statements:
            self._walk_statement(statement, info)

    def _walk_function(self, func: ast.FunctionExpr, parent_info: FunctionInfo | None) -> None:
        info = func.fn_info or parent_info
        if func.fn_info is not None:
            param_tokens = getattr(func, "param_tokens", [])
            for binding, token in zip(func.fn_info.params, param_tokens):
                self._record_decl(binding, token)
        self._walk_block(func.body, info)

    def _walk_statement(self, node: ast.Node, info: FunctionInfo | None) -> None:
        if isinstance(node, (ast.EmptyStmt, ast.BreakStmt, ast.ContinueStmt,
                            ast.LabelStmt, ast.GotoStmt, ast.TypeAliasStmt)):
            return
        if isinstance(node, ast.LocalStmt):
            for value in node.values:
                self._walk_expr(value, info)
            bindings = getattr(node, "bindings", [])
            tokens = getattr(node, "name_tokens", [])
            for binding, token in zip(bindings, tokens):
                self._record_decl(binding, token)
            return
        if isinstance(node, ast.AssignStmt):
            for target in node.targets:
                self._walk_expr(target, info)
            for value in node.values:
                self._walk_expr(value, info)
            return
        if isinstance(node, ast.CompoundAssignStmt):
            self._walk_expr(node.target, info)
            self._walk_expr(node.value, info)
            return
        if isinstance(node, ast.LocalFunctionStmt):
            self._record_decl(node.binding, getattr(node, "name_token", None))
            self._walk_function(node.func, info)
            return
        if isinstance(node, ast.IfStmt):
            for condition, block in node.branches:
                self._walk_expr(condition, info)
                self._walk_block(block, info)
            if node.else_block is not None:
                self._walk_block(node.else_block, info)
            return
        if isinstance(node, ast.WhileStmt):
            self._walk_expr(node.cond, info)
            self._walk_block(node.body, info)
            return
        if isinstance(node, ast.RepeatStmt):
            self._walk_block(node.body, info)
            self._walk_expr(node.cond, info)
            return
        if isinstance(node, ast.NumericForStmt):
            self._walk_expr(node.start, info)
            self._walk_expr(node.limit, info)
            if node.step is not None:
                self._walk_expr(node.step, info)
            self._record_decl(node.binding, getattr(node, "var_token", None))
            self._walk_block(node.body, info)
            return
        if isinstance(node, ast.GenericForStmt):
            for expression in node.exprs:
                self._walk_expr(expression, info)
            for binding, token in zip(node.bindings, getattr(node, "var_tokens", [])):
                self._record_decl(binding, token)
            self._walk_block(node.body, info)
            return
        if isinstance(node, ast.DoStmt):
            self._walk_block(node.body, info)
            return
        if isinstance(node, ast.ReturnStmt):
            for value in node.values:
                self._walk_expr(value, info)
            return
        if isinstance(node, (ast.Call, ast.MethodCall)):
            self._walk_expr(node, info)
            return
        raise MinifyError(f"unsupported statement node {type(node).__name__}")

    def _walk_expr(self, node: ast.Node, info: FunctionInfo | None) -> None:
        if isinstance(node, (ast.Literal, ast.Vararg)):
            return
        if isinstance(node, ast.Name):
            self._record_ref(node, info)
            return
        if isinstance(node, ast.Unary):
            self._walk_expr(node.operand, info)
            return
        if isinstance(node, ast.Binary):
            self._walk_expr(node.left, info)
            self._walk_expr(node.right, info)
            return
        if isinstance(node, ast.Paren):
            self._walk_expr(node.expr, info)
            return
        if isinstance(node, ast.Index):
            self._walk_expr(node.obj, info)
            self._walk_expr(node.key, info)
            return
        if isinstance(node, ast.Call):
            self._walk_expr(node.func, info)
            for argument in node.args:
                self._walk_expr(argument, info)
            return
        if isinstance(node, ast.MethodCall):
            self._walk_expr(node.obj, info)
            for argument in node.args:
                self._walk_expr(argument, info)
            return
        if isinstance(node, ast.Table):
            for field in node.fields:
                if field.kind == "key":
                    self._walk_expr(field.key, info)
                self._walk_expr(field.value, info)
            return
        if isinstance(node, ast.FunctionExpr):
            self._walk_function(node, info)
            return
        if isinstance(node, ast.IfExpr):
            self._walk_expr(node.cond, info)
            self._walk_expr(node.then_expr, info)
            self._walk_expr(node.else_expr, info)
            return
        raise MinifyError(f"unsupported expression node {type(node).__name__}")


def plan_renames(
    chunk: ast.Chunk,
    info: FunctionInfo,
    tokens: list[Token],
    type_names: set[str] | None = None,
    rng: random.Random | None = None,
) -> RenamePlan:
    planner = _Planner(info, tokens, type_names or set(), chunk.body, rng=rng)
    return planner.build()
