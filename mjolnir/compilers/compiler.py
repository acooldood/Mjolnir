"""AST to stack-IR compiler.

This module is the semantic heart of Mjolnir.  It resolves locals/upvalues into
explicit cells, expands multi-value expressions, lowers Luau-only constructs, and
emits a deliberately small stack IR that the bytecode backend can encode.
"""

from __future__ import annotations

from typing import Any

from ..core import ast
from ..core.errors import CompileError
from .ir import IRFunction, IRInstr, IRProgram
from ..core.resolver import FunctionInfo, GlobalBinding, LocalBinding, UpvalueBinding


_LUA_BINOPS = {
    "+", "-", "*", "/", "//", "%", "^", "..",
    "==", "~=", "<", "<=", ">", ">=",
    "and", "or", "&", "|", "~", "<<", ">>",
}

_LUA_UNOPS = {"-", "not", "#", "~", "tonumber"}


class IRBuilder:
    def __init__(self, compiler: "Compiler", info: FunctionInfo, body: ast.Block) -> None:
        self.compiler = compiler
        self.info = info
        self.body = body
        self.instructions: list[IRInstr] = []
        self.depth: int | None = 0
        self.max_depth = 0
        self.next_slot = info.max_slots
        self.free_slots: list[int] = []
        self.loop_stack: list[tuple[str, str]] = []
        self.label_counter = 0

    # ------------------------------------------------------------------
    # machinery
    # ------------------------------------------------------------------
    def emit(self, op: str, *args: Any, line: int = 0) -> None:
        self.instructions.append(IRInstr(op=op, args=tuple(args), line=line))
        self._adjust(op, args)

    def _require_depth(self) -> int:
        if self.depth is None:
            raise CompileError("internal compiler error: stack depth is unknown here")
        return self.depth

    def _set_depth(self, depth: int | None) -> None:
        self.depth = depth
        if depth is not None and depth > self.max_depth:
            self.max_depth = depth

    def _adjust(self, op: str, args: tuple[Any, ...]) -> None:
        if op in {"label", "nop", "check_step", "box_local"}:
            return
        if op in {"push_const", "push_nil", "push_bool", "load_local", "load_cell", "load_upval", "load_global", "new_table", "closure"}:
            self._set_depth(self._require_depth() + 1)
            return
        if op in {"store_local", "store_cell", "store_upval", "store_global"}:
            self._set_depth(self._require_depth() - 1)
            return
        if op == "pop":
            self._set_depth(self._require_depth() - int(args[0]))
            return
        if op == "dup":
            self._set_depth(self._require_depth() + 1)
            return
        if op == "pick":
            if self._require_depth() < int(args[0]):
                raise CompileError("internal compiler error: PICK past stack bottom")
            self._set_depth(self._require_depth() + 1)
            return
        if op == "get_index":
            self._set_depth(self._require_depth() - 1)
            return
        if op == "set_index":
            self._set_depth(self._require_depth() - 3)
            return
        if op == "get_field":
            return
        if op == "set_field":
            self._set_depth(self._require_depth() - 2)
            return
        if op == "self":
            self._set_depth(self._require_depth() + 1)
            return
        if op == "binary":
            self._set_depth(self._require_depth() - 1)
            return
        if op == "unary":
            return
        if op == "concat":
            self._set_depth(self._require_depth() - int(args[0]) + 1)
            return
        if op == "jump":
            return
        if op in {"jump_if_false", "jump_if_true", "jump_if_nil"}:
            self._set_depth(self._require_depth() - 1)
            return
        if op in {"jump_if_false_keep", "jump_if_true_keep"}:
            # These jump with the tested value still on the stack, but the
            # fall-through path pops it.  Linear depth follows the fall-through.
            self._set_depth(self._require_depth() - 1)
            return
        if op == "call":
            base, nargs, nres = int(args[0]), int(args[1]), int(args[2])
            depth = self.depth
            if depth is not None:
                if nargs >= 0:
                    if depth != base + nargs:
                        raise CompileError(
                            f"internal compiler error: CALL stack mismatch at base {base}, args {nargs}, depth {depth}"
                        )
                elif depth < base:
                    raise CompileError("internal compiler error: CALL base past stack")
            if nres >= 0:
                self._set_depth(base - 1 + nres)
            else:
                self._set_depth(None)
            return
        if op == "return":
            self._set_depth(0)
            return
        if op == "vararg":
            n = int(args[0])
            if n < 0:
                self._set_depth(None)
            else:
                self._set_depth(self._require_depth() + n)
            return
        if op == "iter":
            if self._require_depth() < 1:
                raise CompileError("internal compiler error: ITER on empty stack")
            self._set_depth(self._require_depth() + 2)
            return
        if op == "tappend":
            base = int(args[1])
            self._set_depth(base - 1)
            return
        if op in {"for_test", "for_next"}:
            return
        raise CompileError(f"internal compiler error: unknown IR op {op}")

    def new_label(self, prefix: str) -> str:
        self.label_counter += 1
        return f"@{prefix}:{self.label_counter}"

    def emit_label(self, label: str, line: int = 0) -> None:
        self.emit("label", label, line=line)

    def alloc_temp(self) -> int:
        if self.free_slots:
            return self.free_slots.pop()
        slot = self.next_slot
        self.next_slot += 1
        return slot

    def free_temp(self, slot: int) -> None:
        self.free_slots.append(slot)

    def load_binding(self, binding: Any, line: int = 0) -> None:
        if isinstance(binding, LocalBinding):
            self.emit("load_cell" if binding.captured else "load_local", binding.slot, line=line)
        elif isinstance(binding, UpvalueBinding):
            self.emit("load_upval", binding.index, line=line)
        elif isinstance(binding, GlobalBinding):
            self.emit("load_global", binding.name, line=line)
        else:
            raise CompileError(f"internal compiler error: bad binding {binding!r}")

    def store_binding(self, binding: Any, line: int = 0) -> None:
        if isinstance(binding, LocalBinding):
            self.emit("store_cell" if binding.captured else "store_local", binding.slot, line=line)
        elif isinstance(binding, UpvalueBinding):
            self.emit("store_upval", binding.index, line=line)
        elif isinstance(binding, GlobalBinding):
            self.emit("store_global", binding.name, line=line)
        else:
            raise CompileError(f"internal compiler error: bad binding {binding!r}")

    # ------------------------------------------------------------------
    # expressions
    # ------------------------------------------------------------------
    @staticmethod
    def is_multi_expr(node: ast.Node) -> bool:
        return isinstance(node, (ast.Call, ast.MethodCall, ast.Vararg))

    def compile_expr(self, node: ast.Node, nres: int = 1) -> None:
        """Compile an expression and leave exactly nres values on the stack.

        nres == -1 is the special request-all mode and is only valid for calls
        and varargs.  The caller must consume the results immediately.
        """
        if nres < 0 and nres != -1:
            raise CompileError("internal compiler error: invalid requested result count")
        if isinstance(node, (ast.Call, ast.MethodCall)):
            self.compile_call(node, nres)
            return
        if isinstance(node, ast.Vararg):
            self.emit("vararg", nres, line=node.line)
            return
        if nres == 0:
            self.compile_expr_one(node)
            self.emit("pop", 1, line=node.line)
            return
        if nres == -1:
            raise CompileError("internal compiler error: expression cannot expand to multiple values")
        self.compile_expr_one(node)
        if nres > 1:
            for _ in range(nres - 1):
                self.emit("push_nil", line=node.line)

    def compile_expr_one(self, node: ast.Node) -> None:
        if isinstance(node, ast.Literal):
            if node.kind == "nil":
                self.emit("push_nil", line=node.line)
            elif node.kind == "boolean":
                self.emit("push_bool", bool(node.value), line=node.line)
            else:
                self.emit("push_const", node.value, line=node.line)
            return
        if isinstance(node, ast.Name):
            if node.binding is None:
                raise CompileError("internal compiler error: unresolved name")
            self.load_binding(node.binding, line=node.line)
            return
        if isinstance(node, ast.Paren):
            self.compile_expr(node.expr, 1)
            return
        if isinstance(node, ast.Unary):
            if node.op not in _LUA_UNOPS:
                raise CompileError(f"unsupported unary operator {node.op!r}")
            self.compile_expr(node.operand, 1)
            self.emit("unary", node.op, line=node.line)
            return
        if isinstance(node, ast.Binary):
            self.compile_binary(node)
            return
        if isinstance(node, ast.Index):
            self.compile_expr(node.obj, 1)
            if isinstance(node.key, ast.Literal) and node.key.kind == "string":
                self.emit("get_field", node.key.value, line=node.line)
            else:
                self.compile_expr(node.key, 1)
                self.emit("get_index", line=node.line)
            return
        if isinstance(node, ast.Table):
            self.compile_table(node)
            return
        if isinstance(node, ast.FunctionExpr):
            if node.fn_info is None:
                raise CompileError("internal compiler error: unresolved function")
            nested = self.compiler.compile_function(node.fn_info, node.body)
            self.emit("closure", nested, line=node.line)
            return
        if isinstance(node, ast.IfExpr):
            self.compile_if_expression(node)
            return
        raise CompileError(f"unsupported expression node {type(node).__name__}")

    def compile_binary(self, node: ast.Binary) -> None:
        op = node.op
        if op == "and":
            end = self.new_label("and")
            self.compile_expr(node.left, 1)
            self.emit("jump_if_false_keep", end, line=node.line)
            self.compile_expr(node.right, 1)
            self.emit_label(end, line=node.line)
            return
        if op == "or":
            end = self.new_label("or")
            self.compile_expr(node.left, 1)
            self.emit("jump_if_true_keep", end, line=node.line)
            self.compile_expr(node.right, 1)
            self.emit_label(end, line=node.line)
            return
        if op not in _LUA_BINOPS:
            raise CompileError(f"unsupported binary operator {op!r}")
        self.compile_expr(node.left, 1)
        self.compile_expr(node.right, 1)
        self.emit("binary", op, line=node.line)

    def compile_if_expression(self, node: ast.IfExpr) -> None:
        else_label = self.new_label("ifelse")
        end_label = self.new_label("ifend")
        base = self._require_depth()
        self.compile_expr(node.cond, 1)
        self.emit("jump_if_false", else_label, line=node.line)
        self.compile_expr(node.then_expr, 1)
        self.emit("jump", end_label, line=node.line)
        self.emit_label(else_label, line=node.line)
        # The else branch is reached with the condition already popped.
        self._set_depth(base)
        self.compile_expr(node.else_expr, 1)
        self.emit_label(end_label, line=node.line)

    def compile_table(self, node: ast.Table) -> None:
        table_slot = self.alloc_temp()
        self.emit("new_table", line=node.line)
        self.emit("store_local", table_slot, line=node.line)
        array_index = 1
        last_index = len(node.fields) - 1
        for index, field in enumerate(node.fields):
            if field.kind == "array" and index == last_index and self.is_multi_expr(field.value):
                base = self._require_depth() + 1
                self.compile_expr(field.value, -1)
                self.emit("tappend", table_slot, base, array_index, -1, line=field.line)
                continue
            self.emit("load_local", table_slot, line=field.line)
            if field.kind == "array":
                self.emit("push_const", array_index, line=field.line)
                array_index += 1
            elif field.kind == "name":
                self.emit("push_const", field.key, line=field.line)
            elif field.kind == "key":
                self.compile_expr(field.key, 1)
            else:
                raise CompileError(f"bad table field kind {field.kind!r}")
            self.compile_expr(field.value, 1)
            self.emit("set_index", line=field.line)
        self.emit("load_local", table_slot, line=node.line)
        self.free_temp(table_slot)

    def compile_call(self, node: ast.Call | ast.MethodCall, nres: int) -> None:
        base = self._require_depth() + 1
        if isinstance(node, ast.Call):
            self.compile_expr(node.func, 1)
            args = node.args
        else:
            self.compile_expr(node.obj, 1)
            self.emit("self", node.method, line=node.line)
            args = node.args
        expanded = False
        fixed_count = len(args) + (1 if isinstance(node, ast.MethodCall) else 0)
        for index, arg in enumerate(args):
            if index == len(args) - 1 and self.is_multi_expr(arg):
                self.compile_expr(arg, -1)
                expanded = True
            else:
                self.compile_expr(arg, 1)
        nargs = -1 if expanded else fixed_count
        self.emit("call", base, nargs, nres, line=node.line)

    def compile_values(self, values: list[ast.Node], target_count: int) -> None:
        if target_count < 0:
            raise CompileError("internal compiler error: negative target count")
        produced = 0
        for index, value in enumerate(values):
            if index >= target_count:
                if self.is_multi_expr(value):
                    self.compile_expr(value, 0)
                else:
                    self.compile_expr(value, 1)
                    self.emit("pop", 1, line=value.line)
                continue
            if index == len(values) - 1:
                need = target_count - index
                if self.is_multi_expr(value):
                    self.compile_expr(value, need)
                else:
                    self.compile_expr(value, 1)
                    if need > 1:
                        for _ in range(need - 1):
                            self.emit("push_nil", line=value.line)
                produced += need
            else:
                self.compile_expr(value, 1)
                produced += 1
        for _ in range(target_count - produced):
            self.emit("push_nil")

    # ------------------------------------------------------------------
    # statements
    # ------------------------------------------------------------------
    def compile_block(self, block: ast.Block) -> None:
        for statement in block.statements:
            self.compile_statement(statement)

    def compile_statement(self, stmt: ast.Node) -> None:
        if isinstance(stmt, (ast.EmptyStmt, ast.TypeAliasStmt)):
            return
        if isinstance(stmt, ast.LocalStmt):
            self.compile_local(stmt)
            return
        if isinstance(stmt, ast.AssignStmt):
            self.compile_assign(stmt)
            return
        if isinstance(stmt, ast.CompoundAssignStmt):
            self.compile_compound_assign(stmt)
            return
        if isinstance(stmt, ast.LocalFunctionStmt):
            self.compile_local_function(stmt)
            return
        if isinstance(stmt, ast.IfStmt):
            self.compile_if(stmt)
            return
        if isinstance(stmt, ast.WhileStmt):
            self.compile_while(stmt)
            return
        if isinstance(stmt, ast.RepeatStmt):
            self.compile_repeat(stmt)
            return
        if isinstance(stmt, ast.NumericForStmt):
            self.compile_numeric_for(stmt)
            return
        if isinstance(stmt, ast.GenericForStmt):
            self.compile_generic_for(stmt)
            return
        if isinstance(stmt, ast.DoStmt):
            self.compile_block(stmt.body)
            return
        if isinstance(stmt, ast.ReturnStmt):
            self.compile_return(stmt)
            return
        if isinstance(stmt, ast.BreakStmt):
            if not self.loop_stack:
                raise CompileError("internal compiler error: break outside loop")
            self.emit("jump", self.loop_stack[-1][0], line=stmt.line)
            return
        if isinstance(stmt, ast.ContinueStmt):
            if not self.loop_stack:
                raise CompileError("internal compiler error: continue outside loop")
            self.emit("jump", self.loop_stack[-1][1], line=stmt.line)
            return
        if isinstance(stmt, ast.LabelStmt):
            self.emit_label(f"@U:{stmt.label}", line=stmt.line)
            return
        if isinstance(stmt, ast.GotoStmt):
            self.emit("jump", f"@U:{stmt.label}", line=stmt.line)
            return
        if isinstance(stmt, (ast.Call, ast.MethodCall)):
            self.compile_expr(stmt, 0)
            return
        raise CompileError(f"unsupported statement node {type(stmt).__name__}")

    def compile_local(self, stmt: ast.LocalStmt) -> None:
        count = len(stmt.names)
        self.compile_values(stmt.values, count)
        for index, binding in enumerate(stmt.bindings):
            self.emit("pick", count - index, line=stmt.line)
            self.emit("store_local", binding.slot, line=stmt.line)
            if binding.captured:
                self.emit("box_local", binding.slot, line=stmt.line)
        self.emit("pop", count, line=stmt.line)

    def compile_local_function(self, stmt: ast.LocalFunctionStmt) -> None:
        binding = stmt.binding
        if binding is None:
            raise CompileError("internal compiler error: unresolved local function")
        if binding.captured:
            self.emit("push_nil", line=stmt.line)
            self.emit("store_local", binding.slot, line=stmt.line)
            self.emit("box_local", binding.slot, line=stmt.line)
        nested = self.compiler.compile_function(stmt.func.fn_info, stmt.func.body)
        self.emit("closure", nested, line=stmt.line)
        if binding.captured:
            self.emit("store_cell", binding.slot, line=stmt.line)
        else:
            self.emit("store_local", binding.slot, line=stmt.line)

    def _prepare_target(self, target: ast.Node) -> tuple[str, int | None, int | None]:
        if isinstance(target, ast.Name):
            return ("binding", None, None)
        if isinstance(target, ast.Index):
            obj_slot = self.alloc_temp()
            key_slot = self.alloc_temp()
            self.compile_expr(target.obj, 1)
            self.emit("store_local", obj_slot, line=target.line)
            self.compile_expr(target.key, 1)
            self.emit("store_local", key_slot, line=target.line)
            return ("index", obj_slot, key_slot)
        raise CompileError("internal compiler error: invalid assignment target")

    def compile_assign(self, stmt: ast.AssignStmt) -> None:
        count = len(stmt.targets)
        prepared: list[tuple[str, int | None, int | None]] = []
        for target in stmt.targets:
            prepared.append(self._prepare_target(target))
        self.compile_values(stmt.values, count)
        for index, (target, prep) in enumerate(zip(stmt.targets, prepared)):
            kind, obj_slot, key_slot = prep
            if kind == "binding":
                if not isinstance(target, ast.Name) or target.binding is None:
                    raise CompileError("internal compiler error: unresolved assignment target")
                self.emit("pick", count - index, line=stmt.line)
                self.store_binding(target.binding, line=stmt.line)
            else:
                assert obj_slot is not None and key_slot is not None
                self.emit("load_local", obj_slot, line=stmt.line)
                self.emit("load_local", key_slot, line=stmt.line)
                self.emit("pick", count - index + 2, line=stmt.line)
                self.emit("set_index", line=stmt.line)
        self.emit("pop", count, line=stmt.line)
        for _, obj_slot, key_slot in prepared:
            if obj_slot is not None:
                self.free_temp(obj_slot)
            if key_slot is not None:
                self.free_temp(key_slot)

    def compile_compound_assign(self, stmt: ast.CompoundAssignStmt) -> None:
        op = stmt.op
        if isinstance(stmt.target, ast.Name):
            if stmt.target.binding is None:
                raise CompileError("internal compiler error: unresolved compound target")
            self.load_binding(stmt.target.binding, line=stmt.line)
            self.compile_expr(stmt.value, 1)
            self.emit("binary", op, line=stmt.line)
            self.store_binding(stmt.target.binding, line=stmt.line)
            return
        if isinstance(stmt.target, ast.Index):
            obj_slot = self.alloc_temp()
            key_slot = self.alloc_temp()
            value_slot = self.alloc_temp()
            self.compile_expr(stmt.target.obj, 1)
            self.emit("store_local", obj_slot, line=stmt.line)
            self.compile_expr(stmt.target.key, 1)
            self.emit("store_local", key_slot, line=stmt.line)
            self.emit("load_local", obj_slot, line=stmt.line)
            self.emit("load_local", key_slot, line=stmt.line)
            self.emit("get_index", line=stmt.line)
            self.compile_expr(stmt.value, 1)
            self.emit("binary", op, line=stmt.line)
            self.emit("store_local", value_slot, line=stmt.line)
            self.emit("load_local", obj_slot, line=stmt.line)
            self.emit("load_local", key_slot, line=stmt.line)
            self.emit("load_local", value_slot, line=stmt.line)
            self.emit("set_index", line=stmt.line)
            self.free_temp(value_slot)
            self.free_temp(key_slot)
            self.free_temp(obj_slot)
            return
        raise CompileError("invalid compound assignment target")

    def compile_if(self, stmt: ast.IfStmt) -> None:
        end = self.new_label("ifend")
        for cond, body in stmt.branches:
            next_branch = self.new_label("ifnext")
            self.compile_expr(cond, 1)
            self.emit("jump_if_false", next_branch, line=stmt.line)
            self.compile_block(body)
            self.emit("jump", end, line=stmt.line)
            self.emit_label(next_branch, line=stmt.line)
        if stmt.else_block is not None:
            self.compile_block(stmt.else_block)
        self.emit_label(end, line=stmt.line)

    def compile_while(self, stmt: ast.WhileStmt) -> None:
        start = self.new_label("whilestart")
        end = self.new_label("whileend")
        self.emit_label(start, line=stmt.line)
        self.compile_expr(stmt.cond, 1)
        self.emit("jump_if_false", end, line=stmt.line)
        self.loop_stack.append((end, start))
        self.compile_block(stmt.body)
        self.loop_stack.pop()
        self.emit("jump", start, line=stmt.line)
        self.emit_label(end, line=stmt.line)

    def compile_repeat(self, stmt: ast.RepeatStmt) -> None:
        start = self.new_label("repeatstart")
        cond_label = self.new_label("repeatcond")
        end = self.new_label("repeatend")
        self.emit_label(start, line=stmt.line)
        self.loop_stack.append((end, cond_label))
        self.compile_block(stmt.body)
        self.loop_stack.pop()
        self.emit_label(cond_label, line=stmt.line)
        self.compile_expr(stmt.cond, 1)
        self.emit("jump_if_false", start, line=stmt.line)
        self.emit_label(end, line=stmt.line)

    def compile_numeric_for(self, stmt: ast.NumericForStmt) -> None:
        counter = self.alloc_temp()
        limit = self.alloc_temp()
        step = self.alloc_temp()
        self.compile_expr(stmt.start, 1)
        self.emit("unary", "tonumber", line=stmt.line)
        self.emit("store_local", counter, line=stmt.line)
        self.compile_expr(stmt.limit, 1)
        self.emit("unary", "tonumber", line=stmt.line)
        self.emit("store_local", limit, line=stmt.line)
        if stmt.step is None:
            self.emit("push_const", 1, line=stmt.line)
        else:
            self.compile_expr(stmt.step, 1)
        self.emit("unary", "tonumber", line=stmt.line)
        self.emit("store_local", step, line=stmt.line)
        self.emit("check_step", step, line=stmt.line)
        start = self.new_label("forstart")
        body_label = self.new_label("forbody")
        increment = self.new_label("forinc")
        end = self.new_label("forend")
        self.emit_label(start, line=stmt.line)
        self.emit("for_test", counter, limit, step, end, line=stmt.line)
        self.emit_label(body_label, line=stmt.line)
        self.emit("load_local", counter, line=stmt.line)
        self.emit("store_local", stmt.binding.slot, line=stmt.line)
        if stmt.binding.captured:
            self.emit("box_local", stmt.binding.slot, line=stmt.line)
        self.loop_stack.append((end, increment))
        self.compile_block(stmt.body)
        self.loop_stack.pop()
        self.emit_label(increment, line=stmt.line)
        self.emit("for_next", counter, step, limit, body_label, end, line=stmt.line)
        self.emit_label(end, line=stmt.line)
        self.free_temp(step)
        self.free_temp(limit)
        self.free_temp(counter)

    def compile_generic_for(self, stmt: ast.GenericForStmt) -> None:
        f_slot = self.alloc_temp()
        state_slot = self.alloc_temp()
        control_slot = self.alloc_temp()
        if stmt.generalized:
            self.compile_expr(stmt.exprs[0], 1)
            self.emit("iter", line=stmt.line)
        else:
            self.compile_values(stmt.exprs, 3)
        self.emit("store_local", control_slot, line=stmt.line)
        self.emit("store_local", state_slot, line=stmt.line)
        self.emit("store_local", f_slot, line=stmt.line)
        start = self.new_label("genstart")
        fail = self.new_label("genfail")
        end = self.new_label("genend")
        nvars = len(stmt.bindings)
        self.emit_label(start, line=stmt.line)
        self.emit("load_local", f_slot, line=stmt.line)
        self.emit("load_local", state_slot, line=stmt.line)
        self.emit("load_local", control_slot, line=stmt.line)
        call_base = self._require_depth() - 2
        self.emit("call", call_base, 2, nvars, line=stmt.line)
        # Store the results directly into the loop variables, last first.  This
        # keeps the stack empty at the loop back-edge and at the failure join,
        # so stack depth stays linear and the verifier can follow it.
        for binding in reversed(stmt.bindings):
            self.emit("store_local", binding.slot, line=stmt.line)
            if binding.captured:
                self.emit("box_local", binding.slot, line=stmt.line)
        self.load_binding(stmt.bindings[0], line=stmt.line)
        self.emit("jump_if_nil", fail, line=stmt.line)
        self.load_binding(stmt.bindings[0], line=stmt.line)
        self.emit("store_local", control_slot, line=stmt.line)
        self.loop_stack.append((end, start))
        self.compile_block(stmt.body)
        self.loop_stack.pop()
        self.emit("jump", start, line=stmt.line)
        self.emit_label(fail, line=stmt.line)
        self.emit_label(end, line=stmt.line)
        self.free_temp(control_slot)
        self.free_temp(state_slot)
        self.free_temp(f_slot)

    def compile_return(self, stmt: ast.ReturnStmt) -> None:
        if not stmt.values:
            self.emit("return", 1, 0, line=stmt.line)
            return
        base = self._require_depth() + 1
        if self.is_multi_expr(stmt.values[-1]):
            for value in stmt.values[:-1]:
                self.compile_expr(value, 1)
            self.compile_expr(stmt.values[-1], -1)
            self.emit("return", base, -1, line=stmt.line)
            return
        for value in stmt.values:
            self.compile_expr(value, 1)
        self.emit("return", base, len(stmt.values), line=stmt.line)

    # ------------------------------------------------------------------
    # entry
    # ------------------------------------------------------------------
    def build(self) -> IRFunction:
        for param in self.info.params:
            if param.captured:
                self.emit("box_local", param.slot)
        self.compile_block(self.body)
        self.emit("return", 1, 0)
        num_locals = max(self.info.max_slots, self.next_slot)
        return IRFunction(
            name=self.info.name,
            params=len(self.info.params),
            vararg=self.info.vararg,
            num_locals=num_locals,
            upvalues=list(self.info.upvalues),
            instructions=self.instructions,
            max_stack=self.max_depth,
            line=self.info.node.line if self.info.node is not None else 0,
            is_main=self.info.is_main,
            debug_name=self.info.name,
        )


class Compiler:
    def __init__(self, filename: str = "<input>", mode: str = "lua") -> None:
        self.filename = filename
        self.mode = mode

    def compile_function(self, info: FunctionInfo, body: ast.Block) -> IRFunction:
        builder = IRBuilder(self, info, body)
        return builder.build()

    def compile(self, chunk: ast.Chunk, info: FunctionInfo) -> IRProgram:
        main = self.compile_function(info, chunk.body)
        return IRProgram(
            main=main,
            filename=self.filename,
            mode=self.mode,
            source_chars=0,
        )


def compile_chunk(chunk: ast.Chunk, info: FunctionInfo) -> IRProgram:
    return Compiler(chunk.filename, chunk.mode).compile(chunk, info)
