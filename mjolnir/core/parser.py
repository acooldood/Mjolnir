"""Recursive-descent parser for Lua 5.1-5.4 and a practical Luau subset."""

from __future__ import annotations

from typing import Any, Iterable

from . import ast
from .errors import ParseError
from .lexer import Lexer, tokenize
from .tokens import Token


_BINARY_BP: dict[str, tuple[int, int]] = {
    "or": (1, 2),
    "and": (3, 4),
    "<": (5, 6), ">": (5, 6), "<=": (5, 6), ">=": (5, 6), "~=": (5, 6), "==": (5, 6),
    "|": (7, 8),
    "~": (9, 10),
    "&": (11, 12),
    "<<": (13, 14), ">>": (13, 14),
    "..": (15, 14),  # right associative
    "+": (16, 17), "-": (16, 17),
    "*": (18, 19), "/": (18, 19), "//": (18, 19), "%": (18, 19),
    "^": (21, 20),  # right associative, binds tighter than unary minus
}

_UNARY = frozenset({"not", "-", "#", "~"})


class Parser:
    def __init__(self, tokens: list[Token], filename: str = "<input>", mode: str = "lua") -> None:
        self.tokens = tokens
        self.filename = filename
        self.mode = mode.lower()
        self.pos = 0
        self.type_depth = 0
        self.type_names: set[str] = set()

    # ------------------------------------------------------------------
    # token helpers
    # ------------------------------------------------------------------
    @property
    def current(self) -> Token:
        return self.tokens[self.pos]

    def peek(self, offset: int = 1) -> Token:
        p = self.pos + offset
        return self.tokens[p] if p < len(self.tokens) else self.tokens[-1]

    def at_end(self) -> bool:
        return self.current.kind == "eof"

    def check(self, value: str) -> bool:
        return self.current.is_(value)

    def check_kind(self, kind: str) -> bool:
        return self.current.kind == kind

    def advance(self) -> Token:
        tok = self.current
        if tok.kind != "eof":
            self.pos += 1
        if self.type_depth > 0 and tok.kind == "name":
            self.type_names.add(tok.value)
        return tok

    def accept(self, value: str) -> Token | None:
        if self.check(value):
            return self.advance()
        return None

    def expect(self, value: str) -> Token:
        if self.check(value):
            return self.advance()
        self.error(f"expected {value!r}, got {self.current.raw or self.current.kind!r}")
        raise AssertionError("unreachable")

    def expect_kind(self, kind: str, what: str) -> Token:
        if self.current.kind == kind:
            return self.advance()
        self.error(f"expected {what}, got {self.current.raw or self.current.kind!r}")
        raise AssertionError("unreachable")

    def error(self, message: str, token: Token | None = None) -> None:
        tok = token or self.current
        raise ParseError(message, tok.line, tok.column, self.filename)

    def is_block_end(self) -> bool:
        if self.current.kind == "eof":
            return True
        return self.current.kind == "kw" and self.current.value in {
            "end", "else", "elseif", "until",
        }

    # ------------------------------------------------------------------
    # entry points
    # ------------------------------------------------------------------
    def parse(self) -> ast.Chunk:
        body = self.parse_block()
        if not self.at_end():
            self.error("unexpected token after chunk")
        return ast.Chunk(body=body, mode=self.mode, filename=self.filename)

    def parse_expression_only(self) -> ast.Node:
        expr = self.parse_expr()
        if not self.at_end():
            self.error("extra tokens in expression")
        return expr

    # ------------------------------------------------------------------
    # blocks and statements
    # ------------------------------------------------------------------
    def parse_block(self) -> ast.Block:
        start = self.current
        statements: list[ast.Node] = []
        while not self.is_block_end():
            start_token = self.current
            stmt = self.parse_statement()
            if stmt is not None:
                end_token = self.tokens[self.pos - 1] if self.pos else start_token
                setattr(stmt, "span", (start_token.start, end_token.end))
                statements.append(stmt)
            self.accept(";")
            if isinstance(stmt, ast.ReturnStmt):
                while self.accept(";"):
                    pass
                if not self.is_block_end():
                    self.error("statement after return")
        return ast.Block(statements=statements, line=start.line, column=start.column)

    def parse_statement(self) -> ast.Node | None:
        tok = self.current
        if tok.kind == "op" and tok.value == ";":
            self.advance()
            return ast.EmptyStmt(line=tok.line, column=tok.column)
        if tok.kind == "kw":
            value = tok.value
            if value == "local":
                return self.parse_local()
            if value == "function":
                return self.parse_function_statement()
            if value == "if":
                return self.parse_if_statement()
            if value == "while":
                return self.parse_while()
            if value == "repeat":
                return self.parse_repeat()
            if value == "for":
                return self.parse_for()
            if value == "do":
                self.advance()
                body = self.parse_block()
                self.expect("end")
                return ast.DoStmt(body=body, line=tok.line, column=tok.column)
            if value == "return":
                return self.parse_return()
            if value == "break":
                self.advance()
                return ast.BreakStmt(line=tok.line, column=tok.column)
            if value == "goto":
                self.advance()
                label = self.expect_kind("name", "label name")
                return ast.GotoStmt(label=label.value, line=tok.line, column=tok.column)
        if tok.kind == "name" and self.mode == "luau":
            if tok.value == "type" and self.looks_like_type_alias():
                return self.parse_type_alias()
            if tok.value == "export":
                export_tok = self.advance()
                if not (self.current.kind == "name" and self.current.value == "type"):
                    self.error("only export type is supported", export_tok)
                return self.parse_type_alias()
            if tok.value == "continue" and self.continues_here():
                self.advance()
                return ast.ContinueStmt(line=tok.line, column=tok.column)
        if tok.kind == "op" and tok.value == "::":
            self.advance()
            label = self.expect_kind("name", "label name")
            self.expect("::")
            return ast.LabelStmt(label=label.value, line=tok.line, column=tok.column)
        return self.parse_expr_statement()

    def parse_local(self) -> ast.Node:
        tok = self.expect("local")
        if self.check("function"):
            self.advance()
            name = self.expect_kind("name", "function name")
            func = self.parse_function_body(name=name.value)
            stmt = ast.LocalFunctionStmt(
                name=name.value, func=func, line=tok.line, column=tok.column,
            )
            stmt.name_token = name
            return stmt
        names: list[str] = []
        name_tokens: list[Token] = []
        while True:
            name = self.expect_kind("name", "local name")
            names.append(name.value)
            name_tokens.append(name)
            if self.mode == "luau" and self.accept(":"):
                self.parse_type()
            if self.accept("<"):
                # Lua 5.4 local attributes: <const>, <close>
                while not self.check(">") and not self.at_end():
                    self.advance()
                self.expect(">")
            if not self.accept(","):
                break
        values: list[ast.Node] = []
        if self.accept("="):
            values = self.parse_expr_list()
        stmt = ast.LocalStmt(names=names, values=values, line=tok.line, column=tok.column)
        stmt.name_tokens = name_tokens
        return stmt

    def parse_function_statement(self) -> ast.Node:
        tok = self.expect("function")
        first = self.expect_kind("name", "function name")
        target: ast.Node = ast.Name(id=first.value, line=first.line, column=first.column)
        target.token = first
        debug_name = first.value
        is_method = False
        while True:
            if self.accept("."):
                part = self.expect_kind("name", "field name")
                key = ast.Literal(value=part.value.encode("utf-8"), kind="string", raw=part.raw, line=part.line, column=part.column)
                target = ast.Index(obj=target, key=key, line=part.line, column=part.column)
                debug_name += "." + part.value
                continue
            if self.accept(":"):
                part = self.expect_kind("name", "method name")
                key = ast.Literal(value=part.value.encode("utf-8"), kind="string", raw=part.raw, line=part.line, column=part.column)
                target = ast.Index(obj=target, key=key, line=part.line, column=part.column)
                debug_name += ":" + part.value
                is_method = True
            break
        func = self.parse_function_body(name=debug_name, is_method=is_method)
        return ast.AssignStmt(targets=[target], values=[func], line=tok.line, column=tok.column)

    def parse_if_statement(self) -> ast.Node:
        tok = self.expect("if")
        branches: list[tuple[ast.Node, ast.Block]] = []
        cond = self.parse_expr()
        self.expect("then")
        body = self.parse_block()
        branches.append((cond, body))
        else_block: ast.Block | None = None
        while self.check("elseif"):
            self.advance()
            cond = self.parse_expr()
            self.expect("then")
            body = self.parse_block()
            branches.append((cond, body))
        if self.accept("else"):
            else_block = self.parse_block()
        self.expect("end")
        return ast.IfStmt(branches=branches, else_block=else_block, line=tok.line, column=tok.column)

    def parse_while(self) -> ast.Node:
        tok = self.expect("while")
        cond = self.parse_expr()
        self.expect("do")
        body = self.parse_block()
        self.expect("end")
        return ast.WhileStmt(cond=cond, body=body, line=tok.line, column=tok.column)

    def parse_repeat(self) -> ast.Node:
        tok = self.expect("repeat")
        body = self.parse_block()
        self.expect("until")
        cond = self.parse_expr()
        return ast.RepeatStmt(body=body, cond=cond, line=tok.line, column=tok.column)

    def parse_for(self) -> ast.Node:
        tok = self.expect("for")
        first = self.expect_kind("name", "loop variable")
        if self.mode == "luau" and self.accept(":"):
            self.parse_type()
        if self.accept("="):
            start = self.parse_expr()
            self.expect(",")
            limit = self.parse_expr()
            step = None
            if self.accept(","):
                step = self.parse_expr()
            self.expect("do")
            body = self.parse_block()
            self.expect("end")
            stmt = ast.NumericForStmt(
                var=first.value, start=start, limit=limit, step=step, body=body,
                line=tok.line, column=tok.column,
            )
            stmt.var_token = first
            return stmt
        names = [first.value]
        var_tokens = [first]
        while self.accept(","):
            name = self.expect_kind("name", "loop variable")
            names.append(name.value)
            var_tokens.append(name)
            if self.mode == "luau" and self.accept(":"):
                self.parse_type()
        self.expect("in")
        exprs = self.parse_expr_list()
        self.expect("do")
        body = self.parse_block()
        self.expect("end")
        stmt = ast.GenericForStmt(
            vars=names, exprs=exprs, body=body, line=tok.line, column=tok.column,
        )
        stmt.var_tokens = var_tokens
        return stmt

    def parse_return(self) -> ast.Node:
        tok = self.expect("return")
        values: list[ast.Node] = []
        if not self.is_block_end() and not self.check(";"):
            values = self.parse_expr_list()
        self.accept(";")
        return ast.ReturnStmt(values=values, line=tok.line, column=tok.column)

    def looks_like_type_alias(self) -> bool:
        if not (self.current.kind == "name" and self.current.value == "type"):
            return False
        name = self.peek(1)
        if name.kind != "name":
            return False
        after = self.peek(2)
        return after.is_("=") or after.is_("<")

    def continues_here(self) -> bool:
        """Distinguish Luau's contextual `continue` statement from a call."""
        nxt = self.peek(1)
        if self.is_call_start(nxt):
            return False
        if nxt.kind == "op" and nxt.value in {".", "[", ":"}:
            return False
        return True

    def parse_type_alias(self) -> ast.Node:
        tok = self.current
        if not (tok.kind == "name" and tok.value == "type"):
            self.error("expected 'type'")
        self.advance()
        name = self.expect_kind("name", "type name")
        self.type_names.add(name.value)
        if self.check("<"):
            self.type_depth += 1
            try:
                self.skip_balanced(">", "<")
            finally:
                self.type_depth -= 1
        self.expect("=")
        self.parse_type()
        return ast.TypeAliasStmt(name=name.value, line=tok.line, column=tok.column)

    def parse_expr_statement(self) -> ast.Node:
        tok = self.current
        first = self.parse_suffixed_expr()
        if self.check("=") or self.check(","):
            targets = [first]
            while self.accept(","):
                targets.append(self.parse_suffixed_expr())
            self.expect("=")
            for target in targets:
                if not isinstance(target, (ast.Name, ast.Index)):
                    self.error("invalid assignment target", tok)
            values = self.parse_expr_list()
            return ast.AssignStmt(targets=targets, values=values, line=tok.line, column=tok.column)
        compounds = {"+=", "-=", "*=", "/=", "//=", "%=", "^=", "..="}
        if self.current.kind == "op" and self.current.value in compounds:
            if self.mode != "luau":
                self.error("compound assignment is only available in Luau mode")
            if not isinstance(first, (ast.Name, ast.Index)):
                self.error("invalid compound assignment target")
            op = self.advance().value[:-1]
            value = self.parse_expr()
            return ast.CompoundAssignStmt(
                target=first, op=op, value=value, line=tok.line, column=tok.column,
            )
        if not isinstance(first, (ast.Call, ast.MethodCall)):
            self.error("expression statement must be a function call")
        return first

    # ------------------------------------------------------------------
    # expressions
    # ------------------------------------------------------------------
    def parse_expr_list(self) -> list[ast.Node]:
        values = [self.parse_expr()]
        while self.accept(","):
            values.append(self.parse_expr())
        return values

    def parse_expr(self, limit: int = 0) -> ast.Node:
        tok = self.current
        if (tok.kind == "kw" and tok.value == "not") or (tok.kind == "op" and tok.value in {"-", "#", "~"}):
            self.advance()
            operand = self.parse_expr(18)
            left: ast.Node = ast.Unary(op=tok.value, operand=operand, line=tok.line, column=tok.column)
        else:
            left = self.parse_primary()
            left = self.parse_suffixes(left)
        while True:
            tok = self.current
            if tok.kind not in ("op", "kw"):
                break
            op = tok.value
            if op not in _BINARY_BP:
                break
            left_bp, right_bp = _BINARY_BP[op]
            if left_bp <= limit:
                break
            self.advance()
            right = self.parse_expr(right_bp)
            left = ast.Binary(op=op, left=left, right=right, line=tok.line, column=tok.column)
        return left

    def parse_primary(self) -> ast.Node:
        tok = self.current
        if tok.kind == "number":
            self.advance()
            return ast.Literal(value=tok.value, kind="number", raw=tok.raw, line=tok.line, column=tok.column)
        if tok.kind == "string":
            self.advance()
            return ast.Literal(value=tok.value, kind="string", raw=tok.raw, line=tok.line, column=tok.column)
        if tok.kind == "interp":
            self.advance()
            return self.build_interpolation(tok)
        if tok.kind == "name":
            self.advance()
            node = ast.Name(id=tok.value, line=tok.line, column=tok.column)
            node.token = tok
            return node
        if tok.kind == "kw":
            if tok.value == "nil":
                self.advance()
                return ast.Literal(value=None, kind="nil", raw=tok.raw, line=tok.line, column=tok.column)
            if tok.value in ("true", "false"):
                self.advance()
                return ast.Literal(value=(tok.value == "true"), kind="boolean", raw=tok.raw, line=tok.line, column=tok.column)
            if tok.value == "function":
                self.advance()
                return self.parse_function_body(name="anonymous")
            if tok.value == "if" and self.mode == "luau":
                return self.parse_if_expression()
        if tok.kind == "op":
            if tok.value == "...":
                self.advance()
                return ast.Vararg(line=tok.line, column=tok.column)
            if tok.value == "(":
                self.advance()
                expr = self.parse_expr()
                self.expect(")")
                return ast.Paren(expr=expr, line=tok.line, column=tok.column)
            if tok.value == "{":
                return self.parse_table()
        self.error(f"unexpected token {tok.raw or tok.kind!r} in expression")
        raise AssertionError("unreachable")

    def parse_suffixes(self, expr: ast.Node) -> ast.Node:
        while True:
            tok = self.current
            if tok.kind == "op" and tok.value == ".":
                self.advance()
                name = self.expect_kind("name", "field name")
                key = ast.Literal(value=name.value.encode("utf-8"), kind="string", raw=name.raw, line=name.line, column=name.column)
                expr = ast.Index(obj=expr, key=key, line=name.line, column=name.column)
                continue
            if tok.kind == "op" and tok.value == "[":
                self.advance()
                key_expr = self.parse_expr()
                self.expect("]")
                expr = ast.Index(obj=expr, key=key_expr, line=tok.line, column=tok.column)
                continue
            if tok.kind == "op" and tok.value == ":" and expr is not None:
                self.advance()
                method = self.expect_kind("name", "method name")
                args = self.parse_call_args()
                expr = ast.MethodCall(obj=expr, method=method.value, args=args, line=method.line, column=method.column)
                continue
            if tok.kind == "op" and tok.value == "::" and self.mode == "luau":
                self.advance()
                self.parse_type()
                continue
            if self.is_call_start(tok):
                args = self.parse_call_args()
                expr = ast.Call(func=expr, args=args, line=tok.line, column=tok.column)
                continue
            return expr

    def parse_suffixed_expr(self) -> ast.Node:
        return self.parse_suffixes(self.parse_primary())

    def is_call_start(self, tok: Token) -> bool:
        if tok.kind == "string":
            return True
        if tok.kind == "interp":
            return True
        return tok.kind == "op" and tok.value in ("(", "{")

    def parse_call_args(self) -> list[ast.Node]:
        tok = self.current
        if tok.kind == "string":
            self.advance()
            return [ast.Literal(value=tok.value, kind="string", raw=tok.raw, line=tok.line, column=tok.column)]
        if tok.kind == "interp":
            self.advance()
            return [self.build_interpolation(tok)]
        if self.accept("{"):
            return [self.parse_table(after_open=True)]
        self.expect("(")
        args: list[ast.Node] = []
        if not self.check(")"):
            args = self.parse_expr_list()
        self.expect(")")
        return args

    def parse_table(self, after_open: bool = False) -> ast.Table:
        tok = self.current
        if not after_open:
            self.expect("{")
        fields: list[ast.TableField] = []
        while not self.check("}"):
            if self.at_end():
                self.error("unfinished table constructor")
            ftok = self.current
            if self.accept("["):
                key = self.parse_expr()
                self.expect("]")
                self.expect("=")
                value = self.parse_expr()
                fields.append(ast.TableField(kind="key", key=key, value=value, line=ftok.line, column=ftok.column))
            elif ftok.kind == "name" and self.peek().is_("="):
                self.advance()
                self.advance()
                value = self.parse_expr()
                fields.append(ast.TableField(
                    kind="name", key=ftok.value.encode("utf-8"), value=value,
                    line=ftok.line, column=ftok.column,
                ))
            else:
                value = self.parse_expr()
                fields.append(ast.TableField(kind="array", value=value, line=ftok.line, column=ftok.column))
            if not (self.accept(",") or self.accept(";")):
                break
        self.expect("}")
        return ast.Table(fields=fields, line=tok.line, column=tok.column)

    def parse_function_body(self, name: str, is_method: bool = False) -> ast.FunctionExpr:
        tok = self.expect("(")
        params: list[str] = []
        param_tokens: list[Token | None] = []
        vararg = False
        if is_method:
            params.append("self")
            param_tokens.append(None)
        while not self.check(")"):
            if self.accept("..."):
                vararg = True
                if self.mode == "luau" and self.accept(":"):
                    self.parse_type()
                break
            param = self.expect_kind("name", "parameter name")
            params.append(param.value)
            param_tokens.append(param)
            if self.mode == "luau" and self.accept(":"):
                self.parse_type()
            if not self.accept(","):
                break
        self.expect(")")
        if self.mode == "luau" and self.accept(":"):
            self.parse_type()
        body = self.parse_block()
        self.expect("end")
        func = ast.FunctionExpr(
            params=params, vararg=vararg, body=body, name=name, is_method=is_method,
            line=tok.line, column=tok.column,
        )
        func.param_tokens = param_tokens
        return func

    def parse_if_expression(self) -> ast.IfExpr:
        tok = self.expect("if")
        cond = self.parse_expr()
        self.expect("then")
        then_expr = self.parse_expr()
        if self.accept("elseif"):
            else_expr: ast.Node = self.parse_if_expression_after_elseif()
        else:
            self.expect("else")
            else_expr = self.parse_expr()
        return ast.IfExpr(cond=cond, then_expr=then_expr, else_expr=else_expr, line=tok.line, column=tok.column)

    def parse_if_expression_after_elseif(self) -> ast.IfExpr:
        tok = self.current
        cond = self.parse_expr()
        self.expect("then")
        then_expr = self.parse_expr()
        if self.accept("elseif"):
            else_expr: ast.Node = self.parse_if_expression_after_elseif()
        else:
            self.expect("else")
            else_expr = self.parse_expr()
        return ast.IfExpr(cond=cond, then_expr=then_expr, else_expr=else_expr, line=tok.line, column=tok.column)

    def build_interpolation(self, tok: Token) -> ast.Node:
        parts: list[tuple[str, Any]] = tok.value
        exprs: list[ast.Node] = []
        for kind, payload in parts:
            if kind == "text":
                exprs.append(ast.Literal(value=payload, kind="string", line=tok.line, column=tok.column))
            else:
                expr_src, expr_line = payload
                try:
                    sub_tokens = tokenize(expr_src, self.filename, self.mode)
                    sub = Parser(sub_tokens, self.filename, self.mode)
                    expr = sub.parse_expression_only()
                except Exception as exc:
                    self.error(f"invalid interpolation expression: {exc}", tok)
                    raise AssertionError("unreachable")
                exprs.append(ast.Paren(expr=expr, line=expr_line, column=1))
        if not exprs:
            return ast.Literal(value=b"", kind="string", raw=tok.raw, line=tok.line, column=tok.column)
        result = exprs[0]
        for expr in exprs[1:]:
            result = ast.Binary(op="..", left=result, right=expr, line=tok.line, column=tok.column)
        return result

    # ------------------------------------------------------------------
    # Luau types
    # ------------------------------------------------------------------
    def parse_type(self) -> None:
        self.type_depth += 1
        try:
            self.parse_type_union()
        finally:
            self.type_depth -= 1

    def parse_type_union(self) -> None:
        self.parse_type_intersection()
        while self.accept("|"):
            self.parse_type_intersection()

    def parse_type_intersection(self) -> None:
        self.parse_type_postfix()
        while self.accept("&"):
            self.parse_type_postfix()

    def parse_type_postfix(self) -> None:
        self.parse_type_primary()
        while True:
            if self.accept("?"):
                continue
            if self.check("[") and self.peek().is_("]"):
                self.advance()
                self.advance()
                continue
            return

    def parse_type_primary(self) -> None:
        tok = self.current
        if tok.kind in ("name", "kw") and tok.value in {
            "nil", "true", "false", "function", "thread", "buffer",
        }:
            self.advance()
            return
        if tok.kind == "string":
            self.advance()
            return
        if tok.kind == "number":
            self.advance()
            return
        if tok.kind == "op" and tok.value == "...":
            self.advance()
            if not self.type_terminator():
                self.parse_type()
            return
        if tok.kind == "op" and tok.value == "(":
            # Either a grouped type or a function type.  Both are balanced by
            # parentheses; function parameters may also be named, so skipping
            # the balanced group is more robust than interpreting every token
            # as a type.
            self.skip_balanced(")", "(")
            if self.accept("->"):
                self.parse_type()
            return
        if tok.kind == "op" and tok.value == "{":
            self.skip_balanced("}", "{")
            return
        if tok.kind == "op" and tok.value == "[":
            self.skip_balanced("]", "[")
            return
        if tok.kind == "name":
            self.advance()
            while self.accept("."):
                self.expect_kind("name", "type name")
            if self.check("<"):
                self.advance()
                self.skip_angle_type_args()
            return
        self.error(f"expected a type, got {tok.raw or tok.kind!r}")

    def _accept_type_gt(self) -> bool:
        if self.check(">"):
            self.advance()
            return True
        if self.check(">>"):
            tok = self.current
            # The lexer combines nested generic closers into one token.  Split
            # it so each generic level can consume exactly one '>'.
            replacement = Token("op", ">", ">", tok.line, tok.column, tok.start, tok.start + 1)
            remainder = Token("op", ">", ">", tok.line, tok.column + 1, tok.start + 1, tok.end)
            self.tokens[self.pos] = replacement
            self.tokens.insert(self.pos + 1, remainder)
            self.advance()
            return True
        return False

    def skip_angle_type_args(self) -> None:
        if self._accept_type_gt():
            return
        while True:
            self.parse_type()
            if self.accept(","):
                continue
            if self._accept_type_gt():
                return
            self.error("unterminated generic type arguments")

    def type_terminator(self) -> bool:
        if self.current.kind == "eof":
            return True
        if self.current.kind in ("name", "number", "string", "interp"):
            return False
        return self.current.kind == "op" and self.current.value in {
            ")", "}", "]", ",", ";", "=",
        } or (self.current.kind == "kw" and self.current.value in {"then", "do", "end", "else", "elseif"})

    def skip_balanced(self, closing: str, opening: str) -> None:
        depth = 0
        while True:
            if self.at_end():
                self.error(f"unterminated {opening!r} group")
            tok = self.advance()
            if tok.kind == "op" and tok.value == opening:
                depth += 1
            elif tok.kind == "op" and tok.value == closing:
                depth -= 1
                if depth == 0:
                    return


def parse(source: str, filename: str = "<input>", mode: str = "lua") -> ast.Chunk:
    lexer = Lexer(source, filename, mode)
    parser = Parser(lexer.tokenize(), filename, mode)
    return parser.parse()
