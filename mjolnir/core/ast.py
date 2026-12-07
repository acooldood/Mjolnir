"""Mjolnir abstract syntax tree.

The tree is deliberately small and explicit.  Resolver annotations are stored
on nodes as ordinary attributes so the tree remains easy to inspect and test.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


class Node:
    """Base marker class."""


@dataclass
class Block(Node):
    statements: list[Node] = field(default_factory=list)
    line: int = 0
    column: int = 0


@dataclass
class EmptyStmt(Node):
    line: int = 0
    column: int = 0


@dataclass
class Literal(Node):
    value: Any
    kind: str
    raw: str = ""
    line: int = 0
    column: int = 0


@dataclass
class Name(Node):
    id: str
    binding: Any = None
    line: int = 0
    column: int = 0


@dataclass
class Vararg(Node):
    line: int = 0
    column: int = 0


@dataclass
class Unary(Node):
    op: str
    operand: Node
    line: int = 0
    column: int = 0


@dataclass
class Binary(Node):
    op: str
    left: Node
    right: Node
    line: int = 0
    column: int = 0


@dataclass
class Paren(Node):
    expr: Node
    line: int = 0
    column: int = 0


@dataclass
class Index(Node):
    obj: Node
    key: Node
    line: int = 0
    column: int = 0


@dataclass
class Call(Node):
    func: Node
    args: list[Node] = field(default_factory=list)
    line: int = 0
    column: int = 0


@dataclass
class MethodCall(Node):
    obj: Node
    method: str
    args: list[Node] = field(default_factory=list)
    line: int = 0
    column: int = 0


@dataclass
class TableField(Node):
    kind: str  # "array", "name", or "key"
    value: Node
    key: Any = None
    line: int = 0
    column: int = 0


@dataclass
class Table(Node):
    fields: list[TableField] = field(default_factory=list)
    line: int = 0
    column: int = 0


@dataclass
class FunctionExpr(Node):
    params: list[str]
    vararg: bool
    body: Block
    name: str = ""
    is_method: bool = False
    fn_info: Any = None
    line: int = 0
    column: int = 0


@dataclass
class IfExpr(Node):
    cond: Node
    then_expr: Node
    else_expr: Node
    line: int = 0
    column: int = 0


@dataclass
class LocalStmt(Node):
    names: list[str]
    values: list[Node] = field(default_factory=list)
    bindings: list[Any] = field(default_factory=list)
    line: int = 0
    column: int = 0


@dataclass
class AssignStmt(Node):
    targets: list[Node] = field(default_factory=list)
    values: list[Node] = field(default_factory=list)
    line: int = 0
    column: int = 0


@dataclass
class CompoundAssignStmt(Node):
    target: Node
    op: str
    value: Node
    line: int = 0
    column: int = 0


@dataclass
class LocalFunctionStmt(Node):
    name: str
    func: FunctionExpr
    binding: Any = None
    line: int = 0
    column: int = 0


@dataclass
class IfStmt(Node):
    branches: list[tuple[Node, Block]] = field(default_factory=list)
    else_block: Block | None = None
    line: int = 0
    column: int = 0


@dataclass
class WhileStmt(Node):
    cond: Node
    body: Block
    line: int = 0
    column: int = 0


@dataclass
class RepeatStmt(Node):
    body: Block
    cond: Node
    line: int = 0
    column: int = 0


@dataclass
class NumericForStmt(Node):
    var: str
    start: Node
    limit: Node
    step: Node | None
    body: Block
    binding: Any = None
    line: int = 0
    column: int = 0


@dataclass
class GenericForStmt(Node):
    vars: list[str]
    exprs: list[Node]
    body: Block
    bindings: list[Any] = field(default_factory=list)
    generalized: bool = False
    line: int = 0
    column: int = 0


@dataclass
class DoStmt(Node):
    body: Block
    line: int = 0
    column: int = 0


@dataclass
class ReturnStmt(Node):
    values: list[Node] = field(default_factory=list)
    line: int = 0
    column: int = 0


@dataclass
class BreakStmt(Node):
    line: int = 0
    column: int = 0


@dataclass
class ContinueStmt(Node):
    line: int = 0
    column: int = 0


@dataclass
class GotoStmt(Node):
    label: str
    line: int = 0
    column: int = 0


@dataclass
class LabelStmt(Node):
    label: str
    line: int = 0
    column: int = 0


@dataclass
class TypeAliasStmt(Node):
    name: str
    line: int = 0
    column: int = 0


@dataclass
class Chunk(Node):
    body: Block
    mode: str = "lua"
    filename: str = "<input>"
    line: int = 0
    column: int = 0
