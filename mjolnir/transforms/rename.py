"""Scope-aware identifier renaming for resolved ASTs."""

from __future__ import annotations

import random

from ..core import ast
from ..core.resolver import FunctionInfo, GlobalBinding, LocalBinding, UpvalueBinding
from .astwalker import iter_nodes, transform

_KEYWORDS = {
    "and", "break", "do", "else", "elseif", "end", "false", "for", "function",
    "if", "in", "local", "nil", "not", "or", "repeat", "return", "then", "true",
    "until", "while", "continue", "type", "export",
}


_FIRST = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
_REST = _FIRST + "0123456789"


def _encode(index: int) -> str:
    if index < len(_FIRST):
        return _FIRST[index]
    index -= len(_FIRST)
    length = 2
    while index >= len(_FIRST) * (len(_REST) ** (length - 1)):
        index -= len(_FIRST) * (len(_REST) ** (length - 1))
        length += 1
    first_index, remainder = divmod(index, len(_REST) ** (length - 1))
    digits: list[str] = []
    for _ in range(length - 1):
        remainder, digit = divmod(remainder, len(_REST))
        digits.append(_REST[digit])
    return _FIRST[first_index] + "".join(reversed(digits))


def _name_generator(forbidden: set[str]):
    counter = 0
    while True:
        body = _encode(counter)
        counter += 1
        if body in _KEYWORDS or body in forbidden:
            continue
        yield body


def _function_infos(chunk: ast.Chunk, main: FunctionInfo) -> list[FunctionInfo]:
    infos = [main]
    for node in iter_nodes(chunk):
        if isinstance(node, ast.FunctionExpr) and node.fn_info is not None and node.fn_info is not main:
            infos.append(node.fn_info)
    return infos


def rename_identifiers(chunk: ast.Chunk, main: FunctionInfo, rng: random.Random) -> int:
    infos = _function_infos(chunk, main)
    bindings: list[LocalBinding | UpvalueBinding] = []
    for info in infos:
        bindings.extend(info.locals)
    for node in iter_nodes(chunk):
        if isinstance(node, ast.Name) and isinstance(node.binding, UpvalueBinding):
            bindings.append(node.binding)
    seen: set[int] = set()
    # A generated local must never shadow a free global or a Luau keyword.
    forbidden = set()
    for node in iter_nodes(chunk):
        if isinstance(node, ast.Name) and isinstance(node.binding, GlobalBinding):
            forbidden.add(node.id)
    names = _name_generator(forbidden)
    mapping: dict[int, str] = {}
    for binding in bindings:
        key = id(binding)
        if key in seen:
            continue
        seen.add(key)
        mapping[key] = next(names)
    renamed = 0
    function_index = 0
    for info in infos:
        for binding in info.locals:
            new_name = mapping.get(id(binding))
            if new_name is not None and binding.name != new_name:
                binding.name = new_name
                renamed += 1
        for desc in info.upvalues:
            if desc.name in {b.name for b in info.locals}:
                continue
        if info.name and not info.is_main:
            info.name = "F" + str(function_index)
            function_index += 1
    token_count = 0

    def visit(node: ast.Node) -> ast.Node:
        nonlocal token_count
        if isinstance(node, ast.Name):
            new_name = mapping.get(id(node.binding))
            if new_name is not None and node.id != new_name:
                node.id = new_name
                token_count += 1
        return node

    transform(chunk, visit)
    for node in iter_nodes(chunk):
        if isinstance(node, ast.LocalStmt):
            for index, binding in enumerate(node.bindings):
                if index < len(node.names) and id(binding) in mapping:
                    node.names[index] = mapping[id(binding)]
        elif isinstance(node, ast.LocalFunctionStmt) and id(node.binding) in mapping:
            node.name = mapping[id(node.binding)]
        elif isinstance(node, ast.NumericForStmt) and id(node.binding) in mapping:
            node.var = mapping[id(node.binding)]
        elif isinstance(node, ast.GenericForStmt):
            for index, binding in enumerate(node.bindings):
                if index < len(node.vars) and id(binding) in mapping:
                    node.vars[index] = mapping[id(binding)]
        elif isinstance(node, ast.FunctionExpr) and node.fn_info is not None:
            params = node.fn_info.params
            for index, binding in enumerate(params):
                if index < len(node.params):
                    node.params[index] = binding.name
    return token_count
