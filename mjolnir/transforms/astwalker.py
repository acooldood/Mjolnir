"""Generic AST traversal helpers shared by transformations."""

from __future__ import annotations

from dataclasses import fields
from typing import Any, Callable

from ..core.ast import Node


def iter_nodes(root: Node):
    yield root
    for field in fields(root):
        value = getattr(root, field.name)
        if isinstance(value, Node):
            yield from iter_nodes(value)
        elif isinstance(value, (list, tuple)):
            for item in value:
                if isinstance(item, Node):
                    yield from iter_nodes(item)
                elif isinstance(item, tuple):
                    for nested in item:
                        if isinstance(nested, Node):
                            yield from iter_nodes(nested)


def transform(root: Node, replace: Callable[[Node], Node]) -> Node:
    """Replace nodes bottom-up; a replacement subtree is not traversed again."""
    replaced = replace(root)
    if replaced is not root:
        return replaced
    for field in fields(root):
        value = getattr(root, field.name)
        if isinstance(value, Node):
            setattr(root, field.name, transform(value, replace))
        elif isinstance(value, list):
            setattr(root, field.name, _transform_sequence(value, replace))
        elif isinstance(value, tuple):
            setattr(root, field.name, tuple(_transform_sequence(list(value), replace)))
    return root


def _transform_sequence(values: list[Any], replace: Callable[[Node], Node]) -> list[Any]:
    out: list[Any] = []
    for value in values:
        if isinstance(value, Node):
            out.append(transform(value, replace))
        elif isinstance(value, tuple):
            out.append(tuple(_transform_sequence(list(value), replace)))
        else:
            out.append(value)
    return out
