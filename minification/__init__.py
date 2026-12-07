"""Standalone, scope-aware Lua/Luau minifier."""

from .api import MinifyOptions, MinifyResult, minify_file, minify_source
from .errors import MinifyError

__all__ = [
    "MinifyError",
    "MinifyOptions",
    "MinifyResult",
    "minify_file",
    "minify_source",
]
