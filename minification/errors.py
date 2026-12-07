"""Errors for the standalone source minifier."""

from __future__ import annotations

from mjolnir.errors import MjolnirError


class MinifyError(MjolnirError):
    """Raised when a source file cannot be safely minified."""
