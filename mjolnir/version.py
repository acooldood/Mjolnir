"""Compatibility shim for the core version module."""

from .core.version import BYTECODE_VERSION, BODY_MAGIC, CODENAME, PAYLOAD_MAGIC, __version__

__all__ = ["BYTECODE_VERSION", "BODY_MAGIC", "CODENAME", "PAYLOAD_MAGIC", "__version__"]
