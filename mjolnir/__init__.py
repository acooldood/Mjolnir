"""Mjolnir: a custom Lua/Luau bytecode VM obfuscator.

The public API is intentionally small: build a self-contained Lua file from
Lua/Luau source, then disassemble or inspect the resulting bytecode if needed.
"""

from .security.anti_tamper import IntegrityReport, open_sealed, seal_plain, verify_integrity
from .codec.deserializer import deserialize_plain, deserialize_program
from .inspection.disassembler import (
    DisassemblyOptions,
    disassemble_payload,
    disassemble_source,
    format_disassembly,
)
from .orchestration.pipeline import (
    ObfuscationOptions,
    ObfuscationResult,
    obfuscate_file,
    obfuscate_source,
)
from .codec.serializer import serialize_plain, serialize_program
from .compilers.verifier import verify_program
from .core.version import BYTECODE_VERSION, CODENAME, PAYLOAD_MAGIC, __version__

__all__ = [
    "BYTECODE_VERSION",
    "CODENAME",
    "DisassemblyOptions",
    "IntegrityReport",
    "ObfuscationOptions",
    "ObfuscationResult",
    "PAYLOAD_MAGIC",
    "__version__",
    "deserialize_plain",
    "deserialize_program",
    "disassemble_payload",
    "disassemble_source",
    "format_disassembly",
    "obfuscate_file",
    "obfuscate_source",
    "open_sealed",
    "seal_plain",
    "serialize_plain",
    "serialize_program",
    "verify_integrity",
    "verify_program",
]
