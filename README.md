# LUAU MODE IS NOT COMPATIBLE RIGHT NOW!

# Mjolnir

**Mjolnir** is a self-contained Lua/Luau bytecode-VM obfuscator written in Python.
It has its own lexer, parser, AST, resolver, stack IR, register-less bytecode,
verifier and Lua 5.1 runtime. It never invokes `luac`, and it does not emit or
consume standard Lua bytecode.

The generated file is ordinary Lua 5.1-compatible source. It needs no external
modules, decodes its payload in memory, and does not write decrypted code to disk.

> **Use responsibly.** Obfuscation is not a security boundary. The key and VM are
> present in the generated file, and RC4/CRC32 are hiding and corruption-detection
> tools rather than modern authenticated cryptography. See
> [docs/SECURITY.md](docs/SECURITY.md).

## Highlights

| Area | Implementation |
| --- | --- |
| Front end | Custom tokenizer, lexer, recursive-descent/Pratt parser, typed AST, lexical resolver, semantic checks, AST walker/transformer |
| Compiler | AST -> typed stack IR -> custom bytecode; 47 proprietary opcodes (including fused superinstructions), random per-build opcode permutation and operand masking |
| VM | Lua 5.1 stack interpreter with closures, cells, upvalues, varargs, multiple returns, metatables, `pcall`, generalized iteration and optimized dispatch; handler order is rebuilt per artifact from opcode frequency, and decode/execution failures are silent and leave no readable VM error or traceback |
| Control flow | Full control-flow flattening for `if`/`elseif`/`else`, `while`, `repeat`, numeric/generic `for`, `break`, `continue`, `goto`, returns, nested expressions and boolean short-circuiting; randomized dispatcher states and transitions |
| Constant hiding | Every finite nonzero numeric literal is pooled once and decoded from a per-constant one-time-pad byte stream; the pad and ciphertext are then encrypted again by the ChaCha20 string layer. Per-use overhead is one table lookup. Zeros stay literal so signed-zero semantics do not change |
| String hiding | Up to eight independent ChaCha20-256 streams (20 rounds, 96-bit nonce per stream), each key stored as four random XOR shares, ciphertext cut into shuffled fragments reassembled from an order table; one native decoder with a per-pool plaintext cache and byte-exact deduplication; binary and long strings survive byte-for-byte |
| Identifier hiding | Scope-aware renaming of locals, parameters, upvalues and implicit `self` to tight uppercase names; globals and fields are untouched |
| Anti-tamper | Luau builds start with a dependency-free native guard before the VM, decoder, or payload exists. It is hard-locked to a live Roblox `DataModel` (`game`, `workspace`, `Instance`, `Enum`, client `RunService`, player/place/job identity) and rejects standalone Luau/Lua hosts, executor globals, `lunefs`, active debug hooks, and Lua-wrapped HTTP entry points. A second Roblox-aware guard is also injected as AST statements before string encryption, renaming, CFF, and bytecode compilation. The banner/guard strings are built from numeric bytes, so no readable guard strings remain |
| Dead code | Unreachable, balanced bytecode blocks with random labels and constants |
| Payload | Maximum raw DEFLATE -> RC4 -> Lua-safe Base85 printable armor in shuffled, length- and checksum-bound chunks, decoded entirely at runtime; final wrapper starts with `return({function(...)` and is invoked through `[1](...)` |
| Syntax noise | A semicolon is inserted at every safe AST statement boundary, then the result is re-parsed and validated; CFF size filler is emitted later and is not modified by this pass |
| Size policy | Final wrapper is fully minified by default; every non-empty input below 4.8x is padded to an exact 4.8x target (within one byte) without changing behavior |
| Minifier | Standalone `minification/` package with maximal whitespace/comment removal, scope-aware renaming, statement semicolons and token-stream verification |
| Tooling | `build`, `minify`, `disasm`, `inspect`, `version`; Python API; Lua 5.1 regression suites |

## Quick start

```powershell
# Build a hidden-payload Lua artifact
python -m mjolnir build examples/hello.lua -o hello.obf.lua

# Run it with the bundled interpreter
& .\tools\lua51\lua.exe .\hello.obf.lua

# Minify source independently
python -m mjolnir minify examples/hello.lua -o hello.min.lua
```

Luau input is selected by a `.luau` suffix or `--mode luau`:

```powershell
python -m mjolnir build examples/luau_demo.luau -o luau_demo.obf.lua --seed 7
& .\tools\lua51\lua.exe .\luau_demo.obf.lua
```

`--seed` makes the transformation/opcode choices reproducible. The RC4 key,
string-encryption keys and nonces are generated from the operating system
random source for every build, so ciphertext differs between builds even with the
same seed; use `result.key` if you need to inspect the emitted artifact.

String encryption is a client-side defense: it raises the cost of static
extraction and makes one recovered key useless for the other pools, but a
program that can execute and hook the artifact can still observe decrypted
strings. No client-side encoder can make embedded strings secret from its own
runtime.

## CLI

```text
python -m mjolnir build INPUT [-o OUTPUT] [--stdout]
    [--mode auto|lua|luau] [--seed N] [--key-size N] [--banner TEXT]
    [--no-optimize] [--no-shuffle] [--no-minify]
    [--no-cff] [--no-encrypt-constants] [--no-encrypt-strings] [--no-rename]
    [--no-instruction-mutation] [--no-dead-code] [--no-semicolons]
    [--no-size-padding] [--no-hidden-payload] [--no-final-minify]
    [--stages cff,lz77,base85,final_output]
    [--json] [--stats PATH] [--disasm] [--ir PATH]

python -m mjolnir disasm INPUT [-o OUTPUT]
    [--mode auto|lua|luau] [--key-hex HEX] [--payload]
    [--no-optimize] [--no-constants] [--raw]

python -m mjolnir inspect INPUT [--mode ...] [--key-hex HEX] [--payload] [--json]

python -m mjolnir minify INPUT [-o OUTPUT] [--stdout]
    [--mode auto|lua|luau] [--no-rename] [--json] [--quiet]

python -m minification INPUT [-o OUTPUT] [--stdout]
    [--mode auto|lua|luau] [--no-rename] [--json] [--quiet]

python -m mjolnir version
```

`build` is also available as `obfuscate` and `compile`. `mjolnir-minify` is
equivalent to `python -m minification`.

### Transformation order

`--stages` accepts aliases such as `anti`, `constants`, `strings`, `rename`,
`virtualize`, `bytecode`, `cff`, `mutation`, `deadcode`, `lz77`, `deflate`,
`base85` and `final`. `lz77` remains an alias for the DEFLATE stage. The controller inserts required dependencies and rejects unknown or
empty stage lists. The default is:

```text
anti_tamper -> constant_encryption -> string_encryption -> identifier_renaming
-> virtualization -> custom_bytecode_compilation -> dead_code_injection
-> control_flow_flattening -> instruction_mutation -> lz77_compression
-> base85_encoding -> final_output
```

Example:

```powershell
python -m mjolnir build examples/features.lua -o features.obf.lua --stages cff,lz77,base85,final
```

Dependencies are added automatically; the final order remains topological.

## Python API

```python
from pathlib import Path
from mjolnir import ObfuscationOptions, obfuscate_source

source = Path("examples/hello.lua").read_text(encoding="utf-8")
result = obfuscate_source(
    source,
    "hello.lua",
    ObfuscationOptions(seed=7, cff=True, hidden_payload=True),
)

Path("hello.obf.lua").write_text(result.source, encoding="utf-8")
Path("hello.mjvm").write_bytes(result.payload)   # legacy sealed envelope
print(result.hidden_payload[:16])
print(result.key.hex())
print(result.stats["timings"])
```

`ObfuscationResult.payload` is the legacy `MJVM` + RC4 envelope used by
`disasm --payload` and `inspect --payload`. The embedded artifact uses the hidden
envelope by default; `result.stats["hidden_payload_chars"]`,
`result.stats["hidden_chunks"]` and `result.hidden_payload` expose its text and
chunk count.

Options include `cff`, `encrypt_constants`, `encrypt_strings` (numeric and string
literal transforms), `luau_binary_literals` / `luau_binary_chance` (17% random
binary integer rewriting in Luau mode), `rename_identifiers`,
`instruction_mutation`, `dead_code`, `semicolons`, `size_padding`,
`hidden_payload`, `chunked_payload`,
`handler_polymorphism`, `minify`, `final_minify`, `optimize`, `verify`,
`seed`, `key_size`, `banner` and `stages`. Here `minify`
controls whitespace removal from the embedded VM runtime, while `final_minify`
controls the full post-emission whitespace/renaming pass over the wrapper.
Whole-script input minification is the separate `minification` package
(`mjolnir minify`) and is normally done before `build`.

The standalone minifier has its own API:

```python
from minification import MinifyOptions, minify_source

minified = minify_source(source, "hello.lua", MinifyOptions(mode="lua"))
print(minified.source)
print(minified.renamed_bindings, minified.saved_chars)
```

## Pipeline

```text
Lua/Luau source
  -> optional standalone `mjolnir minify` (trivia removal + local renaming)
  -> lexer / tokenizer
  -> parser -> AST
  -> resolver -> scopes, slots, cells, upvalues, globals
  -> semantic checks / AST transformations
  -> compiler -> stack IR (labels, folds, temp slots, stack-depth checks)
  -> optimizer -> IR
  -> dead code injection -> full control-flow flattening
  -> bytecode lowering + fused superinstructions -> 47-opcode BytecodeProgram
  -> verifier -> structural/stack validation
  -> serializer -> plain body
  -> raw DEFLATE -> RC4 -> Lua-safe Base85 -> shuffled checksummed chunks
  -> runtime emitter + maximal statement semicolons
  -> full final minification (whitespace stripping + wrapper renaming + semicolons)
  -> optional exact 4.8x size padding
  -> self-contained Lua 5.1 file
```

Every stage is implemented in `mjolnir/direction.py`; the high-level API is
`mjolnir/orchestration/pipeline.py`. The VM never reads a source file and never
writes decoded data to disk.

## Repository layout

```text
mjolnir/
  core/          lexer, tokens, AST, parser, resolver, errors
  compilers/     IR, compiler, optimizer, bytecode lowerer, verifier
  codec/         serializer, deserializer, hidden payload
  codec/compression/  DEFLATE, legacy LZ77 and Base85
  security/      RC4, CRC32, anti-tamper envelope, AST source guard
  transforms/    constants, strings, rename, CFF, dead code, semicolons, size
  vm/            runtime.lua, emitter/minifier helpers
  orchestration/ high-level pipeline
  inspection/    disassembler
  direction.py   dependency-aware transformation controller
minification/    standalone scope-aware source minifier
tests/           unit, integration and minification suites
docs/            architecture, bytecode, security and minification notes
```

Flat top-level modules such as `mjolnir/parser.py` remain as compatibility
shims for older imports; new code uses the nested packages.

## Size policy

For every non-empty source input, the controller measures the emitted artifact.
If it is below 4.8x, generated CFF state machines are inserted throughout the
visible wrapper at many statement boundaries and the last few bytes are closed
with inert whitespace so the output lands on exactly 4.8x (within one byte).
The filler is real Lua code: hundreds of small local tables of VM-style opcode
dispatcher functions (`elseif AP==... then ...`) with rotated opcode order,
stack/register operations and optional decoy opcodes. It is deliberately kept
outside the encoded bytecode string table. It uses uppercase identifiers, is
never called, contains no comments or `error()` calls, and cannot change
behavior. The wrapper
still begins with `return({`. Outputs already at 4.8x are left alone; larger
outputs are reported with `size_target_met: false` rather than silently
truncating functionality. Disable it with `--no-size-padding` or
`size_padding=False`. The emitted wrapper is fully minified by default;
`--no-final-minify` (or `final_minify=False`) keeps its original formatting,
while `--no-minify` only disables VM-runtime whitespace removal.

## Huge fully minified demo

| File | Purpose |
| --- | --- |
| `huge_minified_source.lua` | Verbose 1,018,029-byte Lua 5.1 source with 1,440 worker functions |
| `huge_minified.lua` | One-line full minifier output (372,206 bytes) with 10,395 renamed bindings |
| `huge_minified.obf.lua` | The minified source passed through the current hidden-payload, CFF and size-padding pipeline |
| `huge_minified.stats.json` | Build statistics, timings, size policy and hashes |
| `huge_minified_report.json` | Human-readable artifact report |

All Lua files in the demo print the same output under `tools/lua51/lua.exe`.
Regenerate:

```powershell
python -m mjolnir minify .\huge_minified_source.lua -o .\huge_minified.lua --mode lua
python -m mjolnir build .\huge_minified.lua -o .\huge_minified.obf.lua --stats .\huge_minified.stats.json
& .\tools\lua51\lua.exe .\huge_minified.lua > expected.txt
& .\tools\lua51\lua.exe .\huge_minified.obf.lua > actual.txt
compare expected.txt actual.txt
```

## Verification and tests

```powershell
python -m unittest discover -s tests -p "test_*.py" -v
python tests\run_tests.py --seed 1337
python tests\run_minification_tests.py --seed 1337
```

The integration runner builds every Lua/Luau case, executes original and
obfuscated files under the bundled Lua 5.1 interpreter, and compares stdout.
`tests/test_transforms.py` adds direct DEFLATE/LZ77/Base85/hidden-payload round
trips, shuffled chunk ordering and integrity rejection, per-build VM handler
reordering, CFF on/off behavior, exact float constants, deterministic renaming,
semicolon validity and CFF size-padding checks. `tests/test_vm_audit.py` covers
stored-DEFLATE blocks followed by back-references, silent script failures,
silent malformed payloads and opaque guard failures.

Useful focused commands:

```powershell
python tests\run_tests.py --case closures --keep
python tests\run_minification_tests.py --case closures --keep
python tests\run_tests.py --no-luau --seed 42
python tests\run_tests.py --no-optimize --no-shuffle --no-minify
```

## Limitations

- Luau mode is Roblox-only by design: it refuses to initialize outside a live Roblox `DataModel`. Generated payloads otherwise target Lua 5.1-compatible hosts. Luau source is accepted,
  but the bundled regression interpreter is Lua 5.1.
- Coroutines, debug hooks and unusual C-library interactions are not covered by
  the regression suite; `pcall` and metamethods are covered.
- Obfuscation raises the cost of casual inspection. A determined analyst can
  still recover the payload because the key and VM must be present in the file.
- The parser accepts a practical Lua 5.1/Luau subset, not every Lua 5.4 or Luau
  extension.
- Size padding is generated CFF code, not encrypted payload data. It is visible
  as part of the size policy and is never executed.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md),
[docs/BYTECODE.md](docs/BYTECODE.md),
[docs/SECURITY.md](docs/SECURITY.md) and
[docs/MINIFICATION.md](docs/MINIFICATION.md) for details.

## License

MIT. See [LICENSE](LICENSE).
