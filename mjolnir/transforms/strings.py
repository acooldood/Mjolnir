"""AST-level string encryption with pooled native ChaCha20 decoders.

The pool is deliberately fragmented and split across several independent
ChaCha20 streams.  Each stream has its own random key and nonce, and each key
is stored as XOR shares.  All reconstruction happens once, in native Lua, on
first use; repeated strings are still a single cached substring lookup.
"""

from __future__ import annotations

import math
import random

from ..core import ast
from ..core.parser import parse
from ..security.chacha import chacha20_xor
from ..security.crypto import crc32
from .astwalker import iter_nodes, transform

_POOL_TARGET_BYTES = 512
_MAX_POOLS = 8
_FRAGMENT_MIN = 48
_FRAGMENT_MAX = 160
_KEY_SHARES = 4


def _fresh_name(used: set[str], rng: random.Random) -> str:
    while True:
        name = "_mj_s_" + "".join(rng.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(8))
        if name not in used:
            used.add(name)
            return name


def _fresh_helper_name(used: set[str], rng: random.Random) -> str:
    while True:
        name = "_" + "".join(rng.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") for _ in range(14))
        if name not in used:
            used.add(name)
            return name


def _rng_bytes(rng: random.Random, count: int) -> bytes:
 # Draw key material from the build RNG so a given seed rebuilds identically.
 return bytes(rng.getrandbits(8) for _ in range(count))


def _lua_bytes(data: bytes) -> str:
    return '"' + "".join("\\%03d" % value for value in data) + '"'


def _split_key(key: bytes, rng: random.Random) -> list[bytes]:
    """Split a 32-byte key into four full-length random XOR shares."""
    shares = [_rng_bytes(rng, len(key)) for _ in range(_KEY_SHARES - 1)]
    last = bytearray(len(key))
    for index in range(len(key)):
        value = key[index]
        for share in shares:
            value ^= share[index]
        last[index] = value
    result = shares + [bytes(last)]
    rng.shuffle(result)
    return result


def _fragment(cipher: bytes, rng: random.Random) -> tuple[list[bytes], list[int]]:
    """Split ciphertext into shuffled fragments plus an assembly order.

    The order list maps each logical position to its stored fragment index.
    The runtime walks the order once and concatenates the pieces.
    """
    if not cipher:
        return [], []
    logical: list[bytes] = []
    position = 0
    while position < len(cipher):
        size = rng.randint(_FRAGMENT_MIN, _FRAGMENT_MAX)
        logical.append(cipher[position : position + size])
        position += size
    positions = list(range(len(logical)))
    rng.shuffle(positions)
    fragments: list[bytes] = [b""] * len(logical)
    order = [0] * len(logical)
    for logical_index, stored_index in enumerate(positions):
        fragments[stored_index] = logical[logical_index]
        order[logical_index] = stored_index
    return fragments, order


def _collect_strings(chunk: ast.Chunk) -> list[bytes]:
    unique: list[bytes] = []
    seen: set[bytes] = set()
    for node in iter_nodes(chunk):
        if isinstance(node, ast.Literal) and node.kind == "string":
            data = node.value if isinstance(node.value, bytes) else str(node.value).encode("utf-8")
            if data not in seen:
                seen.add(data)
                unique.append(data)
    return unique


def _decoder_source(
    *,
    pools_name: str,
    shares_name: str,
    nonces_name: str,
    bases_name: str,
    order_name: str,
    checks_name: str,
 digests_name: str,
    name: str,
    helper: str,
    pools: list[list[bytes]],
    shares: list[list[bytes]],
    nonces: list[bytes],
    bases: list[int],
    orders: list[list[int]],
    checks: list[int],
 digests: list[int],
) -> str:
    lines = [f"local {pools_name} = {{"]
    for fragments in pools:
        row = ",".join(_lua_bytes(fragment) for fragment in fragments)
        lines.append(f"  {{{row}}},")
    lines.append("}")
    lines.append(f"local {shares_name} = {{")
    for pool_shares in shares:
        row = ",".join(_lua_bytes(share) for share in pool_shares)
        lines.append(f"  {{{row}}},")
    lines.append("}")
    lines.append(f"local {nonces_name} = {{{','.join(_lua_bytes(nonce) for nonce in nonces)}}}")
    lines.append(f"local {bases_name} = {{{','.join(str(base) for base in bases)}}}")
    lines.append(f"local {checks_name} = {{{','.join(str(check) for check in checks)}}}")
    lines.append("local " + digests_name + " = {" + ",".join(str(value) for value in digests) + "}")
    lines.append(f"local {order_name} = {{")
    for order in orders:
        lines.append(f"  {{{','.join(str(index + 1) for index in order)}}},")
    lines.append("}")
    lines.append(f"local function {name}(offset, length)")
    lines.append(
        f"  return {helper}({pools_name}, {shares_name}, {nonces_name}, "
        f"{bases_name}, {order_name}, {checks_name}, {digests_name}, offset, length)"
    )
    lines.append("end")
    return "\n".join(lines)


def encrypt_string_literals(chunk: ast.Chunk, rng: random.Random) -> tuple[int, str, str, dict[str, object]]:
    """Encrypt string literals into multiple fragmented, key-split pools.

    Distinct plaintexts are shuffled and distributed across up to eight
    independent ChaCha20 streams.  Every stream is encrypted once, and the
    native decoder caches each stream's plaintext after its first use.  The
    per-literal cost remains one substring lookup, exactly as before.
    """
    used = {node.id for node in iter_nodes(chunk) if isinstance(node, ast.Name)}
    name = _fresh_name(used, rng)
    helper = _fresh_helper_name(used, rng)
    pools_name = _fresh_name(used, rng)
    shares_name = _fresh_name(used, rng)
    nonces_name = _fresh_name(used, rng)
    bases_name = _fresh_name(used, rng)
    order_name = _fresh_name(used, rng)
    checks_name = _fresh_name(used, rng)
    digests_name = _fresh_name(used, rng)

    unique = _collect_strings(chunk)
    rng.shuffle(unique)
    nonempty = [data for data in unique if data]
    total_bytes = sum(len(data) for data in nonempty)

    if total_bytes:
        pool_count = min(_MAX_POOLS, max(1, math.ceil(total_bytes / _POOL_TARGET_BYTES)))
        pool_count = min(pool_count, len(nonempty))
    else:
        pool_count = 1

    pool_data: list[bytearray] = [bytearray() for _ in range(pool_count)]
    assignments: dict[bytes, tuple[int, int]] = {}
    for index, data in enumerate(nonempty):
        pool_index = index % pool_count
        local_offset = len(pool_data[pool_index])
        pool_data[pool_index].extend(data)
        assignments[data] = (pool_index, local_offset)

    bases = [0]
    for buffer in pool_data:
        bases.append(bases[-1] + len(buffer))

    locations: dict[bytes, tuple[int, int]] = {b"": (0, 0)}
    for data, (pool_index, local_offset) in assignments.items():
        locations[data] = (bases[pool_index] + local_offset, len(data))

    pools: list[list[bytes]] = []
    shares: list[list[bytes]] = []
    nonces: list[bytes] = []
    orders: list[list[int]] = []
    checks: list[int] = []
    digests: list[int] = []
    fragment_count = 0
    for buffer in pool_data:
        key = _rng_bytes(rng, 32)
        nonce = _rng_bytes(rng, 12)
        cipher = chacha20_xor(bytes(buffer), key, nonce, 1)
        fragments, order = _fragment(cipher, rng)
        pools.append(fragments)
        shares.append(_split_key(key, rng))
        nonces.append(nonce)
        orders.append(order)
        fragment_count += len(fragments)
        checks.append(crc32(bytes(buffer)))
        digests.append(crc32(cipher))

    count = 0
    total_plaintext = 0

    def visit(node: ast.Node) -> ast.Node:
        nonlocal count, total_plaintext
        if isinstance(node, ast.Literal) and node.kind == "string":
            data = node.value if isinstance(node.value, bytes) else str(node.value).encode("utf-8")
            offset, length = locations[data]
            count += 1
            total_plaintext += len(data)
            call = ast.Call(
                func=ast.Name(id=name, line=node.line, column=node.column),
                args=[
                    ast.Literal(value=offset, kind="number", raw="", line=node.line, column=node.column),
                    ast.Literal(value=length, kind="number", raw="", line=node.line, column=node.column),
                ],
                line=node.line,
                column=node.column,
            )
            return call
        return node

    transform(chunk, visit)
    decoder = parse(
        _decoder_source(
    checks_name=checks_name,
            pools_name=pools_name,
            shares_name=shares_name,
            nonces_name=nonces_name,
            bases_name=bases_name,
            order_name=order_name,
            name=name,
            helper=helper,
            pools=pools,
            shares=shares,
            nonces=nonces,
            bases=bases,
            orders=orders,
    checks=checks,
        digests=digests,
        digests_name=digests_name,
        ),
        "<string-decoder>",
        "lua",
    )
    chunk.body.statements[0:0] = decoder.body.statements
    info = {
        "string_cipher": "chacha20-xor-256",
        "string_pool_bytes": total_bytes,
        "string_plaintext_bytes": total_plaintext,
        "unique_encrypted_strings": len(unique),
        "string_cache_reuse": count - len(unique),
        "string_pools": len(pools),
        "string_fragments": fragment_count,
        "string_key_shares": _KEY_SHARES,
    "string_pool_checks": len(checks),
    "string_interned": len(unique),
    "string_pool_shuffle": True,
    }
    return count, name, helper, info
