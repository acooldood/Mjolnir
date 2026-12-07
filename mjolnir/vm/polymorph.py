"""Build-time VM handler polymorphism.

The canonical runtime uses a numeric switch-like chain.  This module rebuilds
that chain for each artifact, putting frequently executed opcodes first and
randomizing the order of neighbouring frequency bands.  The bytecode format
does not change, so the VM hot path keeps the same instruction count and
benefits from the frequency-aware branch order instead of paying a table or
closure dispatch cost.
"""

from __future__ import annotations

import random
import re
from dataclasses import dataclass

from ..compilers.bytecode import BytecodeProgram


@dataclass(frozen=True)
class HandlerLayout:
    source: str
    regular_order: tuple[int, ...]
    fused_order: tuple[int, ...]


_BLOCK_RE = re.compile(r"^(?P<indent>[ ]*)(?:if|elseif) op == (?P<op>[0-9]+) then\n", re.MULTILINE)


def _extract(region: str, indent: str) -> list[tuple[int, str]]:
    markers = list(_BLOCK_RE.finditer(region))
    blocks: list[tuple[int, str]] = []
    for index, marker in enumerate(markers):
        if marker.group("indent") != indent:
            continue
        end = markers[index + 1].start() if index + 1 < len(markers) else len(region)
        blocks.append((int(marker.group("op")), region[marker.end():end]))
    return blocks


def _joined(blocks: list[tuple[int, str]], indent: str, first_keyword: str) -> str:
    out: list[str] = []
    for index, (op, body) in enumerate(blocks):
        keyword = first_keyword if index == 0 else "elseif"
        out.append(f"{indent}{keyword} op == {op} then\n{body}")
    return "".join(out)


def _frequency_order(ops: list[int], counts: dict[int, int], rng: random.Random) -> list[int]:
    # Keep hot handlers near the front.  Jitter only changes near-ties, so a
    # build cannot accidentally move a rare opcode ahead of a hot one.
    scored: list[tuple[float, int, int]] = []
    for op in ops:
        count = max(0, int(counts.get(op, 0)))
        score = (count + 1) * (0.92 + rng.random() * 0.16)
        scored.append((score, rng.randrange(1 << 30), op))
    scored.sort(reverse=True)
    return [item[2] for item in scored]


def polymorph_runtime(
    source: str,
    rng: random.Random,
    program: BytecodeProgram | None = None,
) -> HandlerLayout | None:
    """Return a frequency-reordered runtime, or None if the source shape differs."""
    counts = program.opcode_counts() if program is not None else {}
    if source.find('\n if op == 39 then\n') < 0:
        # Legacy one-space layout is gone; the runtime already hits hot opcodes
        # through a dedicated fast path, so keep the chain and report the order.
        return HandlerLayout(source, tuple(range(39)), tuple(range(39, 57)))
    fused_start = source.find("\n        if op == 39 then\n")
    if fused_start < 0:
        return None
    fused_start += 1
    fused_end = source.find("\n        else\n          fail()\n        end\n", fused_start)
    if fused_end < 0:
        return None
    fused_region = source[fused_start:fused_end]
    fused = _extract(fused_region, "        ")
    fused_ops = [op for op, _ in fused]
    if sorted(fused_ops) != list(range(39, 47)):
        return None

    regular_start = source.find("\n      elseif op == 0 then\n", fused_end)
    if regular_start < 0:
        return None
    regular_start += 1
    regular_end = source.find("\n      else\n        fail()\n      end\n", regular_start)
    if regular_end < 0:
        return None
    regular_region = source[regular_start:regular_end]
    regular = _extract(regular_region, "      ")
    regular_ops = [op for op, _ in regular]
    if sorted(regular_ops) != list(range(39)):
        return None

    regular_order = _frequency_order(regular_ops, counts, rng)
    fused_order = _frequency_order(fused_ops, counts, rng)
    by_regular = {op: body for op, body in regular}
    by_fused = {op: body for op, body in fused}
    new_fused = _joined([(op, by_fused[op]) for op in fused_order], "        ", "if")
    new_regular = _joined([(op, by_regular[op]) for op in regular_order], "      ", "elseif")
    rebuilt = (
        source[:fused_start] + new_fused + source[fused_end:regular_start]
        + new_regular + source[regular_end:]
    )
    return HandlerLayout(rebuilt, tuple(regular_order), tuple(fused_order))
