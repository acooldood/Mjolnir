"""Size-aware padding composed of real CFF dispatcher functions, never comments."""

from __future__ import annotations

import random
import re


SIZE_TARGET_RATIO = 4.8
SIZE_RATIO_TOLERANCE = 0.0005


_FILLER_NAMES = {
    "aP": "AP", "aZ": "AZ", "aT": "AT", "aY": "AY", "aC": "AC", "aV": "AV",
    "aR": "AR", "au": "AU", "a_": "AX",
    "b0": "B0", "b2": "B2", "b3": "B3", "b4": "B4", "b6": "B6", "b7": "B7",
    "b8": "B8", "b9": "B9", "ba": "BA", "bb": "BB", "bc": "BC", "bd": "BD",
    "be": "BE", "bf": "BF", "bg": "BG", "bh": "BH", "bi": "BI", "bj": "BJ",
    "a7": "A7", "ak": "AK", "aj": "AJ", "aQ": "AQ", "aW": "AW",
    "f": "FF", "h": "HH", "y": "YY", "U": "UU", "Z": "ZZ", "O": "OO",
    "n": "NN", "m": "MM", "p": "PP",
}
_FILLER_RE = re.compile(
    r"\b(?:" + "|".join(re.escape(name) for name in sorted(_FILLER_NAMES, key=len, reverse=True)) + r")\b"
)


def _tighten_filler(code: str) -> str:
    return _FILLER_RE.sub(lambda match: _FILLER_NAMES[match.group(0)], code)

_FILLER_FRAGMENTS = (
    "a_=a_+1;aZ[a_]=aP",
    "a_=a_+1;aZ[a_]={}",
    "aZ[a_]=aZ[a_]+1",
    "aZ[a_]=aZ[a_]-1",
    "aZ[a_]=#aZ[a_-1]",
    "aZ[a_]=aZ[a_][1]",
    "local X=aZ[a_];a_=a_-1;aZ[a_]=X",
    "local X=aZ[a_];aZ[a_]=aZ[a_-1];aZ[a_-1]=X",
    "local X=aZ[a_];aZ[a_]=aZ[a_][X]",
    "local X=aZ[a_];if X then aZ[a_]=X[1]end",
    "if aP then a_=a_+1 else a_=a_-1 end",
    "if not aP then a_=a_-1 end",
    "for O=1,2 do aZ[a_+O]=aP end",
    "aR(aZ[a_])",
    "aZ[a_]=aP and a_ or 0",
    "b6[1]=aP;b2[1]=aZ[a_]",
    "b4=b6[2]+1",
    "aY[b6[2]]=aZ[a_];a_=a_-1",
    "a_=a_-1;if a_<0 then a_=0 end",
)

_PARAMS = "aP,aZ,aT,b0,b6,aY,aC,aV,au,aR,a_,f,H,I,y,K,L,J,h,b2,b3,b4"


def _branch_body(rng: random.Random) -> str:
    count = rng.choices((1, 2, 3), weights=(5, 4, 2))[0]
    parts = [rng.choice(_FILLER_FRAGMENTS) for _ in range(count)]
    body = ";".join(parts)
    if rng.random() < 0.18:
        body += ";if aP then " + rng.choice(_FILLER_FRAGMENTS) + " end"
    return body


def _condition(rng: random.Random, state: int) -> str:
    mode = rng.randrange(4)
    if mode == 0:
        return f"aP=={state}"
    if mode == 1:
        return f"{state}==aP"
    if mode == 2:
        return f"(aP-{state})==0"
    return f"aP-{state}==0"


def _branch_chain(rng: random.Random, states: list[int], fallback: str | None) -> str:
    branches = [f"{_condition(rng, state)} then {_branch_body(rng)}" for state in states]
    # Duplicate and dead comparisons make every function structurally distinct
    # without changing what a never-called decoy can do.
    if rng.random() < 0.35 and states:
        dead = rng.choice(states)
        branches.insert(rng.randrange(0, len(branches) + 1),
                        f"{_condition(rng, dead)} then {_branch_body(rng)}")
    text = "if " + " elseif ".join(branches)
    if fallback is not None:
        text += " else " + fallback
    return text + " end"


def _nested_section(rng: random.Random, states: list[int]) -> str:
    ordered = sorted(states)
    if len(ordered) < 6:
        return _branch_chain(rng, ordered, rng.choice(("return", "a_=a_+1")))
    cuts = sorted(rng.sample(range(1, len(ordered)), 2))
    groups = [ordered[:cuts[0]], ordered[cuts[0]:cuts[1]], ordered[cuts[1]:]]
    fallbacks = ("return", "a_=a_+1")
    sections = [_branch_chain(rng, group, rng.choice(fallbacks)) for group in groups]
    first = ordered[cuts[0]]
    second = ordered[cuts[1]]
    return "if aP<" + str(first) + " then " + sections[0] + " elseif aP<" + str(second) + " then " + sections[1] + " else " + sections[2] + " end"


def _cff_function(rng: random.Random, compact: bool = False) -> tuple[str, int, int]:
    """Build one never-called, randomly shaped opcode dispatch function."""
    count = rng.randint(1, 4) if compact else rng.randint(5, 22)
    states = rng.sample(range(0, 0x800), count)
    if rng.random() < 0.5:
        section = _nested_section(rng, states)
    else:
        section = _branch_chain(rng, states, rng.choice(("return", "a_=a_+1", None)))
    if rng.random() < 0.18:
        section = "if aP then " + section + " else return end"
    wrapper = rng.choice((
        "while true do " + section + " end",
        "repeat " + section + " until false",
        "do " + section + " end",
        "for _=1,1 do " + section + " end",
    ))
    code = _tighten_filler(f"function({_PARAMS}){wrapper} end")
    return code, len(states), len(states)


def _generate_cff_padding(needed: int, rng: random.Random) -> tuple[str, int, int]:
    # All dispatcher functions live in one table inside a single do-block: a
    # Lua 5.1 main chunk cannot hold hundreds of named locals.
    prefix = "do local F={"
    suffix = "} end"
    chunks: list[str] = []
    size = len(prefix) + len(suffix)
    functions = 0
    states = 0
    while size < needed:
        code, function_states, _ = _cff_function(rng)
        entry = f"[{functions + 1}]=" + code
        chunks.append(entry)
        size += len(entry) + (1 if functions else 0)
        functions += 1
        states += function_states
    return prefix + ",".join(chunks) + suffix, functions, states


def _long_bracket_end(source: str, start: int) -> int | None:
    """Return the index just after a Lua long bracket starting at *start*."""
    i = start + 1
    equals = 0
    while i < len(source) and source[i] == "=":
        equals += 1
        i += 1
    if i >= len(source) or source[i] != "[":
        return None
    close = "]" + "=" * equals + "]"
    end = source.find(close, i + 1)
    return len(source) if end < 0 else end + len(close)


def _safe_after_semicolon(source: str, index: int) -> bool:
    j = index + 1
    while j < len(source) and source[j] in " \t\r\n":
        j += 1
    if j >= len(source) or source[j] in ")]};[{" :
        return False
    if source.startswith("--", j) or source.startswith("::", j):
        return False
    if source[j].isalpha() or source[j] == "_":
        k = j + 1
        while k < len(source) and (source[k].isalnum() or source[k] == "_"):
            k += 1
        if source[j:k] in {"end", "else", "elseif", "until"}:
            return False
    return True


def _padding_points(source: str) -> list[int]:
    """Find statement separators, skipping strings and table/bytecode literals."""
    points: list[int] = []
    table_depth = 0
    i = 0
    n = len(source)
    # The native guard must stay one coherent block. The wrapper's runtime
    # IIFE is the first "=(function()" in the emitted artifact, so never put
    # filler before it; otherwise decoy dispatchers split the guard apart and
    # expose a recognizable guard/filler/guard pattern.
    guard_end = source.find("=(function()")
    # The generated artifact opens with return({function(...).  Everything
    # after that prefix is the wrapper body; normalise its table nesting so
    # statements inside the outer table/function are still visible.
    if source.startswith(_WRAPPER_PREFIX):
        i = len(_WRAPPER_PREFIX)
        if i < n and source[i] == "\n":
            i += 1
    while i < n:
        ch = source[i]
        if ch == "-" and i + 1 < n and source[i + 1] == "-":
            j = i + 2
            if j < n and source[j] == "[":
                end = _long_bracket_end(source, j)
                if end is not None:
                    i = end
                    continue
            newline = source.find("\n", j)
            i = n if newline < 0 else newline + 1
            continue
        if ch in "'\"":
            quote = ch
            i += 1
            while i < n:
                if source[i] == "\\":
                    i += 2
                elif source[i] == quote:
                    i += 1
                    break
                else:
                    i += 1
            continue
        if ch == "[":
            end = _long_bracket_end(source, i)
            if end is not None:
                i = end
                continue
            i += 1
            continue
        if ch == "{":
            table_depth += 1
            i += 1
            continue
        if ch == "}" and table_depth:
            table_depth -= 1
            i += 1
            continue
        if ch == ";" and table_depth == 0 and (guard_end < 0 or i > guard_end) and _safe_after_semicolon(source, i):
            points.append(i)
        i += 1
    return points


def _generate_cff_blocks(needed: int, rng: random.Random) -> tuple[list[str], int, int, int]:
    """Generate many small, self-contained CFF filler blocks."""
    blocks: list[str] = []
    total = 0
    functions = 0
    states = 0
    while True:
        code, function_states, _ = _cff_function(rng, compact=True)
        block = "do local F={[1]=" + code + "}end"
        count = len(blocks) + 1
        if total + len(block) + count > needed:
            break
        blocks.append(block)
        total += len(block)
        functions += 1
        states += function_states
        if len(blocks) >= 20_000:
            break
    return blocks, total, functions, states


def _distribute_filler(source: str, blocks: list[str]) -> str | None:
    """Spread complete filler statements across safe wrapper boundaries."""
    if source.startswith(_WRAPPER_PREFIX + "\n"):
        source = _WRAPPER_PREFIX + " " + source[len(_WRAPPER_PREFIX) + 1:]
    points = _padding_points(source)
    if not points or not blocks:
        return None
    count = len(blocks)
    point_count = len(points)
    if count <= point_count:
        indexes = [(i * point_count) // count for i in range(count)]
    else:
        indexes = [i % point_count for i in range(count)]
    grouped: dict[int, list[str]] = {}
    for block, index in zip(blocks, indexes):
        grouped.setdefault(points[index], []).append(block)
    out: list[str] = []
    last = 0
    for position in sorted(grouped):
        out.append(source[last:position + 1])
        out.append(";".join(grouped[position]))
        out.append(";")
        last = position + 1
    out.append(source[last:])
    return "".join(out)


def _split_leading_banner(source: str) -> tuple[str, str]:
    if source.startswith("--"):
        newline = source.find("\n")
        if newline != -1:
            return source[:newline + 1], source[newline + 1:]
    return "", source


_WRAPPER_PREFIX = "return({function(...)"


def _insert_filler(source: str, filler: str) -> str:
    # Keep the required return({...}) prefix at byte zero.  For generated
    # artifacts the filler goes directly inside the wrapper function; for
    # arbitrary source it remains a leading do-block.
    if source.startswith(_WRAPPER_PREFIX):
        rest = source[len(_WRAPPER_PREFIX):]
        if rest.startswith("\n"):
            rest = rest[1:]
        # Do not introduce a newline after the opening return: the filler is
        # the first statement of the wrapper function on the same line.
        separator = ";" if filler else ""
        return _WRAPPER_PREFIX + filler + separator + rest
    banner, body = _split_leading_banner(source)
    return banner + filler + " " + body


def apply_size_padding(
    source: str,
    source_bytes: int,
    rng: random.Random,
    threshold: int = 0,
) -> tuple[str, dict[str, object]]:
    info: dict[str, object] = {
        "source_bytes": source_bytes,
        "output_bytes": len(source.encode("utf-8")),
        "padded_bytes": 0,
        "size_ratio": 0.0,
        "size_target_met": True,
        "padding_kind": "none",
        "cff_padding_bytes": 0,
        "cff_padding_functions": 0,
        "cff_padding_states": 0,
    }
    if source_bytes <= threshold:
        info["size_ratio"] = round(info["output_bytes"] / max(1, source_bytes), 3)
        return source, info
    current = len(source.encode("utf-8"))
    ratio = current / source_bytes
    info["size_ratio"] = round(ratio, 3)
    target = int(source_bytes * SIZE_TARGET_RATIO)
    if current >= target:
        info["size_target_met"] = abs(ratio - SIZE_TARGET_RATIO) <= SIZE_RATIO_TOLERANCE
        return source, info

    needed = target - current
    filler = ""
    functions = 0
    states = 0
    out = source
    extra = needed
    distributed: str | None = None
    # Prefer many compact filler blocks spread across the visible wrapper.
    # The encoded VM payload is a string table, so the scanner naturally keeps
    # every block outside that blob while still filling the surrounding code.
    blocks, block_chars, functions, states = _generate_cff_blocks(needed, rng)
    if blocks:
        remainder = needed - block_chars - len(blocks)
        if remainder >= 0:
            blocks[-1] += " " * remainder
            distributed = _distribute_filler(source, blocks)
            if distributed is not None:
                gap = target - len(distributed.encode("utf-8"))
                if gap < 0:
                    distributed = None
                elif gap:
                    distributed += " " * gap
    if distributed is not None:
        out = distributed
        filler = "".join(blocks)
        extra = 0
    else:
        # Fallback for inputs without usable statement boundaries.
        # Grow CFF filler just below the target, then close the final byte gap
        # with inert whitespace so the result lands on the requested ratio.
        for attempt in range(6):
            reserve = 2048 + attempt * 2048
            filler, functions, states = _generate_cff_padding(max(0, needed - reserve), rng)
            out = _insert_filler(source, filler)
            extra = target - len(out.encode("utf-8"))
            if extra >= 0:
                break
        if extra < 0:
            filler = ""
            functions = 0
            states = 0
            out = _insert_filler(source, filler)
            extra = target - len(out.encode("utf-8"))
        if extra > 0:
            filler += " " * extra
            out = _insert_filler(source, filler)

    info["padded_bytes"] = len(out.encode("utf-8")) - current
    info["cff_padding_bytes"] = len(filler)
    info["cff_padding_functions"] = functions
    info["cff_padding_states"] = states
    info["cff_padding_blocks"] = len(blocks) if distributed is not None else 1
    info["padding_kind"] = "cff"
    info["output_bytes"] = len(out.encode("utf-8"))
    info["size_ratio"] = round(info["output_bytes"] / source_bytes, 3)
    info["size_target_met"] = abs(info["size_ratio"] - SIZE_TARGET_RATIO) <= SIZE_RATIO_TOLERANCE
    return out, info