"""End-to-end tests: run original Lua and obfuscated output, compare stdout."""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from mjolnir.pipeline import ObfuscationOptions, obfuscate_source


CASES = {
    "basics": r'''
print("hello", 1 + 2 * 3, 10 / 4, 2 ^ 10, 7 % 3)
local a = true and false or "x"
print(a, not nil, #"abc")
print(1 == 1, 1 ~= 2, "a" < "b", 2 >= 2)
print(0.1 + 0.2)
print(math.floor(-5 / 2), -5 % 2)
''',
    "scope": r'''
local x = 1
do
  local x = 2
  print(x)
end
print(x)
x = x + 1
print(x)
local y = 10
local function f()
  local y = 20
  return function() y = y + 1; return y end
end
local g = f()
print(g(), g(), y)
''',
    "tables": r'''
local t = {10, 20, 30, a = 1, ["b"] = 2, [3 + 1] = 40}
print(t[1], t[2], t[3], t[4], t.a, t.b)
t[2] = t[2] + 5
print(t[2], #t)
local nested = {x = {y = {z = 99}}}
print(nested.x.y.z)
local t2 = {1, 2, 3}
t2[#t2 + 1] = 4
print(#t2, t2[4])
''',
    "closures": r'''
local function make(n)
  local x = n
  return function(y) x = x + y; return x end, function() return x end
end
local add, get = make(10)
print(add(5), get(), add(2), get())
local fs = {}
for i = 1, 3 do
  fs[i] = function() return i end
end
print(fs[1](), fs[2](), fs[3]())
local function counter()
  local n = 0
  return function() n = n + 1; return n end
end
local c = counter()
print(c(), c(), c())
''',
    "loops": r'''
local sum = 0
for i = 1, 10 do
  if i % 2 == 0 then sum = sum + i end
end
print(sum)
for i = 10, 1, -2 do io.write(i, " ") end
print()
local n = 0
while n < 3 do n = n + 1 end
print(n)
repeat n = n - 1 until n == 0
print(n)
for i, v in ipairs({5, 6, 7}) do print(i, v) end
for k, v in pairs({a = 1, b = 2}) do print(k, v) end
''',
    "multi_return": r'''
local function f() return 1, 2, 3 end
local a, b, c, d = f()
print(a, b, c, d)
print(f())
print((f()))
local t = {f()}
print(#t, t[1], t[2], t[3])
local x, y = 1, f()
print(x, y)
print(select("#", f()), select(2, f()))
local function pass(...) return ... end
print(pass(f()))
''',
    "methods": r'''
local mt = {
  __add = function(a, b) return a.v + b.v end,
  __tostring = function(a) return "V" .. a.v end,
  __index = {hello = function(self) return "hi" .. self.v end},
}
local a = setmetatable({v = 2}, mt)
local b = setmetatable({v = 3}, mt)
print(a + b, tostring(a), a:hello())
local obj = {x = 5, get = function(self) return self.x end}
print(obj:get())
print(obj.get(obj))
''',
    "pcall": r'''
local ok, err = pcall(function() error("boom") end)
print(ok, tostring(err):match("boom") ~= nil)
print(pcall(function() return 1, 2 end))
local ok2, a, b = pcall(function() return 3, 4 end)
print(ok2, a, b)
''',
    "varargs": r'''
local function count(...)
  return select("#", ...), ...
end
print(count(1, nil, 3))
local function pass(...) return ... end
print(pass(4, 5))
local function tail(...) return pass(...) end
print(tail(7, 8, 9))
''',
    "strings": r'''
print(("hello"):upper(), string.rep("ab", 3), string.sub("abcdef", 2, 4))
print(#"a\0b", ("x"):rep(3))
print(("abc"):sub(2), ("abc"):byte(1))
''',
    "assignment_order": r'''
local i = 1
local a = {}
i, a[i] = i + 1, 20
print(i, a[1], a[2])
local x, y = 1, 2
x, y = y, x
print(x, y)
local t = {1, 2, 3}
local j = 1
j, t[j] = 2, 99
print(j, t[1], t[2])
''',
    "constructor_expand": r'''
local function f() return 4, 5, 6 end
local a = {1, 2, f()}
print(#a, a[1], a[2], a[3], a[4], a[5])
local b = {f(), x = 1}
print(#b, b[1], b[2], b.x)
local c = {[1] = "a", "b", "c"}
print(c[1], c[2], #c)
''',
    "precedence": r'''
print(1 + 2 * 3, (1 + 2) * 3, 2 ^ 3 ^ 2, -2 ^ 2, (-2) ^ 2)
print(1 - 2 - 3, 2 * 3 + 4, 2 + 3 * 4, 10 / 2 / 5)
print("a" .. "b" .. "c", 1 .. 2 .. 3)
print(true or false and false, (true or false) and false)
print(not true and false, not (true and false))
''',
    "logic_side_effects": r'''
local calls = 0
local function f(v) calls = calls + 1; return v end
print(f(false) and f(true), calls)
print(f(true) or f(false), calls)
print(f(nil) or f("x"), calls)
print(f(1) and f(2) or f(3), calls)
local a = nil
local b = a and a.x or "fallback"
print(b)
print(false and error("no") or "ok")
''',
    "recursion": r'''
local function fact(n) if n <= 1 then return 1 end return n * fact(n - 1) end
print(fact(6))
local fib
fib = function(n) if n < 2 then return n end return fib(n - 1) + fib(n - 2) end
print(fib(10))
local function even(n) if n == 0 then return true end return odd(n - 1) end
function odd(n) if n == 0 then return false end return even(n - 1) end
print(even(10), odd(9))
''',
    "custom_iter": r'''
local function range(n)
  local i = 0
  return function()
    i = i + 1
    if i <= n then return i end
  end
end
local total = 0
for v in range(5) do total = total + v end
print(total)
local t = {a = 1, b = 2, c = 3}
local keys = {}
for k in next, t do keys[#keys + 1] = k end
table.sort(keys)
print(table.concat(keys, ","))
''',
    "long_strings": r'''
-- a comment
local s = [[line one
line two]]
print(#s, s:match("line one") ~= nil)
local q = [==[a]]b]==]
print(q)
print("tab" .. string.char(9) .. "end", 'quote"x', 'single')
''',
    "table_lib": r'''
local t = {3, 1, 2}
table.sort(t)
print(table.concat(t, ""))
table.sort(t, function(a, b) return a > b end)
print(table.concat(t, ","))
local u = {}
for i = 1, 5 do u[i] = i * i end
print(table.concat(u, " "))
print(table.remove(u), #u, table.remove(u, 1), #u)
table.insert(u, 1, 99)
print(u[1], #u)
''',
    "nested_closure": r'''
local function outer(a)
  local function middle(b)
    local function inner(c)
      return a + b + c
    end
    return inner
  end
  return middle
end
local f = outer(1)(2)
print(f(3), outer(10)(20)(30))
''',
    "metamethod_index": r'''
local base = {greet = function(self) return "hi " .. self.name end}
local obj = setmetatable({name = "bob"}, {__index = base, __newindex = function(t, k, v) rawset(t, k, v .. "!") end})
print(obj:greet())
obj.x = "y"
print(obj.x, rawget(obj, "x"))
''',
    "loop_closures": r'''
local funcs = {}
for i = 1, 3 do
  funcs[i] = function() return i end
end
print(funcs[1](), funcs[2](), funcs[3]())
local funcs2 = {}
for _, v in ipairs({10, 20, 30}) do
  funcs2[#funcs2 + 1] = function() return v end
end
print(funcs2[1](), funcs2[2](), funcs2[3]())
''',
    "metamethod_arith": r'''
local mt = {}
mt.__add = function(a, b) return setmetatable({v = a.v + b.v}, mt) end
mt.__eq = function(a, b) return a.v == b.v end
mt.__lt = function(a, b) return a.v < b.v end
mt.__concat = function(a, b) return "C(" .. a.v .. "," .. tostring(b.v or b) .. ")" end
mt.__call = function(self, x) return self.v + x end
mt.__tostring = function(self) return "V" .. self.v end
local a = setmetatable({v = 2}, mt)
local b = setmetatable({v = 3}, mt)
print((a + b).v, a == b, a < b, a .. b, a(10), tostring(a))
''',
    "string_lib2": r'''
print(string.format("%d %s %.2f", 7, "x", 1.5))
print(("hello world"):gsub("o", "0"))
print(("abc"):find("b"), ("abc"):sub(2), ("ab"):rep(3), ("abc"):reverse())
print(("AbC"):lower(), ("AbC"):upper(), string.byte("A"), string.char(66))
print(("a,b,c"):match("(%a),(%a)"))
''',
    "multi_assign": r'''
local function f() return 1, 2, 3 end
local a, b, c, d = f()
print(a, b, c, d)
a, b = b, a
print(a, b)
local t = {f(), f()}
print(#t, t[1], t[2], t[3], t[4])
local x, y = (f())
print(x, y)
''',
    "table_unpack": r'''
local t = {1, 2, 3}
print(unpack(t))
print(table.unpack and table.unpack(t) or "no")
local function passthru(...) return ... end
print(passthru(unpack({4, 5, 6})))
''',
    "binary_strings": r'''
local s = "a\0b\255c"
print(#s)
for i = 1, #s do io.write(string.byte(s, i), " ") end
print()
print(("héllo"):len())
''',
    "repeat_local": r'''
local i = 0
repeat
  local x = i
  i = i + 1
until x >= 2
print(i)
local n = 0
repeat
  n = n + 1
  local stop = n == 3
until stop
print(n)
''',
    "nested_calls": r'''
local function id(...) return ... end
local function add(a, b) return a + b end
print(add(add(1, 2), add(3, 4)))
print(id(id(1, 2), id(3, 4)))
local t = {add(1, 2), add(3, 4)}
print(t[1], t[2])
''',
}


LUAU_CASES = {
    "types": (
        r'''
export type Point = {x: number, y: number}
type Callback = (number, string) -> boolean
type Maybe<T> = T?
local function add(a: number, b: number): number
  return a + b
end
local p: Point = {x = 1, y = 2}
local cb: Callback? = nil
print(add(p.x, p.y), cb == nil)
''',
        "3\ttrue\n",
    ),
    "control": (
        r'''
local sum = 0
for i = 1, 10 do
  if i % 2 == 0 then continue end
  sum += i
end
print(sum)
local n = 5
n += 2
n *= 3
n //= 2
n -= 1
print(n)
local s = "a"
s ..= "b"
print(s)
''',
        "25\n9\nab\n",
    ),
    "interp": (
        '''local name = "world"
local n = 3
print(\x60hello {name} {n + 1}\x60)
local word = "Luau"
print(\x60{word}: {n * 2}\x60)
''',
        "hello world 4\nLuau: 6\n",
    ),
    "iter": (
        r'''
local total = 0
for i, v in {10, 20, 30} do total += v end
for k, v in {a = 1, b = 2} do total += v end
local obj = {x = 4, y = 5}
for k, v in obj do total += v end
print(total)
''',
        "72\n",
    ),
    "compound_table": (
        r'''
local t = {x = 1, y = 2}
t.x += 4
t["y"] *= 3
local arr = {1, 2, 3}
arr[2] += 10
print(t.x, t.y, arr[2])
''',
        "5\t6\t12\n",
    ),
    "ifexpr": (
        r'''
local function grade(n: number): string
  return if n >= 90 then "A" elseif n >= 80 then "B" else "C"
end
print(grade(95), grade(85), grade(70))
local x = if true then if false then 1 else 2 else 3
print(x)
''',
        "A\tB\tC\n2\n",
    ),
    "generic_types": (
        r'''
type Pair<T> = {first: T, second: T}
type Mapper = (number) -> number
local function map(p: Pair<number>, f: Mapper): Pair<number>
  return {first = f(p.first), second = f(p.second)}
end
local p: Pair<number> = {first = 2, second = 3}
local q = map(p, function(x: number): number return x * 10 end)
print(q.first, q.second)
''',
        "20\t30\n",
    ),
    "continue_repeat": (
        r'''
local i = 0
repeat
  i += 1
  if i == 2 then continue end
  print(i)
until i >= 4
''',
        "1\n3\n4\n",
    ),
    "numeric_ops": (
        r'''
print(7 // 2, -7 // 2, 5 & 3, 5 | 2, 5 ~ 1, 1 << 4, 16 >> 2)
''',
        "3\t-4\t1\t7\t4\t16\t4\n",
    ),
    "casts": (
        r'''
local x = (5 :: number) + 1
local t = {a = 10}
local y = (t.a :: number) * 2
print(x, y)
''',
        "6\t20\n",
    ),
}

def find_lua() -> Path:
    candidates = [
        ROOT / "tools" / "lua51" / "lua.exe",
        ROOT / "tools" / "lua51" / "lua5.1.exe",
    ]
    for candidate in candidates:
        if candidate.exists():
            return candidate
    raise SystemExit("Lua 5.1 executable not found")


_BINARY_NUMERAL = re.compile(r"0B_([01_]+)")


def _lua51_source(source: str) -> str:
    return _BINARY_NUMERAL.sub(
        lambda match: str(int(match.group(1).replace("_", ""), 2)), source
    )


def run_lua(lua: Path, path: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(lua), str(path)],
        cwd=str(path.parent),
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        timeout=30,
    )


def run_luau_suite(
    lua: Path,
    output_dir: Path,
    seed: int,
    keep: bool,
    optimize: bool = True,
    shuffle_opcodes: bool = True,
    minify: bool = True,
    names: list[str] | None = None,
) -> tuple[int, int]:
    failures = 0
    selected = names if names is not None else list(LUAU_CASES)
    for name in selected:
        source, expected = LUAU_CASES[name]
        source = source.strip() + "\n"
        target = output_dir / f"{name}.luau.lua"
        try:
            result = obfuscate_source(
                source,
                f"{name}.luau",
                ObfuscationOptions(
                    mode="luau",
                    seed=seed,
                    optimize=optimize,
                    shuffle_opcodes=shuffle_opcodes,
                    minify=minify,
                ),
            )
        except Exception as exc:
            print(f"[!] luau:{name}: obfuscation failed: {type(exc).__name__}: {exc}")
            failures += 1
            continue
        if not result.source.startswith("return({function(...)"):
            print(f"[!] luau:{name}: wrapper prefix missing")
            failures += 1
            continue
        target.write_text(result.source, encoding="utf-8")
        executable = output_dir / f"{name}.luau.exec.lua"
        executable.write_text(_lua51_source(result.source), encoding="utf-8")
        encoded = run_lua(lua, executable)
        if encoded.returncode != 0:
            print(f"[!] luau:{name}: obfuscated failed")
            print(encoded.stderr.strip()[:2000])
            failures += 1
            continue
        if encoded.stdout != expected:
            print(f"[!] luau:{name}: output mismatch")
            print("--- expected ---")
            print(expected[:2000])
            print("--- obtained ---")
            print(encoded.stdout[:2000])
            failures += 1
            continue
        stats = result.stats
        print(f"[ok-luau] {name:18s} {stats['instructions']:4d} ins  {stats['output_chars']:7d} chars")
        if not keep:
            target.unlink(missing_ok=True)
            executable.unlink(missing_ok=True)
    return failures, len(selected)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--case", action="append")
    parser.add_argument("--keep", action="store_true")
    parser.add_argument("--seed", type=int, default=1337)
    parser.add_argument("--no-luau", action="store_true")
    parser.add_argument("--no-optimize", action="store_true")
    parser.add_argument("--no-shuffle", action="store_true")
    parser.add_argument("--no-minify", action="store_true")
    args = parser.parse_args()
    build_options = {
        "optimize": not args.no_optimize,
        "shuffle_opcodes": not args.no_shuffle,
        "minify": not args.no_minify,
    }
    lua = find_lua()
    output_dir = ROOT / "tests" / "_out"
    output_dir.mkdir(exist_ok=True)
    failures = 0
    unknown: list[str] = []
    if args.case:
        requested = list(dict.fromkeys(args.case))
        unknown = [name for name in requested if name not in CASES and name not in LUAU_CASES]
        for name in unknown:
            print(f"[?] unknown case {name}")
            failures += 1
        lua_names = [name for name in requested if name in CASES]
        luau_names = [] if args.no_luau else [name for name in requested if name in LUAU_CASES]
    else:
        lua_names = list(CASES)
        luau_names = [] if args.no_luau else list(LUAU_CASES)
    for name in lua_names:
        source = CASES[name].strip() + "\n"
        original = output_dir / f"{name}.lua"
        obfuscated = output_dir / f"{name}.obf.lua"
        original.write_text(source, encoding="utf-8")
        direct = run_lua(lua, original)
        if direct.returncode != 0:
            print(f"[!] {name}: original failed")
            print(direct.stderr.strip()[:2000])
            failures += 1
            continue
        try:
            result = obfuscate_source(
                source,
                f"{name}.lua",
                ObfuscationOptions(seed=args.seed, **build_options),
            )
        except Exception as exc:
            print(f"[!] {name}: obfuscation failed: {type(exc).__name__}: {exc}")
            failures += 1
            continue
        if not result.source.startswith("return({function(...)"):
            print(f"[!] {name}: wrapper prefix missing")
            failures += 1
            continue
        obfuscated.write_text(result.source, encoding="utf-8")
        encoded = run_lua(lua, obfuscated)
        if encoded.returncode != 0:
            print(f"[!] {name}: obfuscated failed")
            print(encoded.stderr.strip()[:2000])
            failures += 1
            continue
        if encoded.stdout != direct.stdout:
            print(f"[!] {name}: output mismatch")
            print("--- direct ---")
            print(direct.stdout[:3000])
            print("--- obfuscated ---")
            print(encoded.stdout[:3000])
            failures += 1
            continue
        stats = result.stats
        print(f"[ok] {name:20s} {stats['instructions']:4d} ins  {stats['output_chars']:7d} chars")
        if not args.keep:
            original.unlink(missing_ok=True)
            obfuscated.unlink(missing_ok=True)
    total = len(lua_names) + len(unknown)
    if luau_names:
        luau_failures, luau_total = run_luau_suite(
            lua, output_dir, args.seed, args.keep, names=luau_names, **build_options
        )
        failures += luau_failures
        total += luau_total
    print()
    print(f"{total - failures}/{total} passed")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
