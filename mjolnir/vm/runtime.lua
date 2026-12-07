-- Mjolnir custom VM runtime.  Lua 5.1 / Lua 5.2-5.4 / Luau compatible.
local KC={"a","b","c","d","e","f","g","h","i","j","k","l","m","n","o","p","q","r","s","t","u","v","w","x","y","z","_","0","1","2","3","4","5","6","7","8","9"}
local function KS(a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p)
  return (KC[a] or "")..(KC[b] or "")..(KC[c] or "")..(KC[d] or "")..(KC[e] or "")..(KC[f] or "")..(KC[g] or "")..(KC[h] or "")..(KC[i] or "")..(KC[j] or "")..(KC[k] or "")..(KC[l] or "")..(KC[m] or "")..(KC[n] or "")..(KC[o] or "")..(KC[p] or "")
end
local E=(getfenv and getfenv()) or _G
local TL=E[KS(20,1,2,12,5)]
local SL=E[KS(19,20,18,9,14,7)]
local ML=E[KS(13,1,20,8)]
local unpack=TL[KS(21,14,16,1,3,11)] or E[KS(21,14,16,1,3,11)]
local byte=SL[KS(2,25,20,5)]
local char=SL[KS(3,8,1,18)]
local sub=SL[KS(19,21,2)]
local concat=TL[KS(3,15,14,3,1,20)]
local floor=ML[KS(6,12,15,15,18)]
local huge=ML[KS(8,21,7,5)]
local select=E[KS(19,5,12,5,3,20)]
local next=E[KS(14,5,24,20)]
local getmetatable=E[KS(7,5,20,13,5,20,1,20,1,2,12,5)]
local rawget=E[KS(18,1,23,7,5,20)]
local typeof=E[KS(20,25,16,5)]
local pcall=E[KS(16,3,1,12,12)]
local assert=E[KS(1,19,19,5,18,20)]
local tonumber=E[KS(20,15,14,21,13,2,5,18)]
local K_ITER=KS(27,27,9,20,5,18)
local gsub=SL[KS(7,19,21,2)]

local function fail(...)
end

local function u32(x)
  return x % 4294967296
end

local bitlib = rawget(E, KS(2,9,20,31,30)) or rawget(E, KS(2,9,20))
local bit_bxor=bitlib and bitlib[KS(2,24,15,18)]
local bit_band=bitlib and bitlib[KS(2,1,14,4)]
local bit_bor=bitlib and bitlib[KS(2,15,18)]
local bit_lshift=bitlib and bitlib[KS(12,19,8,9,6,20)]
local bit_rshift=bitlib and bitlib[KS(18,19,8,9,6,20)]

local nibble_xor = {}
for a = 0, 15 do
  for b = 0, 15 do
    local x, y, r, p = a, b, 0, 1
    for _ = 1, 4 do
      if x % 2 ~= y % 2 then r = r + p end
      x = floor(x / 2); y = floor(y / 2); p = p * 2
    end
    nibble_xor[a * 16 + b] = r
  end
end

local xor8 = {}
for a = 0, 255 do
  local ah, al = floor(a / 16), a % 16
  local row = ah * 16
  for b = 0, 255 do
    local bh, bl = floor(b / 16), b % 16
    xor8[a * 256 + b] = nibble_xor[row + bh] * 16 + nibble_xor[al * 16 + bl]
  end
end

local function bxor(a, b)
  if bitlib then return u32(bit_bxor(a, b)) end
  a = u32(a); b = u32(b)
  local a0 = a % 256; a = floor(a / 256)
  local a1 = a % 256; a = floor(a / 256)
  local a2 = a % 256; local a3 = floor(a / 256)
  local b0 = b % 256; b = floor(b / 256)
  local b1 = b % 256; b = floor(b / 256)
  local b2 = b % 256; local b3 = floor(b / 256)
  return xor8[a0 * 256 + b0] + xor8[a1 * 256 + b1] * 256
    + xor8[a2 * 256 + b2] * 65536 + xor8[a3 * 256 + b3] * 16777216
end

local function band(a, b)
  if bitlib then return u32(bit_band(a, b)) end
  a = u32(a); b = u32(b)
  local r, p = 0, 1
  for _ = 1, 32 do
    if a % 2 == 1 and b % 2 == 1 then r = r + p end
    a = floor(a / 2); b = floor(b / 2); p = p * 2
  end
  return r
end

local function bor(a, b)
  if bitlib then return u32(bit_bor(a, b)) end
  a = u32(a); b = u32(b)
  local r, p = 0, 1
  for _ = 1, 32 do
    if a % 2 == 1 or b % 2 == 1 then r = r + p end
    a = floor(a / 2); b = floor(b / 2); p = p * 2
  end
  return r
end

local function bnot(a)
  return u32(4294967295 - u32(a))
end

local shl, shr

shl = function(a, n)
  if bitlib then return u32(bit_lshift(a, n)) end
  if n < 0 then
    n = -n
    if n >= 32 then return 0 end
    return floor(u32(a) / (2 ^ n))
  end
  if n >= 32 then return 0 end
  local r = u32(a)
  for _ = 1, n do r = (r * 2) % 4294967296 end
  return r
end

shr = function(a, n)
  if bitlib then return u32(bit_rshift(a, n)) end
  if n < 0 then
    n = -n
    if n >= 32 then return 0 end
    local r = u32(a)
    for _ = 1, n do r = (r * 2) % 4294967296 end
    return r
  end
  if n >= 32 then return 0 end
  return floor(u32(a) / (2 ^ n))
end

local crctab = {}
do
  for i = 0, 255 do
    local c = i
    for _ = 1, 8 do
      if c % 2 == 1 then
        c = bxor(floor(c / 2), 3988292384)
      else
        c = floor(c / 2)
      end
    end
    crctab[i + 1] = c
  end
end

local function crc32(s)
  local c = 4294967295
  for i = 1, #s do
    c = bxor(c, byte(s, i))
    c = bxor(floor(c / 256), crctab[(c % 256) + 1])
  end
  return bxor(c, 4294967295)
end

local function rc4(data, key)
  local n = #key
  if n == 0 then return data end
  local s = {}
  for i = 0, 255 do s[i] = i end
  local j = 0
  for i = 0, 255 do
    j = (j + s[i] + byte(key, (i % n) + 1)) % 256
    s[i], s[j] = s[j], s[i]
  end
  local out = {}
  local i, k = 0, 0
  for p = 1, #data do
    i = (i + 1) % 256
    k = (k + s[i]) % 256
    s[i], s[k] = s[k], s[i]
    local b = byte(data, p)
    out[p] = char(xor8[b * 256 + s[(s[i] + s[k]) % 256]])
  end
  return concat(out)
end

local function read_u(s, p)
  local v, m = 0, 1
  while true do
    local b = byte(s, p)
    if not b then fail(1) end
    v = v + (b % 128) * m
    p = p + 1
    if b < 128 then break end
    m = m * 128
  end
  return v, p
end

local function read_i(s, p)
  local v, q = read_u(s, p)
  if v % 2 == 1 then return -((v + 1) / 2), q end
  return v / 2, q
end

local function read_i_x(s, p, chain)
 local v, shift = 0, 0
 while true do
  local raw = byte(s, p)
  if raw == nil then fail(2) end
  local b = bxor(raw, chain)
  chain = raw
  v = v + (b % 128) * (2 ^ shift)
  p = p + 1
  if b < 128 then break end
  shift = shift + 7
  if shift > 63 then fail(3) end
 end
 if v % 2 == 1 then return -((v + 1) / 2), p, chain end
 return v / 2, p, chain
end

local function read_str(s, p)
  local n, q = read_u(s, p)
  if q + n - 1 > #s then fail(4) end
  return sub(s, q, q + n - 1), q + n
end

local B85 = "!#$%&'()*+,-.0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[]^_`abcdefghijklmnopqrstuvwx"
local b85map = {}
for i = 1, #B85 do b85map[byte(B85, i)] = i - 1 end

local function b85decode(s)
  local out, n = {}, 0
  local i, length = 1, #s
  while i <= length do
    local group = length - i + 1
    if group > 5 then group = 5 end
    local value = 0
    for j = 0, group - 1 do
      local digit = b85map[byte(s, i + j)]
      if digit == nil then fail(5) end
      value = value * 85 + digit
    end
    local missing = 5 - group
    if missing > 0 then
      local scale = 85 ^ missing
      value = value * scale + scale - 1
    end
    local b1 = floor(value / 16777216) % 256
    local b2 = floor(value / 65536) % 256
    local b3 = floor(value / 256) % 256
    local b4 = value % 256
    if group == 5 then
      out[#out + 1] = char(b1, b2, b3, b4)
      n = n + 4
    elseif group == 4 then
      out[#out + 1] = char(b1, b2, b3)
      n = n + 3
    elseif group == 3 then
      out[#out + 1] = char(b1, b2)
      n = n + 2
    elseif group == 2 then
      out[#out + 1] = char(b1)
      n = n + 1
    else
      fail(6)
    end
    i = i + group
  end
  return concat(out)
end

local function lz_decompress(data)
  if sub(data, 1, 4) ~= "MJLZ" then fail(7) end
  local target, p = read_u(data, 5)
  local out, n = {}, 0
  while n < target do
    local flag = byte(data, p)
    if flag == nil then fail(8) end
    p = p + 1
    for _ = 1, 8 do
      if n >= target then break end
      if flag % 2 == 1 then
        local hi, lo = byte(data, p), byte(data, p + 1)
        if hi == nil or lo == nil then fail(9) end
        p = p + 2
        local packed = hi * 256 + lo
        local offset = packed % 4096
        local count = floor(packed / 4096) + 3
        local start = n - offset + 1
        if offset == 0 or start < 1 or n + count > target then fail(10) end
        for k = 0, count - 1 do
          n = n + 1
          out[n] = out[start + k]
        end
      else
        local value = byte(data, p)
        if value == nil then fail(11) end
        p = p + 1
        n = n + 1
        out[n] = char(value)
      end
      flag = floor(flag / 2)
    end
  end
  if n ~= target then fail(12) end
  return concat(out)
end

local ARGC = {
  [0]=0, [1]=1, [2]=0, [3]=0, [4]=0, [5]=1, [6]=0, [7]=1,
  [8]=1, [9]=1, [10]=1, [11]=1, [12]=1, [13]=1, [14]=1,
  [15]=1, [16]=1, [17]=0, [18]=0, [19]=1, [20]=1, [21]=1,
  [22]=0, [23]=4, [24]=1, [25]=1, [26]=1, [27]=1, [28]=1,
  [29]=1, [30]=1, [31]=1, [32]=1, [33]=3, [34]=2, [35]=1,
  [36]=1, [37]=0, [38]=1, [39]=4, [40]=3, [41]=3, [42]=3,
[43]=2, [44]=2, [45]=2, [46]=2, [47]=4, [48]=5, [49]=5, [50]=3, [51]=3, [52]=4, [53]=4, [54]=3, [55]=3, [56]=11,
}

-- Per-opcode arity fingerprints. The startup check walks the same
-- dispatch-argument table the executor uses and rejects a hooked entry.
local SIG = {
    [1] = 1, [2] = 0, [3] = 0, [4] = 0, [5] = 1,
    [8] = 1, [11] = 1, [13] = 1, [15] = 1,
    [33] = 3, [35] = 1, [49] = 5,
}
local FPH = {1, 2, 3, 4, 5, 8, 11, 13, 15, 33, 35, 49}
local function fingerprint()
    for i = 1, 12 do
  local op = FPH[i]
  if ARGC[op] ~= SIG[op] then return 1 end
    end
    return 0
end

local function decode(body)
    local seal, q = read_u(body, 1)
    local version, q = read_u(body, q)
    if version ~= 2 then fail(13) end
  local p = q
  local nops, q = read_u(body, p)
  if nops ~= 57 then fail(14) end
  local dec, seen = {}, {}
  for i = 1, nops do
    local b = byte(body, q)
    if b == nil or seen[b] then fail(15) end
    seen[b] = true
    dec[b] = i - 1
    q = q + 1
  end
  p = q
 local split, q = read_u(body, q)
 if split == 1 then
  for i = 1, nops do
   local b = byte(body, q)
   if b == nil or b < nops or b >= nops * 2 or dec[b] then fail(16) end
   dec[b] = i - 1
   q = q + 1
  end
 elseif split ~= 0 then
  fail(17)
 end
 p = q
 local mask, q = read_u(body, p)
 p = q
 local salt, q = read_u(body, p)
 if salt < 1 or salt > 0x3FFFFFFF then fail(18) end
 p = q
 local nproto, q = read_u(body, p)
 p = q
 local entry, q = read_u(body, p)
 p = q
 entry = entry - salt
 if nproto < 1 or entry < 1 or entry > nproto then fail(19) end
    local argc_h, argc_s = 0, 0
    for i = 1, nops do
  local n = ARGC[i - 1]
  if n == nil or n > 15 then return end
  argc_h = (argc_h * 131 + n + (i - 1) * 7) % 1000003
  argc_s = argc_s + n
    end
    if argc_h ~= 790282 or argc_s ~= 102 then return end
    if fingerprint() ~= 0 then return end
  local protos, code_acc = {}, 0
  for pi = 1, nproto do
  local name, q = read_str(body, p)
    p = q
    local params, q = read_u(body, p)
    p = q
    local vararg, q = read_u(body, p)
    p = q
    local nlocals, q = read_u(body, p)
    p = q
    local stack, q = read_u(body, p)
    p = q
    local nup, q = read_u(body, p)
    p = q
    local ups = {}
    for ui = 1, nup do
      local kind, q = read_u(body, p)
      if kind ~= 0 and kind ~= 1 then fail(20) end
      local idx, r = read_u(body, q)
      p = r
      ups[ui] = {kind, idx}
    end
    local nconst, q = read_u(body, p)
  p = q
  -- Constant operands were shifted by SALT at build time, so this table
  -- is sparse at the front and every lookup stays a single index.
  local consts = {}
  for ci = 1, nconst do
    local tag, q = read_u(body, p)
    p = q
    local slot = salt + ci - 1
    if tag == 1 then
      local text, q = read_str(body, p)
      p = q
      consts[slot] = tonumber(text)
      if consts[slot] == nil then fail(21) end
    elseif tag == 2 then
      local text, q = read_str(body, p)
      p = q
      consts[slot] = text
    elseif tag == 3 then
      consts[slot] = huge
    elseif tag == 4 then
      consts[slot] = -huge
    elseif tag == 5 then
      consts[slot] = 0 / 0
    elseif tag == 6 then
      local value, z = read_u(body, p)
      p = z
      consts[slot] = value ~= 0
   elseif tag == 7 then
   local lo, z = read_u(body, p)
   local hi
   hi, p = read_u(body, z)
   consts[slot] = lo + hi * 4294967296
    else
      fail(22)
    end
  end local ncode, q = read_u(body, p)
    p = q
    if ncode < 0 or p + ncode - 1 > #body then return end
    local code = {}
    for ci = 1, ncode do
  local start = p
  local enc = byte(body, p)
  local op = dec[enc]
  if op == nil then return end
  local n = ARGC[op]
  if n == nil then return end
 local entry = {op}
 p = p + 1
 local chain = enc
 for ai = 1, n do
  local v
  v, p, chain = read_i_x(body, p, chain)
 -- badv disabled
 local canon = (v == -1) and 0 or (v - mask); entry[ai + 1] = canon
 end
  code[ci] = entry
  for k = start, p - 1 do code_acc = (code_acc * 33 + byte(body, k)) % 4294967296 end
    end
    protos[pi] = {
      NZ = params, VG = vararg, NL = nlocals,
 ST = stack, UP = ups, CN = consts, CD = code, SF = salt,
    }
  end
  if seal ~= (code_acc + 2654435769) % 4294967296 then return end
  return protos, entry
end

local function pack(...)
  return {NN = select("#", ...), ...}
end

local function binop(a, b, bop)
  if bop == 0 then return a + b
  elseif bop == 1 then return a - b
  elseif bop == 2 then return a * b
  elseif bop == 3 then return a / b
  elseif bop == 4 then return floor(a / b)
  elseif bop == 5 then return a % b
  elseif bop == 6 then return a ^ b
  elseif bop == 7 then return a .. b
  elseif bop == 8 then return a == b
  elseif bop == 9 then return a ~= b
  elseif bop == 10 then return a < b
  elseif bop == 11 then return a <= b
  elseif bop == 12 then return a > b
  elseif bop == 13 then return a >= b
  elseif bop == 14 then return band(a, b)
  elseif bop == 15 then return bor(a, b)
  elseif bop == 16 then return bxor(a, b)
  elseif bop == 17 then return shl(a, b)
  elseif bop == 18 then return shr(a, b)
  end
  fail(23)
end


local function run(protos, entry, ENV, ...)
  local exec, make_closure

  make_closure = function(pidx, ups)
    return function(...)
      return exec(protos[pidx], ups, ...)
    end
  end

  exec = function(proto, ups, ...)
    local L, S = {}, {}
    local top = 0
    local code, K = proto.CD, proto.CN
    local nargs = select("#", ...)
    for i = 1, proto.NZ do L[i - 1] = select(i, ...) end
    local nextra = nargs - proto.NZ
    if nextra < 0 then nextra = 0 end
    local extra
    if proto.VG then
    extra = {}
    for i = 1, nextra do extra[i] = select(proto.NZ + i, ...) end
    end
    local pc = 1
    local code_len = #code
    while pc <= code_len do
      local ins = code[pc]
      pc = pc + 1
      local op = ins[1]
      if op == 56 then
        local d, b = ins[2], ins[3]
        if ins[10] >= 0 then L[ins[10]] = L[ins[7]] end
        L[d] = binop(L[d], binop(L[b], K[ins[4]], ins[5]), ins[6])
        local counter, step, limit = L[ins[7]], L[ins[8]], L[ins[9]]
        local value = counter + step
        L[ins[7]] = value
        if (step > 0 and value <= limit) or (step < 0 and value >= limit) then
          pc = ins[11] + 1
        else
          pc = ins[12] + 1
        end
        op = 0
      elseif op == 49 then
        local d, b = ins[2], ins[3]
        L[d] = binop(L[d], binop(L[b], K[ins[4]], ins[5]), ins[6])
        op = 0
      elseif op == 50 then
        local d, b = ins[2], ins[3]
        L[d] = binop(L[d], L[b], ins[4])
        op = 0
      elseif op == 8 then
        top = top + 1
        S[top] = L[ins[2]]
        op = 0
      elseif op == 9 then
        L[ins[2]] = S[top]
        top = top - 1
        op = 0
      elseif op == 7 then
        S[top + 1] = S[top - ins[2] + 1]
        top = top + 1
        op = 0
      elseif op == 1 then
        top = top + 1
        S[top] = K[ins[2]]
        op = 0
      elseif op == 5 then
        top = top - ins[2]
        op = 0
      elseif op == 41 then
        top = top + 1
        S[top] = binop(L[ins[2]], K[ins[3]], ins[4])
        op = 0
      elseif op == 42 then
        top = top + 1
        S[top] = binop(L[ins[2]], L[ins[3]], ins[4])
        op = 0
      elseif op == 46 then
        L[ins[3]] = L[ins[2]]
        op = 0
      elseif op == 47 then
        local counter, limit, step = L[ins[2]], L[ins[3]], L[ins[4]]
        if (step > 0 and counter > limit) or (step < 0 and counter < limit) then
          pc = ins[5] + 1
        end
        op = 0
      elseif op == 48 then
        local counter, step, limit = L[ins[2]], L[ins[3]], L[ins[4]]
        local value = counter + step
        L[ins[2]] = value
        if (step > 0 and value <= limit) or (step < 0 and value >= limit) then
          pc = ins[5] + 1
        else
          pc = ins[6] + 1
        end
        op = 0
      end
      if op >= 39 then
        if op == 39 then
          local a, b = L[ins[2]], K[ins[3]]
          local bop = ins[4]
    local ok
          if bop == 8 then ok = a == b
          elseif bop == 10 then ok = a < b
          else ok = binop(a, b, bop) end
          if not ok then pc = ins[5] + 1 end
        elseif op == 40 then
          L[ins[3]] = K[ins[2]]
          pc = ins[4] + 1
        elseif op == 41 then
          top = top + 1
          S[top] = binop(L[ins[2]], K[ins[3]], ins[4])
        elseif op == 42 then
          top = top + 1
          S[top] = binop(L[ins[2]], L[ins[3]], ins[4])
        elseif op == 43 then
          S[top + 1] = L[ins[2]]
          S[top + 2] = K[ins[3]]
          top = top + 2
        elseif op == 44 then
          L[ins[3]] = K[ins[2]]
        elseif op == 45 then
          top = top + 1
          S[top] = L[ins[2]][K[ins[3]]]
        elseif op == 46 then
          L[ins[3]] = L[ins[2]]
        elseif op == 47 then
          local counter, limit, step = L[ins[2]], L[ins[3]], L[ins[4]]
          if (step > 0 and counter > limit) or (step < 0 and counter < limit) then
            pc = ins[5] + 1
          end
        elseif op == 48 then
          local counter, step, limit = L[ins[2]], L[ins[3]], L[ins[4]]
          local value = counter + step
          L[ins[2]] = value
          if (step > 0 and value <= limit) or (step < 0 and value >= limit) then
            pc = ins[5] + 1
          else
            pc = ins[6] + 1
          end
        elseif op == 49 then
          local d, b = ins[2], ins[3]
          L[d] = binop(L[d], binop(L[b], K[ins[4]], ins[5]), ins[6])
        elseif op == 50 then
          local d, b = ins[2], ins[3]
          L[d] = binop(L[d], L[b], ins[4])
        elseif op == 51 then
          local d = ins[2]
          L[d] = binop(L[d], K[ins[3]], ins[4])
        elseif op == 52 then
          local a, b = L[ins[2]], L[ins[3]]
          if binop(a, b, ins[4]) then pc = ins[5] + 1 end
        elseif op == 53 then
          local a, b = L[ins[2]], L[ins[3]]
          if binop(a, b, ins[4]) then pc = ins[5] + 1 end
        elseif op == 54 then
          local d = ins[2]
          L[d] = binop(L[d], ENV[K[ins[3]]], ins[4])
        elseif op == 55 then
          local d = ins[2]
          L[d] = binop(L[d], L[d][K[ins[3]]], ins[4])
        elseif op == 56 then
          local d, b = ins[2], ins[3]
          if ins[10] >= 0 then L[ins[10]] = L[ins[7]] end
          L[d] = binop(L[d], binop(L[b], K[ins[4]], ins[5]), ins[6])
          local counter, step, limit = L[ins[7]], L[ins[8]], L[ins[9]]
          local value = counter + step
          L[ins[7]] = value
          if (step > 0 and value <= limit) or (step < 0 and value >= limit) then
            pc = ins[11] + 1
          else
            pc = ins[12] + 1
          end
        else
          fail(24)
        end
        elseif op == 0 then
        -- NOP
      elseif op == 1 then
        top = top + 1; S[top] = K[ins[2]]
      elseif op == 2 then
        top = top + 1; S[top] = nil
      elseif op == 3 then
        top = top + 1; S[top] = true
      elseif op == 4 then
        top = top + 1; S[top] = false
      elseif op == 5 then
        top = top - ins[2]
      elseif op == 6 then
        S[top + 1] = S[top]; top = top + 1
      elseif op == 7 then
        S[top + 1] = S[top - ins[2] + 1]; top = top + 1
      elseif op == 8 then
        top = top + 1; S[top] = L[ins[2]]
      elseif op == 9 then
        L[ins[2]] = S[top]; top = top - 1
      elseif op == 10 then
        top = top + 1; S[top] = L[ins[2]][1]
      elseif op == 11 then
        L[ins[2]][1] = S[top]; top = top - 1
      elseif op == 12 then
        L[ins[2]] = {L[ins[2]]}
      elseif op == 13 then
               top = top + 1; S[top] = ups[ins[2] + 1][1]
      elseif op == 14 then
        ups[ins[2] + 1][1] = S[top]; top = top - 1
      elseif op == 15 then
        top = top + 1; S[top] = ENV[K[ins[2]]]
      elseif op == 16 then
        ENV[K[ins[2]]] = S[top]; top = top - 1
      elseif op == 17 then
        local key = S[top]
        local obj = S[top - 1]
        top = top - 1
        S[top] = obj[key]
      elseif op == 18 then
        local value = S[top]
        local key = S[top - 1]
        local obj = S[top - 2]
        top = top - 3
        obj[key] = value
      elseif op == 19 then
        S[top] = S[top][K[ins[2]]]
      elseif op == 20 then
        local value = S[top]
        local obj = S[top - 1]
        top = top - 2
        obj[K[ins[2]]] = value
      elseif op == 21 then
        local obj = S[top]
        S[top] = obj[K[ins[2]]]
        S[top + 1] = obj
        top = top + 1
      elseif op == 22 then
        top = top + 1; S[top] = {}
      elseif op == 23 then
        local tbl = L[ins[2]]
        local base = ins[3]
        local start = ins[4]
        local count = ins[5]
        if count < 0 then count = top - base + 1 end
        for i = 1, count do tbl[start + i - 1] = S[base + i - 1] end
        top = base - 1
      elseif op == 24 then
        local b = S[top]
        local a = S[top - 1]
        top = top - 1
        local r
        local bop = ins[2]
        if bop == 0 then r = a + b
        elseif bop == 1 then r = a - b
        elseif bop == 2 then r = a * b
        elseif bop == 3 then r = a / b
        elseif bop == 4 then r = floor(a / b)
        elseif bop == 5 then r = a % b
        elseif bop == 6 then r = a ^ b
        elseif bop == 7 then r = a .. b
        elseif bop == 8 then r = a == b
        elseif bop == 9 then r = a ~= b
        elseif bop == 10 then r = a < b
        elseif bop == 11 then r = a <= b
        elseif bop == 12 then r = a > b
        elseif bop == 13 then r = a >= b
        elseif bop == 14 then r = band(a, b)
        elseif bop == 15 then r = bor(a, b)
        elseif bop == 16 then r = bxor(a, b)
        elseif bop == 17 then r = shl(a, b)
        elseif bop == 18 then r = shr(a, b)
        else fail(25) end
        S[top] = r
      elseif op == 25 then
        local a = S[top]
        local un = ins[2]
        if un == 0 then S[top] = -a
        elseif un == 1 then S[top] = not a
        elseif un == 2 then S[top] = #a
        elseif un == 3 then S[top] = bnot(a)
        elseif un == 4 then
          local n = tonumber(a)
          if n == nil then fail(26) end
          S[top] = n
        else fail(27) end
      elseif op == 26 then
        local n = ins[2]
        local first = top - n + 1
        local r = S[first]
        for i = first + 1, top do r = r .. S[i] end
        top = first
        S[top] = r
      elseif op == 27 then
        pc = ins[2] + 1
      elseif op == 28 then
        local v = S[top]; top = top - 1
        if not v then pc = ins[2] + 1 end
      elseif op == 29 then
        local v = S[top]; top = top - 1
        if v then pc = ins[2] + 1 end
      elseif op == 30 then
        if not S[top] then pc = ins[2] + 1 else top = top - 1 end
      elseif op == 31 then
        if S[top] then pc = ins[2] + 1 else top = top - 1 end
      elseif op == 32 then
        local v = S[top]; top = top - 1
        if v == nil then pc = ins[2] + 1 end
      elseif op == 33 then
        local base, ncount, nres = ins[2], ins[3], ins[4]
        if ncount < 0 then ncount = top - base end
        local f = S[base]
        if nres == 0 then
          if ncount == 0 then f() else f(unpack(S, base + 1, base + ncount)) end
          top = base - 1
        else
          local r
          if ncount == 0 then r = pack(f()) else r = pack(f(unpack(S, base + 1, base + ncount))) end
          if nres < 0 then
            top = base - 1 + r.NN
            for i = 1, r.NN do S[base + i - 1] = r[i] end
          else
            top = base - 1 + nres
            for i = 1, nres do S[base + i - 1] = r[i] end
          end
        end
      elseif op == 34 then
        local base, count = ins[2], ins[3]
        if count < 0 then count = top - base + 1 end
        if count > 0 then return unpack(S, base, base + count - 1) end
        return
      elseif op == 35 then
        local n = ins[2]
        if n < 0 then n = nextra end
        for i = 1, n do S[top + i] = extra[i] end
        top = top + n
      elseif op == 36 then
        local pidx = ins[2] + 1
        local np = protos[pidx]
        local cells = {}
        for i = 1, #np.UP do
          local d = np.UP[i]
          if d[1] == 0 then
            local cell = L[d[2]]
            if typeof(cell) ~= "table" then
              cell = {cell}
              L[d[2]] = cell
            end
            cells[i] = cell
          else
            cells[i] = ups[d[2] + 1]
          end
        end
        top = top + 1
        S[top] = make_closure(pidx, cells)
      elseif op == 37 then
        local v = S[top]
        top = top - 1
        local mt = getmetatable(v)
        if mt and mt[K_ITER] then
          local f, s, c = mt[K_ITER](v)
          S[top + 1], S[top + 2], S[top + 3] = f, s, c
          top = top + 3
        elseif typeof(v) == "table" then
          S[top + 1], S[top + 2], S[top + 3] = next, v, nil
          top = top + 3
        elseif typeof(v) == "function" then
          S[top + 1], S[top + 2], S[top + 3] = v, nil, nil
          top = top + 3
        else
          fail(28)
        end
      elseif op == 38 then
        if L[ins[2]] == 0 then fail(29) end
      else
        fail(30)
      end
    end
    return
  end

  local probe = {
    NZ = 0, VG = 0, NL = 1, ST = 4, UP = {},
    CN = {[1] = 41, [2] = 1}, SF = 1,
    CD = {{1, 1}, {1, 2}, {24, 0}, {34, 1, 1}},
  }
  local okp, value = pcall(exec, probe, {}, ENV)
  if not okp or value ~= 42 then fail(31) end
  return exec(protos[entry], {}, ...)
end

local function inflate(data)
  local length, pos, bitbuf, bitcnt = #data, 1, 0, 0
  local function bits(n)
    while bitcnt < n do
      if pos > length then fail(32) end
      bitbuf = bitbuf + byte(data, pos) * (2 ^ bitcnt)
      pos = pos + 1
      bitcnt = bitcnt + 8
    end
    local value = bitbuf % (2 ^ n)
    bitbuf = floor(bitbuf / (2 ^ n))
    bitcnt = bitcnt - n
    return value
  end
  local function build(lengths)
    local max = 0
    for i = 1, #lengths do if lengths[i] > max then max = lengths[i] end end
    local counts, nextcode, code = {}, {}, 0
    for i = 1, max do counts[i] = 0 end
    for i = 1, #lengths do local l = lengths[i]; if l > 0 then counts[l] = counts[l] + 1 end end
    for l = 1, max do
      code = (code + (counts[l - 1] or 0)) * 2
      nextcode[l] = code
    end
    local map = {}
    for i = 0, #lengths - 1 do
      local l = lengths[i + 1]
      if l > 0 then
        map[l * 65536 + nextcode[l]] = i
        nextcode[l] = nextcode[l] + 1
      end
    end
    return { MP = map, MX = max }
  end
  local function decode(tree)
    local code = 0
    for l = 1, tree.MX do
      code = code * 2 + bits(1)
      local sym = tree.MP[l * 65536 + code]
      if sym ~= nil then return sym end
    end
    fail(33)
  end
  local lenbase = { 3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258 }
  local lenextra = { 0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0 }
  local distbase = { 1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577 }
  local distextra = { 0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13 }
  local litlens, distlens = {}, {}
  for i = 1, 288 do
    if i <= 144 then litlens[i] = 8
    elseif i <= 256 then litlens[i] = 9
    elseif i <= 280 then litlens[i] = 7
    else litlens[i] = 8 end
  end
  for i = 1, 32 do distlens[i] = 5 end
  local fixedlit, fixeddist = build(litlens), build(distlens)
  local out, outn = {}, 0
  local function put(value) outn = outn + 1; out[outn] = value end
  local function copy(distance, count)
    local start = outn - distance + 1
    if start < 1 then fail(34) end
    for i = 0, count - 1 do outn = outn + 1; out[outn] = out[start + i] end
  end
  while true do
    local final, btype = bits(1), bits(2)
    if btype == 0 then
      local drop = bitcnt % 8
      if drop > 0 then bits(drop) end
      bitbuf, bitcnt = 0, 0
      if pos + 3 > length then fail(35) end
      local size = byte(data, pos) + byte(data, pos + 1) * 256
      local nsize = byte(data, pos + 2) + byte(data, pos + 3) * 256
      if (size + nsize) % 65536 ~= 65535 then fail(36) end
      pos = pos + 4
      if pos + size - 1 > length then fail(37) end
      for i = 0, size - 1 do put(char(byte(data, pos + i))) end
      pos = pos + size
    else
      local lit, dist = fixedlit, fixeddist
      if btype == 2 then
        local hlit, hdist, hclen = bits(5) + 257, bits(5) + 1, bits(4) + 4
        local order = { 16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15 }
        local clen = {}
        for i = 1, 19 do clen[i] = 0 end
        for i = 1, hclen do clen[order[i] + 1] = bits(3) end
        local cltree = build(clen)
        local lengths = {}
        local total = hlit + hdist
        while #lengths < total do
          local sym = decode(cltree)
          if sym <= 15 then
            lengths[#lengths + 1] = sym
          elseif sym == 16 then
            if #lengths == 0 then fail(38) end
            local prev = lengths[#lengths] or 0
            local rep = 3 + bits(2)
            for i = 1, rep do lengths[#lengths + 1] = prev end
          elseif sym == 17 then
            local rep = 3 + bits(3)
            for i = 1, rep do lengths[#lengths + 1] = 0 end
          elseif sym == 18 then
            local rep = 11 + bits(7)
            for i = 1, rep do lengths[#lengths + 1] = 0 end
          else fail(39) end
          if #lengths > total then fail(40) end
        end
        local ll, dl = {}, {}
        for i = 1, hlit do ll[i] = lengths[i] or 0 end
        for i = 1, hdist do dl[i] = lengths[hlit + i] or 0 end
        lit, dist = build(ll), build(dl)
      elseif btype ~= 1 then
        fail(41)
      end
      while true do
        local sym = decode(lit)
        if sym < 256 then
          put(char(sym))
        elseif sym == 256 then
          break
        elseif sym >= 257 and sym <= 285 then
          local li = sym - 256
          local count = lenbase[li] + bits(lenextra[li])
          local di = decode(dist) + 1
          if di > 30 then fail(42) end
          copy(distbase[di] + bits(distextra[di]), count)
        else
          fail(43)
        end
      end
    end
    if final == 1 then break end
  end
  return concat(out)
end
local function chunk_sum(s)
  local first, second = 0, 0
  for i = 1, #s do
    local value = byte(s, i)
    first = first + value
    second = second + first
  end
  return (first % 65536) * 65536 + (second % 65536)
end

local function SIG_(t_)
    local x_ = t_ % 2147483647
    if x_ == 0 then x_ = 1 end
    local o_ = {}
    for _ = 1, 3 do
        x_ = (x_ * 131 + 7) % 2147483647
        local v_ = floor(x_ / 32) % 62
        if v_ < 26 then o_[#o_ + 1] = char(97 + v_)
        elseif v_ < 52 then o_[#o_ + 1] = char(65 + v_ - 26)
        else o_[#o_ + 1] = char(48 + v_ - 52) end
    end
    return concat(o_)
end

-- The Base85 stream is framed as /xy tokens. A single regular expression is
-- both the parser and the validator: any stray byte breaks the match, and the
-- last token may carry one digit. Unframed streams fall through unchanged.
local function decode_slash(stream, sg_)
    if sub(stream, 1, 4) ~= ("~" .. sub(sg_, 1, 2) .. "S") then return stream end
  local body = sub(stream, 5)
  if sub(body, 1, 1) ~= "/" then fail(44) end
  -- Each match removes the token separator, leaving the Base85 digits. The
  -- length identity rejects stray separators and malformed tails.
  local packed, tokens = gsub(body, "/([^/][^/]?)", "%1")
  if tokens < 1 or #packed + tokens ~= #body then fail(45) end
  return packed
end

local function unpack_chunked(text, sg_)
  if #text < 6 then fail(46) end
  local n = tonumber(sub(text, 5, 6), 16)
  if not n or n < 1 or n > 255 then fail(47) end
  local p = 7
  local order, seen = {}, {}
  for i = 1, n do
    local raw = sub(text, p, p + 1)
    local idx = raw and tonumber(raw, 16)
    if not idx or idx >= n or seen[idx] then fail(48) end
    seen[idx] = true
    order[i] = idx + 1
    p = p + 2
  end
  local chunks = {}
  for i = 1, n do
    local lp, sp = sub(text, p, p + 3), sub(text, p + 4, p + 11)
    p = p + 12
    local len, sum = tonumber(lp, 16), tonumber(sp, 16)
    if not len or not sum or len < 1 or p + len - 1 > #text then fail(49) end
    local part = sub(text, p, p + len - 1)
    if chunk_sum(part) ~= sum then fail(50) end
    chunks[i] = part
    p = p + len
  end
  if p - 1 ~= #text then fail(51) end
  local ordered = {}
  for i = 1, n do ordered[i] = chunks[order[i]] end
    return b85decode(decode_slash(concat(ordered), sg_))
end

local function RUN(payload, key, ENV, TOK, ...)
  if ENV == nil then ENV = E end
  key = rc4(key, "" .. (TOK or 0))
    local sg_ = SIG_(TOK or 0)
  local args = pack(...)
    local result = pack(pcall(function()
    local plain
        if sub(payload, 1, 4) == ("~" .. sub(sg_, 1, 2) .. "C") then
                local packed = rc4(unpack_chunked(payload, sg_), key)
                if sub(packed, 1, 3) == sg_ then
        plain = inflate(sub(packed, 4))
      else
        plain = lz_decompress(packed)
      end
        elseif sub(payload, 1, 4) == ("~" .. sub(sg_, 1, 2) .. "H") then
            local packed = rc4(b85decode(sub(payload, 5)), key)
                if sub(packed, 1, 3) == sg_ then
        plain = inflate(sub(packed, 4))
      else
        plain = lz_decompress(packed)
      end
    else
      plain = rc4(payload, key)
    end
            if sub(plain, 1, 4) ~= ("~" .. sg_) or #plain < 8 then fail(52) end
    local checksum = byte(plain, 5) + byte(plain, 6) * 256 + byte(plain, 7) * 65536 + byte(plain, 8) * 16777216
    local body = sub(plain, 9)
    if crc32(body) ~= checksum then fail(53) end
 local okd, protos, entry = pcall(decode, body)
 if not okd or #protos == 0 then return end
 local okr, r1, r2, r3 = pcall(run, protos, entry, ENV, unpack(args, 1, args.NN))
 if not okr then return end
 return r1, r2, r3
  end))
    if not result[1] then return end
  return unpack(result, 2, result.NN)
end


-- ChaCha20-backed string decoder.  It lives outside the custom VM so the
-- twenty rounds execute as native Lua instead of interpreted VM instructions.
-- The ciphertext cache makes repeated source strings a single table lookup.
local string_cache = {}
local vault_cache = {}
local vault_refs = {}
local U32 = 4294967296
local function read_u32(text, offset)
  return byte(text, offset) + byte(text, offset + 1) * 256
    + byte(text, offset + 2) * 65536 + byte(text, offset + 3) * 16777216
end
local function chacha_qr(a, b, c, d)
  a = (a + b) % U32
  d = bxor(d, a); d = (d * 65536 % U32 + floor(d / 65536)) % U32
  c = (c + d) % U32
  b = bxor(b, c); b = (b * 4096 % U32 + floor(b / 1048576)) % U32
  a = (a + b) % U32
  d = bxor(d, a); d = (d * 256 % U32 + floor(d / 16777216)) % U32
  c = (c + d) % U32
  b = bxor(b, c); b = (b * 128 % U32 + floor(b / 33554432)) % U32
  return a, b, c, d
end
local function chacha_block(k0, k1, k2, k3, k4, k5, k6, k7, n0, n1, n2, counter)
  local s0, s1, s2, s3 = 1634760805, 857760878, 2036477234, 1797285236
  local s4, s5, s6, s7, s8, s9, s10, s11 = k0, k1, k2, k3, k4, k5, k6, k7
  local s12, s13, s14, s15 = counter, n0, n1, n2
  local x0, x1, x2, x3 = s0, s1, s2, s3
  local x4, x5, x6, x7 = s4, s5, s6, s7
  local x8, x9, x10, x11 = s8, s9, s10, s11
  local x12, x13, x14, x15 = s12, s13, s14, s15
  for _ = 1, 10 do
    x0, x4, x8, x12 = chacha_qr(x0, x4, x8, x12)
    x1, x5, x9, x13 = chacha_qr(x1, x5, x9, x13)
    x2, x6, x10, x14 = chacha_qr(x2, x6, x10, x14)
    x3, x7, x11, x15 = chacha_qr(x3, x7, x11, x15)
    x0, x5, x10, x15 = chacha_qr(x0, x5, x10, x15)
    x1, x6, x11, x12 = chacha_qr(x1, x6, x11, x12)
    x2, x7, x8, x13 = chacha_qr(x2, x7, x8, x13)
    x3, x4, x9, x14 = chacha_qr(x3, x4, x9, x14)
  end
  return (x0 + s0) % U32, (x1 + s1) % U32, (x2 + s2) % U32, (x3 + s3) % U32,
    (x4 + s4) % U32, (x5 + s5) % U32, (x6 + s6) % U32, (x7 + s7) % U32,
    (x8 + s8) % U32, (x9 + s9) % U32, (x10 + s10) % U32, (x11 + s11) % U32,
    (x12 + s12) % U32, (x13 + s13) % U32, (x14 + s14) % U32, (x15 + s15) % U32
end
local function string_decrypt(data, nonce, key, offset, length, check)
  if typeof(data) ~= "string" or typeof(nonce) ~= "string" or typeof(key) ~= "string" then return "" end
  if typeof(offset) ~= "number" or typeof(length) ~= "number" then return "" end
  if offset < 0 or length < 0 or offset % 1 ~= 0 or length % 1 ~= 0 then return "" end
  local cached = string_cache == nil and nil or string_cache[data]
  if cached ~= nil and cached[1] == key and cached[2] == nonce then
    local plain = cached[3]
    if offset + length > #plain then return "" end
    return sub(plain, offset + 1, offset + length)
  end
  if #key ~= 32 or #nonce ~= 12 then return "" end
  local n = #data
  if n == 0 then
    if offset + length > 0 then return "" end
    if string_cache == nil then string_cache = {} end
  string_cache[data] = { key, nonce, "" }
    return ""
  end
  local k0, k1, k2, k3 = read_u32(key, 1), read_u32(key, 5), read_u32(key, 9), read_u32(key, 13)
  local k4, k5, k6, k7 = read_u32(key, 17), read_u32(key, 21), read_u32(key, 25), read_u32(key, 29)
  local n0, n1, n2 = read_u32(nonce, 1), read_u32(nonce, 5), read_u32(nonce, 9)
  local out = {}
  local pos, counter = 1, 1
  while pos <= n and counter <= 4294967295 do
    local a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15 =
      chacha_block(k0, k1, k2, k3, k4, k5, k6, k7, n0, n1, n2, counter)
    local word = a0
    for _ = 1, 4 do
      if pos > n then break end
      out[pos] = char(bxor(byte(data, pos), word % 256))
      word = floor(word / 256)
      pos = pos + 1
    end
    word = a1
    for _ = 1, 4 do
      if pos > n then break end
      out[pos] = char(bxor(byte(data, pos), word % 256))
      word = floor(word / 256)
      pos = pos + 1
    end
    word = a2
    for _ = 1, 4 do
      if pos > n then break end
      out[pos] = char(bxor(byte(data, pos), word % 256))
      word = floor(word / 256)
      pos = pos + 1
    end
    word = a3
    for _ = 1, 4 do
      if pos > n then break end
      out[pos] = char(bxor(byte(data, pos), word % 256))
      word = floor(word / 256)
      pos = pos + 1
    end
    word = a4
    for _ = 1, 4 do
      if pos > n then break end
      out[pos] = char(bxor(byte(data, pos), word % 256))
      word = floor(word / 256)
      pos = pos + 1
    end
    word = a5
    for _ = 1, 4 do
      if pos > n then break end
      out[pos] = char(bxor(byte(data, pos), word % 256))
      word = floor(word / 256)
      pos = pos + 1
    end
    word = a6
    for _ = 1, 4 do
      if pos > n then break end
      out[pos] = char(bxor(byte(data, pos), word % 256))
      word = floor(word / 256)
      pos = pos + 1
    end
    word = a7
    for _ = 1, 4 do
      if pos > n then break end
      out[pos] = char(bxor(byte(data, pos), word % 256))
      word = floor(word / 256)
      pos = pos + 1
    end
    word = a8
    for _ = 1, 4 do
      if pos > n then break end
      out[pos] = char(bxor(byte(data, pos), word % 256))
      word = floor(word / 256)
      pos = pos + 1
    end
    word = a9
    for _ = 1, 4 do
      if pos > n then break end
      out[pos] = char(bxor(byte(data, pos), word % 256))
      word = floor(word / 256)
      pos = pos + 1
    end
    word = a10
    for _ = 1, 4 do
      if pos > n then break end
      out[pos] = char(bxor(byte(data, pos), word % 256))
      word = floor(word / 256)
      pos = pos + 1
    end
    word = a11
    for _ = 1, 4 do
      if pos > n then break end
      out[pos] = char(bxor(byte(data, pos), word % 256))
      word = floor(word / 256)
      pos = pos + 1
    end
    word = a12
    for _ = 1, 4 do
      if pos > n then break end
      out[pos] = char(bxor(byte(data, pos), word % 256))
      word = floor(word / 256)
      pos = pos + 1
    end
    word = a13
    for _ = 1, 4 do
      if pos > n then break end
      out[pos] = char(bxor(byte(data, pos), word % 256))
      word = floor(word / 256)
      pos = pos + 1
    end
    word = a14
    for _ = 1, 4 do
      if pos > n then break end
      out[pos] = char(bxor(byte(data, pos), word % 256))
      word = floor(word / 256)
      pos = pos + 1
    end
    word = a15
    for _ = 1, 4 do
      if pos > n then break end
      out[pos] = char(bxor(byte(data, pos), word % 256))
      word = floor(word / 256)
      pos = pos + 1
    end
    counter = counter + 1
  end
  local result = concat(out)
 if check ~= nil and check ~= crc32(result) then return "" end
  if #result <= 4096 then
    if string_cache == nil then string_cache = {} end
    string_cache[data] = { key, nonce, result }
  end
  if offset + length > #result then return "" end
  return sub(result, offset + 1, offset + length)
end
-- Multi-pool vault.  The generated wrapper passes fragmented ciphertexts,
-- XOR key shares, nonces, global bases, and fragment orders.  This function
-- reconstructs each pool once, then delegates slice reads to string_decrypt.
local function string_vault(pools, shares, nonces, bases, order, checks, digests, offset, length)
  if typeof(pools) ~= "table" or typeof(shares) ~= "table" then return "" end
  if typeof(nonces) ~= "table" or typeof(bases) ~= "table" or typeof(order) ~= "table" then return "" end
 if typeof(checks) ~= "table" or typeof(digests) ~= "table" then return "" end
  if typeof(offset) ~= "number" or typeof(length) ~= "number" then return "" end
  if offset < 0 or length < 0 or offset % 1 ~= 0 or length % 1 ~= 0 then return "" end
  local cache = vault_cache[pools]
 local refs = vault_refs[pools] or 0
 vault_refs[pools] = refs + 1
  if not cache then
    local keys, data = {}, {}
    for i = 1, #pools do
      local key_parts = shares[i]
      if typeof(key_parts) == "table" and #key_parts == 4 then
        local chars = {}
        for j = 1, 32 do
          chars[j] = char(bxor(bxor(bxor(byte(key_parts[1], j), byte(key_parts[2], j)),
            byte(key_parts[3], j)), byte(key_parts[4], j)))
        end
        keys[i] = concat(chars)
      else
        keys[i] = ""
      end
      local fragments, indices = pools[i], order[i]
      local parts = {}
      if typeof(fragments) == "table" and typeof(indices) == "table" then
        for j = 1, #indices do parts[j] = fragments[indices[j]] end
      end
      data[i] = concat(parts)
    end
 local intact = {}
 for i = 1, #data do
 intact[i] = keys[i] ~= nil and #keys[i] == 32 and crc32(data[i]) == digests[i]
 end
 cache = { keys, data, intact }
    vault_cache[pools] = cache
    -- Drop the fragmented ciphertexts and key shares once the pool cache is built.
    for i = 1, #pools do
     local kp, fr = shares[i], pools[i]
     if typeof(kp) == "table" then for j = 1, #kp do kp[j] = nil end end
     if typeof(fr) == "table" then for j = 1, #fr do fr[j] = nil end end
     shares[i], pools[i] = nil, nil
    end
  end
  local index = 1
  while index < #bases and offset >= bases[index + 1] do index = index + 1 end
 if not cache[3][index] then return "" end
  return string_decrypt(cache[2][index], nonces[index], cache[1][index], offset - bases[index], length, checks[index])
end


return RUN, string_vault

