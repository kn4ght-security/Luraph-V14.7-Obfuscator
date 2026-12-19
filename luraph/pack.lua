-- Lua port of the verified Luraph v14.7 pack pipeline:
--   lzenc (12-state range coder, literals + new matches) -> base85 -> blob body.
-- Output is byte-identical to the Python pipeline (lzenc.py + pack.py).

local M = {}

local M32 = 0xFFFFFFFF

local function bitlen(x)
  local n = 0
  while x > 0 do x = x >> 1; n = n + 1 end
  return n
end

local function mk1(n)
  local t = {}
  for i = 0, n - 1 do t[i] = 1024 end
  return t
end

local function mk2(rows, cols)
  local t = {}
  for i = 0, rows - 1 do
    local r = {}
    for j = 0, cols - 1 do r[j] = 1024 end
    t[i] = r
  end
  return t
end

-- ---------------------------------------------------------------- range coder
local Enc = {}
Enc.__index = Enc

function Enc.new()
  return setmetatable({low = 0, range = M32, cache = 0, cache_size = 1, buf = {}}, Enc)
end

function Enc:shift_low()
  if self.low < 0xFF000000 or self.low > M32 then
    local temp = self.cache
    local carry = (self.low >> 32) & 0xFF
    while true do
      self.buf[#self.buf + 1] = (temp + carry) & 0xFF
      temp = 0xFF
      self.cache_size = self.cache_size - 1
      if self.cache_size == 0 then break end
    end
    self.cache = (self.low >> 24) & 0xFF
  end
  self.cache_size = self.cache_size + 1
  self.low = (self.low << 8) & M32
end

function Enc:bit(probs, idx, b)
  local p = self.range >> 11
  local o = probs[idx]
  local H = p * o
  if b == 0 then
    self.range = H
    o = o + ((2048 - o) >> 5)
  else
    self.low = self.low + H
    self.range = self.range - H
    o = o - (o >> 5)
  end
  probs[idx] = o
  if self.range <= 0x00FFFFFF then
    self.range = (self.range << 8) & M32
    self:shift_low()
  end
end

function Enc:direct(value, nbits)
  for i = nbits - 1, 0, -1 do
    self.range = self.range >> 1
    if ((value >> i) & 1) == 1 then
      self.low = self.low + self.range
    end
    if self.range <= 0x00FFFFFF then
      self.range = (self.range << 8) & M32
      self:shift_low()
    end
  end
end

function Enc:flush()
  for _ = 1, 5 do self:shift_low() end
end

-- ---------------------------------------------------------------- LZ encoder
local Gt = {[0] = 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 4, 5}

local LzEnc = {}
LzEnc.__index = LzEnc

function LzEnc.new()
  local self = setmetatable({}, LzEnc)
  self.rc = Enc.new()
  self.out = {0}                      -- index 1 is Python out[0] sentinel
  self.state = 0
  self.N = 0; self.z = 0; self.M = 0; self.O = 0
  self.lit = mk2(8, 0x300)
  self.n = mk2(12, 1)
  self.w = mk1(12)
  self.i = mk1(12)
  self.k = mk1(12)
  self.e = mk1(12)
  self.d = mk2(12, 1)
  self.J = mk2(4, 64)
  self.s = mk1(115)
  self.l = mk1(16)
  self.g = {[1] = {[0] = 1024}, [2] = {[0] = 1024}, [3] = {[0] = mk1(8)}, [4] = {[0] = mk1(8)}, [5] = mk1(256)}
  return self
end

function LzEnc:enc_literal(val)
  self.rc:bit(self.n[self.state], 0, 0)
  local prev = self.out[#self.out]
  local row = self.lit[prev >> 5]
  if self.state < 7 then
    local p = 1
    for o = 7, 0, -1 do
      local b = (val >> o) & 1
      self.rc:bit(row, p, b)
      p = p * 2 + b
    end
  else
    local mb = self.out[#self.out - self.N]
    local p = 1
    for o = 7, 0, -1 do
      local R = (mb >> o) & 1
      local b = (val >> o) & 1
      self.rc:bit(row, p + R * 256 + 256, b)
      p = p * 2 + b
      if R ~= b then
        for oo = o - 1, 0, -1 do
          b = (val >> oo) & 1
          self.rc:bit(row, p, b)
          p = p * 2 + b
        end
        break
      end
    end
  end
  self.out[#self.out + 1] = val
  self.state = Gt[self.state]
end

function LzEnc:enc_len(rc, v)
  if v < 8 then
    self.rc:bit(rc[1], 0, 0)
    local Z = 1
    for i = 2, 0, -1 do
      local b = (v >> i) & 1
      self.rc:bit(rc[3][0], Z, b)
      Z = Z * 2 + b
    end
  elseif v < 16 then
    self.rc:bit(rc[1], 0, 1)
    self.rc:bit(rc[2], 0, 0)
    local Z = 1
    for i = 2, 0, -1 do
      local b = ((v - 8) >> i) & 1
      self.rc:bit(rc[4][0], Z, b)
      Z = Z * 2 + b
    end
  else
    self.rc:bit(rc[1], 0, 1)
    self.rc:bit(rc[2], 0, 1)
    local Z = 1
    for i = 7, 0, -1 do
      local b = ((v - 16) >> i) & 1
      self.rc:bit(rc[5], Z, b)
      Z = Z * 2 + b
    end
  end
end

function LzEnc:enc_rtree(t, P, probs, value)
  local o = 1
  for R = 0, t - 1 do
    local b = (value >> R) & 1
    self.rc:bit(probs, P + o, b)
    o = o * 2 + b
  end
end

function LzEnc:enc_slot(dist, row)
  local slot
  if dist < 4 then
    slot = dist
  else
    local msb = bitlen(dist) - 1
    slot = 2 * msb + ((dist >> (msb - 1)) & 1)
  end
  local Z = 1
  for i = 5, 0, -1 do
    local b = (slot >> i) & 1
    self.rc:bit(self.J[row], Z, b)
    Z = Z * 2 + b
  end
  if dist >= 4 then
    local msb = bitlen(dist) - 1
    local base = (2 + (slot & 1)) << (msb - 1)
    local footer = dist - base
    if slot < 14 then
      self:enc_rtree(msb - 1, base - slot, self.s, footer)
    else
      self.rc:direct(footer >> 4, msb - 5)
      self:enc_rtree(4, 0, self.l, footer & 15)
    end
  end
end

function LzEnc:enc_match(dist, length)
  local V = self.state
  self.rc:bit(self.n[V], 0, 1)
  self.rc:bit(self.w, V, 0)
  self.O = self.M; self.M = self.z; self.z = self.N
  self:enc_len(self.g, length - 2)
  local row = length - 2
  if row > 3 then row = 3 end
  self:enc_slot(dist - 1, row)
  self.N = dist - 1
  self.state = (V < 7) and 7 or 10
  local endpoint = (#self.out - 1) + length
  while #self.out - 1 < endpoint do
    local src = #self.out - dist + 1
    self.out[#self.out + 1] = self.out[src]
  end
end

function LzEnc:end_marker()
  local V = self.state
  self.rc:bit(self.n[V], 0, 1)
  self.rc:bit(self.w, V, 0)
  self.O = self.M; self.M = self.z; self.z = self.N
  self:enc_len(self.g, 0)
  self:enc_slot(0xFFFFFFFF, 0)
  self.rc:flush()
end

function LzEnc:result()
  local buf = self.rc.buf
  local parts = {}
  local n = #buf
  local i = 1
  while i <= n do
    local j = math.min(i + 2047, n)
    parts[#parts + 1] = string.char(table.unpack(buf, i, j))
    i = j + 1
  end
  return table.concat(parts)
end

function M.lz_encode(data)
  local enc = LzEnc.new()
  local n = #data
  local head = {}
  local prev = {}
  local MAXLEN = 273
  local i = 0
  while i < n do
    local best_len, best_dist = 0, 0
    if i + 2 < n then
      local key = data:sub(i + 1, i + 3)
      local cand = head[key]
      if cand == nil then cand = -1 end
      local chain = 0
      while cand >= 0 and chain < 48 do
        if data:sub(cand + 1, cand + 3) == key then
          local maxl = math.min(MAXLEN, n - i)
          local l = 3
          while l < maxl and data:byte(cand + l + 1) == data:byte(i + l + 1) do
            l = l + 1
          end
          if l > best_len then
            best_len = l
            best_dist = i - cand
            if l == MAXLEN then break end
          end
        end
        cand = prev[cand + 1]
        if cand == nil then cand = -1 end
        chain = chain + 1
      end
      prev[i + 1] = head[key] or -1
      head[key] = i
    end
    if best_len >= 3 and best_dist >= 1 then
      enc:enc_match(best_dist, best_len)
      local stop = math.min(i + best_len, n - 2) - 1
      for j = i + 1, stop do
        local key = data:sub(j + 1, j + 3)
        prev[j + 1] = head[key] or -1
        head[key] = j
      end
      i = i + best_len
    else
      enc:enc_literal(data:byte(i + 1))
      i = i + 1
    end
  end
  enc:end_marker()
  return enc:result()
end

-- ---------------------------------------------------------------- base85
function M.a85_encode(data)
  local pad = (4 - #data % 4) % 4
  if pad > 0 then data = data .. string.rep("\0", pad) end
  local out = {}
  for i = 1, #data, 4 do
    local v = string.unpack("<I4", data, i)
    local g = {}
    for j = 1, 5 do
      g[j] = string.char(33 + v % 85)
      v = v // 85
    end
    out[#out + 1] = g[5] .. g[4] .. g[3] .. g[2] .. g[1]
  end
  return table.concat(out)
end

function M.make_blob(data)
  -- Encode once. The artifact assembler chooses a long-bracket level that
  -- cannot collide with the text; appending padding could never remove a
  -- mid-string "]=]" anyway (it would only change the final group).
  return "LPH>" .. M.a85_encode(M.lz_encode(data))
end

return M
