-- Builds the Luraph v14.7 section-2 payload.  Format assets (section-1 +
-- preamble, the 21 base constants, template proto header) are taken from the
-- canonical sample; everything after them is generated.

local M = {}

-- 256-byte string keystream for header 0xB1 0x09 (stream offset 0).
local KS = {
  0xdd,0x58,0xf3,0x1e,0xc1,0x7c,0xb7,0xe2,0x45,0x80,0xfb,0xc6,0x49,0xa4,0xbf,0xaa,
  0xcd,0xc8,0xe3,0x8e,0x31,0xec,0xa7,0x52,0xb5,0x70,0xeb,0xb6,0xb9,0x14,0xaf,0x1a,
  0x3d,0xb8,0xd3,0x7e,0x21,0x5c,0x97,0xc2,0xa5,0xe0,0xdb,0x26,0xa9,0x84,0x9f,0x8a,
  0x2d,0x28,0xc3,0xee,0x11,0xcc,0x87,0xb2,0x95,0x50,0xcb,0x96,0x99,0x74,0x8f,0x7a,
  0x1d,0x98,0x33,0x5e,0x01,0xbc,0xf7,0x22,0x85,0xc0,0x3b,0x06,0x89,0xe4,0xff,0xea,
  0x0d,0x08,0x23,0xce,0x71,0x2c,0xe7,0x92,0xf5,0xb0,0x2b,0xf6,0xf9,0x54,0xef,0x5a,
  0x7d,0xf8,0x13,0xbe,0x61,0x9c,0xd7,0x02,0xe5,0x20,0x1b,0x66,0xe9,0xc4,0xdf,0xca,
  0x6d,0x68,0x03,0x2e,0x51,0x0c,0xc7,0xf2,0xd5,0x90,0x0b,0xd6,0xd9,0xb4,0xcf,0xba,
  0x5d,0xd8,0x73,0x9e,0x41,0xfc,0x37,0x62,0xc5,0x00,0x7b,0x46,0xc9,0x24,0x3f,0x2a,
  0x4d,0x48,0x63,0x0e,0xb1,0x6c,0x27,0xd2,0x35,0xf0,0x6b,0x36,0x39,0x94,0x2f,0x9a,
  0xbd,0x38,0x53,0xfe,0xa1,0xdc,0x17,0x42,0x25,0x60,0x5b,0xa6,0x29,0x04,0x1f,0x0a,
  0xad,0xa8,0x43,0x6e,0x91,0x4c,0x07,0x32,0x15,0xd0,0x4b,0x16,0x19,0xf4,0x0f,0xfa,
  0x9d,0x18,0xb3,0xde,0x81,0x3c,0x77,0xa2,0x05,0x40,0xbb,0x86,0x09,0x64,0x7f,0x6a,
  0x8d,0x88,0xa3,0x4e,0xf1,0xac,0x67,0x12,0x75,0x30,0xab,0x76,0x79,0xd4,0x6f,0xda,
  0xfd,0x78,0x93,0x3e,0xe1,0x1c,0x57,0x82,0x65,0xa0,0x9b,0xe6,0x69,0x44,0x5f,0x4a,
  0xed,0xe8,0x83,0xae,0xd1,0x8c,0x47,0x72,0x55,0x10,0x8b,0x56,0x59,0x34,0x4f,0x3a,
}

local function rd(path)
  local f = assert(io.open(path, "rb"))
  local d = f:read("*a")
  f:close()
  return d
end

function M.uleb(v)
  local out = {}
  while true do
    local b = v & 0x7f
    v = v >> 7
    if v ~= 0 then
      out[#out + 1] = string.char(b | 0x80)
    else
      out[#out + 1] = string.char(b)
      break
    end
  end
  return table.concat(out)
end

local function u32(v) return string.pack("<I4", v) end

local function c_num(v)
  if math.type(v) == "float" and v == math.floor(v) then
    local iv = math.tointeger(v)
    if iv ~= nil then v = iv end
  end
  if math.type(v) ~= "integer" then
    error("c_num needs an integer (got " .. tostring(v) .. ")")
  end
  if v == math.mininteger then error("c_num cannot negate mininteger") end
  local stored = -v
  if stored >= -2147483648 and stored <= 2147483647 then
    return "\101" .. string.pack("<i4", stored)
  end
  return "\223" .. string.pack("<i8", stored)
end

local function c_str(s)
  local parts = { "\177\9" }
  for i = 1, #s do
    parts[#parts + 1] = string.char(s:byte(i) ~ KS[(i - 1) % 256 + 1])
  end
  local blob = table.concat(parts)
  return "\180" .. M.uleb(#blob) .. blob
end


-- ------------------------------------------------------------------ uleb io
local function uleb_read(data, pos)
  local v, shift = 0, 0
  while true do
    local b = data:byte(pos)
    assert(b, "uleb: truncated")
    pos = pos + 1
    v = v + ((b & 0x7f) << shift)
    if b < 0x80 then return v, pos end
    shift = shift + 7
  end
end

local function u32_read(data, pos)
  local a, b, c, d = data:byte(pos, pos + 3)
  return a + b * 256 + c * 65536 + d * 16777216, pos + 4
end

local CANON_MAGIC = { const = 51309, proto = 1746, instr = 7821 }

-- Rewrite every encoded section/proto/instruction count in the canonical
-- section-1 prefix (plus its trailing preamble) to use a per-build magic set.
-- Everything else is copied verbatim; with the canonical magic the function
-- is the identity.
local function rewrite_prefix(data, old, new)
  old = old or CANON_MAGIC
  new = new or CANON_MAGIC
  if old.const == new.const and old.proto == new.proto and old.instr == new.instr then
    return data
  end

  local pos = 1
  local const_minus; const_minus, pos = uleb_read(data, pos)
  local nconst = const_minus - old.const
  assert(nconst >= 0, "rewrite_prefix: bad const count")
  local flag = data:sub(pos, pos); pos = pos + 1
  local cstart = pos
  for _ = 1, nconst do
    local tag = data:byte(pos); pos = pos + 1
    if tag == 0xA1 or tag == 0x8C then
      pos = pos + 1
    elseif tag == 0x7B or tag == 0x9E then
      pos = pos + 2
    elseif tag == 0xB4 then
      local n; n, pos = uleb_read(data, pos); pos = pos + n
    elseif tag == 0x80 or tag == 0x65 or tag == 0xB2 then
      pos = pos + 4
    elseif tag == 0xDF then
      pos = pos + 8
    elseif tag == 0x57 or tag == 0xCA then
      -- no payload
    else
      error(string.format("rewrite_prefix: unknown const tag %#x at %d", tag, pos - 1))
    end
  end
  local const_raw = data:sub(cstart, pos - 1)

  local proto_minus; proto_minus, pos = uleb_read(data, pos)
  local nproto = proto_minus - old.proto
  assert(nproto >= 0, "rewrite_prefix: bad proto count")
  local proto_parts = {}
  for pi = 1, nproto do
    local pstart = pos
    local nup; nup, pos = uleb_read(data, pos)
    for _ = 1, nup do local _; _, pos = uleb_read(data, pos) end
    local _; _, pos = uleb_read(data, pos) -- regs
    _, pos = uleb_read(data, pos)          -- f3
    local nopt; nopt, pos = u32_read(data, pos)
    for _ = 1, nopt do
      local k; k, pos = u32_read(data, pos)
      if k & 1 ~= 0 then
        local _; _, pos = u32_read(data, pos)
        _, pos = u32_read(data, pos)
      end
    end
    local header = data:sub(pstart, pos - 1)
    local instr_minus; instr_minus, pos = uleb_read(data, pos)
    local ninstr = instr_minus - old.instr
    assert(ninstr >= 0, "rewrite_prefix: bad instr count")
    local istart = pos
    for _ = 1, ninstr do
      for _ = 1, 4 do local _; _, pos = uleb_read(data, pos) end
    end
    local instr_raw = data:sub(istart, pos - 1)
    proto_parts[pi] = header .. M.uleb(ninstr + new.instr) .. instr_raw
  end
  local main_start = pos
  local _; _, pos = uleb_read(data, pos)
  local main_raw = data:sub(main_start, pos - 1)
  local tail = data:sub(pos)

  local out = {
    M.uleb(nconst + new.const),
    flag,
    const_raw,
    M.uleb(nproto + new.proto),
    table.concat(proto_parts),
    main_raw,
    tail,
  }
  return table.concat(out)
end

M.rewrite_prefix = rewrite_prefix

local Builder = {}
Builder.__index = Builder

function Builder.new(asset_dir, magic)
  local meta = assert(loadfile(asset_dir .. "/meta.lua"))()
  local self = setmetatable({}, Builder)
  self.meta = meta
  self.magic = magic or { const = 51309, proto = 1746, instr = 7821 }
  self.prefix = rewrite_prefix(rd(asset_dir .. "/s2_prefix.bin"), CANON_MAGIC, self.magic)
  self.flag = rd(asset_dir .. "/s2_flag.bin"):byte(1)
  self.base_consts = rd(asset_dir .. "/s2_consts.bin")
  self.base_count = meta.base_const_count
  self.extra = {}
  self.keys = {}
  self.instrs = {}
  self.regs = 23
  self.protos = {}
  return self
end

function M.reg(r) return (r << 3) | 5 end
function M.const(i) return (i << 3) | 0 end

function Builder:k_str(s)
  local key = "s\0" .. s
  local w = self.keys[key]
  if w then return w end
  local idx = self.base_count + #self.extra
  w = (idx + 1) << 3
  self.keys[key] = w
  self.extra[#self.extra + 1] = c_str(s)
  return w
end

function Builder:k_num(v)
  if math.type(v) == "float" and v == math.floor(v) then
    local iv = math.tointeger(v)
    if iv ~= nil then v = iv end
  end
  local key = "n\0" .. tostring(v)
  local w = self.keys[key]
  if w then return w end
  local idx = self.base_count + #self.extra
  w = (idx + 1) << 3
  self.keys[key] = w
  self.extra[#self.extra + 1] = c_num(v)
  return w
end

function Builder:pc() return #self.instrs + 1 end

function Builder:emit(op, w1, w2, w4)
  w1 = w1 or 5; w2 = w2 or 5; w4 = w4 or 5
  self.instrs[#self.instrs + 1] = { w1, w2, op, w4 }
  return #self.instrs
end

function Builder:add_proto(instrs, ups, regs)
  self.protos[#self.protos + 1] = { instrs = instrs, ups = ups or {}, regs = regs }
  return #self.protos
end

function Builder:proto(idx)
  return ((idx + 1) << 3) | 2
end

local function write_proto(b, instrs, ups, regs, with_opt)
  local out = { M.uleb(#ups) }
  for _, u in ipairs(ups) do out[#out + 1] = M.uleb(u) end
  out[#out + 1] = M.uleb(regs)
  out[#out + 1] = M.uleb(b.meta.f3 or 0)         -- field3
  if with_opt then
    out[#out + 1] = u32(b.meta.opt_count)
    for _, w in ipairs(b.meta.opt_raw) do out[#out + 1] = u32(w) end
  else
    out[#out + 1] = u32(0)
  end
  out[#out + 1] = M.uleb(#instrs + b.magic.instr)
  for _, ins in ipairs(instrs) do
    out[#out + 1] = M.uleb(ins[1]) .. M.uleb(ins[2]) .. M.uleb(ins[3]) .. M.uleb(ins[4])
  end
  return table.concat(out)
end

function Builder:bytes()
  local out = { M.uleb(self.base_count + #self.extra + self.magic.const) }
  out[#out + 1] = string.char(self.flag)
  out[#out + 1] = self.base_consts
  for _, e in ipairs(self.extra) do out[#out + 1] = e end
  out[#out + 1] = M.uleb(1 + #self.protos + self.magic.proto)
  out[#out + 1] = write_proto(self, self.instrs, {}, self.regs, #self.protos == 0)
  for _, p in ipairs(self.protos) do
    out[#out + 1] = write_proto(self, p.instrs, p.ups, p.regs, false)
  end
  out[#out + 1] = M.uleb(self.meta.main)
  return self.prefix .. table.concat(out)
end

M.Builder = Builder
return M
