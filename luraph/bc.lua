-- Luau v14 binary bytecode parser (port of bc.py).

local M = {}

local Reader = {}
Reader.__index = Reader

local function new_reader(d)
  return setmetatable({ d = d, o = 1 }, Reader)
end

function Reader:u8()
  local v = self.d:byte(self.o)
  self.o = self.o + 1
  return v
end

function Reader:i8()
  local v = string.unpack("<i1", self.d, self.o)
  self.o = self.o + 1
  return v
end

function Reader:u32()
  local v = string.unpack("<I4", self.d, self.o)
  self.o = self.o + 4
  return v
end

function Reader:i32()
  local v = string.unpack("<i4", self.d, self.o)
  self.o = self.o + 4
  return v
end

function Reader:f32()
  local v = string.unpack("<f", self.d, self.o)
  self.o = self.o + 4
  return v
end

function Reader:f64()
  local v = string.unpack("<d", self.d, self.o)
  self.o = self.o + 8
  return v
end

function Reader:varint()
  local v, s = 0, 0
  while true do
    local b = self:u8()
    v = v | ((b & 0x7f) << s)
    if (b & 0x80) == 0 then break end
    s = s + 7
  end
  return v
end

function Reader:bytes(n)
  local b = self.d:sub(self.o, self.o + n - 1)
  self.o = self.o + n
  return b
end

M.OPS = {
  'NOP','BREAK','LOADNIL','LOADB','LOADN','LOADK','MOVE','GETGLOBAL','SETGLOBAL','GETUPVAL','SETUPVAL',
  'CLOSEUPVALS','GETIMPORT','GETTABLE','SETTABLE','GETTABLEKS','SETTABLEKS','GETTABLEN','SETTABLEN',
  'NEWCLOSURE','NAMECALL','CALL','RETURN','JUMP','JUMPBACK','JUMPIF','JUMPIFNOT','JUMPIFEQ','JUMPIFLE',
  'JUMPIFLT','JUMPIFNOTEQ','JUMPIFNOTLE','JUMPIFNOTLT','ADD','SUB','MUL','DIV','MOD','POW','ADDK',
  'SUBK','MULK','DIVK','MODK','POWK','AND','OR','ANDK','ORK','CONCAT','NOT','MINUS','LENGTH','NEWTABLE',
  'DUPTABLE','SETLIST','FORNPREP','FORNLOOP','FORGLOOP','FORGPREP_INEXT','FASTCALL3','FORGPREP_NEXT',
  'NATIVECALL','GETVARARGS','DUPCLOSURE','PREPVARARGS','LOADKX','JUMPX','FASTCALL','COVERAGE','CAPTURE',
  'SUBRK','DIVRK','FASTCALL1','FASTCALL2','FASTCALL2K','FORGPREP','JUMPXEQKNIL','JUMPXEQKB','JUMPXEQKN',
  'JUMPXEQKS','IDIV','IDIVK','GETUDATAKS','SETUDATAKS','NAMECALLUDATA','NEWCLASSMEMBER','CALLFB','CMPPROTO',
  'FASTPCALL','NEWCLASS','CONSTRUCT','FINCONSTRUCT','GETPRIVATEFIELD','SETPRIVATEFIELD',
}

M.OPID = {}
for i, nm in ipairs(M.OPS) do M.OPID[nm] = i - 1 end

M.AUX_OPS = {}
for _, op in ipairs({7,8,12,15,16,20,27,28,29,30,31,32,53,55,58,60,66,74,75,77,78,79,80,83,84,85,86,87,88,90,91,93,94}) do
  M.AUX_OPS[op] = true
end

local function parse_const(r, strings)
  local tag = r:u8()
  if tag == 0 then return { kind = 'nil' } end
  if tag == 1 then return { kind = 'bool', value = r:u8() ~= 0 } end
  if tag == 2 then return { kind = 'num', value = r:f64() } end
  if tag == 3 then return { kind = 'str', value = strings[r:varint()] } end
  if tag == 4 then return { kind = 'import', value = r:i32() } end
  if tag == 5 then
    local n = r:varint(); local keys = {}
    for i = 1, n do keys[i] = r:varint() end
    return { kind = 'table', value = keys }
  end
  if tag == 6 then return { kind = 'closure', value = r:varint() } end
  if tag == 7 then
    local v = {}
    for i = 1, 4 do v[i] = r:f32() end
    return { kind = 'vec', value = v }
  end
  if tag == 8 then
    local n = r:varint(); local ents = {}
    for i = 1, n do
      local k = r:varint(); local v = r:i32()
      ents[i] = { k, v }
    end
    return { kind = 'tablec', value = ents }
  end
  if tag == 9 then return { kind = 'int', value = r:i32() } end
  if tag == 10 then
    local classname = r:varint(); local npi = r:u8(); local nps = r:u8()
    local npn = r:varint(); local nmn = r:varint()
    local props, meths = {}, {}
    for i = 1, npn do props[i] = r:varint() end
    for i = 1, nmn do meths[i] = r:varint() end
    return { kind = 'class', value = { classname, npi, nps, props, meths } }
  end
  if tag == 11 then
    local v = {}
    for i = 1, 4 do v[i] = r:f64() end
    return { kind = 'vecd', value = v }
  end
  error('unknown const tag ' .. tag)
end

local function parse_func(idx, blob, strings)
  local r = new_reader(blob)
  local f = {
    idx = idx, insns = {}, consts = {}, children = {},
    maxstack = 0, numparams = 0, numup = 0, isvararg = 0, flags = 0,
    main = false, captures = {},
  }
  f.maxstack = r:u8(); f.numparams = r:u8(); f.numup = r:u8(); f.isvararg = r:u8(); f.flags = r:u8()
  local tlen = r:varint(); r:bytes(tlen)
  local n = r:varint()
  local words = {}
  for i = 1, n do words[i] = r:u32() end
  local nc = r:varint()
  for i = 1, nc do f.consts[i] = parse_const(r, strings) end
  local nch = r:varint()
  for i = 1, nch do f.children[i] = r:varint() end
  f.linedefined = r:varint(); f.debugname = r:varint()
  local haslines = r:u8()
  if haslines ~= 0 then
    local logspan = r:u8()
    r:bytes(n)
    local nbase = 0
    if n > 0 then nbase = ((n - 1) >> logspan) + 1 end
    for _ = 1, nbase do r:i32() end
  end
  local hasdebug = r:u8()
  if hasdebug ~= 0 then
    local nl = r:varint()
    for _ = 1, nl do r:varint(); r:varint(); r:varint(); r:u8() end
    local nu = r:varint()
    for _ = 1, nu do r:varint() end
  end
  local nfb = r:varint()
  for _ = 1, nfb do
    local kind = r:u8()
    if kind == 0 or kind == 1 then r:varint()
    else error('feedback kind ' .. kind) end
  end
  if (f.flags & 8) ~= 0 then r:varint() end
  if r.o ~= #blob + 1 then
    error(string.format('func %d: trailing bytes %d != %d', idx, r.o - 1, #blob))
  end
  local i = 1
  while i <= n do
    local word = words[i]
    local sw = word
    if word >= 0x80000000 then sw = word - 0x100000000 end
    local ins = {
      idx = i - 1,
      op = word & 0xff,
      A = (word >> 8) & 0xff,
      B = (word >> 16) & 0xff,
      C = (word >> 24) & 0xff,
      D = sw // 65536,
      E = sw // 256,
      aux = nil,
    }
    f.insns[#f.insns + 1] = ins
    if M.AUX_OPS[ins.op] then
      if i + 1 > n then error('missing aux word') end
      ins.aux = words[i + 1]
      i = i + 2
    else
      i = i + 1
    end
  end
  return f
end

function M.parse(data)
  local r = new_reader(data)
  r:u8(); r:u8()                       -- version, types version
  local nstr = r:varint()
  local strings = { [0] = '' }
  for i = 1, nstr do
    local ln = r:varint()
    strings[i] = r:bytes(ln)
  end
  while true do
    local b = r:u8()
    if b == 0 then break end
    r:varint()
  end
  local nfunc = r:varint()
  local funcs = {}
  for fi = 0, nfunc - 1 do
    local sz = r:varint()
    local blob = r:bytes(sz)
    funcs[fi + 1] = parse_func(fi, blob, strings)
  end
  local main = r:varint()
  funcs[main + 1].main = true
  return funcs, main
end

return M
