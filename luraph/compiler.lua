-- Luau -O0 binary bytecode -> flat Luraph v14.7 container.
-- Lua port of the verified compiler.py (byte-identical output).
--
-- Register mapping:  Luau R(n) -> VM X[n+1]
-- Every function proto begins with op91 (copy numparams varargs into registers).

local bc = require("bc")

local M = {}

local function file_readable(p)
  local f = io.open(p, "rb")
  if f then f:close(); return true end
  return false
end

local LUAU_COMPILE = os.getenv("LUAU_COMPILE")
if not LUAU_COMPILE then
  local bundled = "/tmp/opencode/luau/build/luau-compile"
  LUAU_COMPILE = file_readable(bundled) and bundled or "luau-compile"
end

local max, floor = math.max, math.floor

-- ---------------------------------------------------------------- utilities
local function X(r)
  -- Luau register index -> VM operand word.
  return ((r + 1) << 3) | 5
end

local function lit(n)
  -- Literal small number operand. Must be a register-kind word: constant-kind
  -- words are one-shot lazy constant handles consumed by the VM.
  return (n << 3) | 5
end

local OPID = bc.OPID

-- ---------------------------------------------------------------- emitter
local Emitter = {}
Emitter.__index = Emitter

function Emitter.new(builder, func, funcs, pmap, urepr)
  local self = setmetatable({}, Emitter)
  self.b = builder
  self.f = func
  self.funcs = funcs
  self.pmap = pmap
  self.urepr = urepr or {}
  self.ins = {}
  self.labels = {}
  self.word_patches = {}
  self.vmfix = {}
  self.vmlabels = {}
  self.nexttmp = max(func.maxstack + 1, 24)
  self.scratch_used = 0
  self._label_seq = 0
  self.total_words = 0
  for _, i in ipairs(func.insns) do
    local last = i.idx + ((i.aux ~= nil) and 2 or 1)
    if last > self.total_words then self.total_words = last end
  end
  return self
end

function Emitter:ulabel(name)
  self._label_seq = self._label_seq + 1
  return name .. "_" .. self._label_seq
end

-- -- emission ---------------------------------------------------------------
function Emitter:pc()
  return #self.ins + 1
end

function Emitter:emit(op, w1, w2, w4)
  w1 = w1 or 5; w2 = w2 or 5; w4 = w4 or 5
  self.ins[#self.ins + 1] = { w1, w2, op, w4 }
  return #self.ins
end

function Emitter:alloc(n)
  n = n or 1
  local r = self.nexttmp
  self.nexttmp = self.nexttmp + n
  if r + n > self.scratch_used then self.scratch_used = r + n end
  return r
end

-- -- label/branch helpers ---------------------------------------------------
function Emitter:mark_word(word)
  self.labels[word] = self:pc()
end

function Emitter:mark(name)
  self.vmlabels[name] = self:pc()
end

function Emitter:jmp_word(op, slot, target_word, w1, w2, w4)
  local idx = self:emit(op, w1, w2, w4)
  self.word_patches[#self.word_patches + 1] = { idx, slot, target_word }
  return idx
end

function Emitter:jmp_vm(op, slot, label, w1, w2, w4)
  local idx = self:emit(op, w1, w2, w4)
  self.vmfix[#self.vmfix + 1] = { idx, slot, label }
  return idx
end

function Emitter:branch(cond_reg, truthy, target_word, vm_label)
  local idx, slot
  if truthy then
    -- op151: if X[w1] then s=w4
    idx = self:emit(151, cond_reg, 5, 0)
    slot = 4
  else
    -- op17: if not X[w4] then s=w1
    idx = self:emit(17, 0, 5, cond_reg)
    slot = 1
  end
  if target_word ~= nil then
    self.word_patches[#self.word_patches + 1] = { idx, slot, target_word }
  end
  if vm_label ~= nil then
    self.vmfix[#self.vmfix + 1] = { idx, slot, vm_label }
  end
  return idx
end

function Emitter:jump_word(target_word)
  return self:jmp_word(105, 1, target_word, 0)
end

function Emitter:jump_vm(label)
  return self:jmp_vm(105, 1, label, 0)
end

-- -- constants -------------------------------------------------------------
function Emitter:val_word(c)
  if c.kind == "num" or c.kind == "int" then
    return self.b:k_num(c.value)
  end
  if c.kind == "str" then
    return self.b:k_str(c.value)
  end
  error("unsupported load const kind " .. tostring(c.kind))
end

local function signbit(v)
  return string.pack("<d", v):byte(8) >= 0x80
end

function Emitter:_load_int(reg, v)
  self:emit(37, self.b:k_num(v), 5, reg)
end

function Emitter:load_const(reg, c)
  if c.kind == "nil" then
    self:emit(102, reg)
  elseif c.kind == "bool" then
    self:set_bool(reg, c.value)
  elseif c.kind == "str" then
    self:emit(37, self.b:k_str(c.value), 5, reg)
  elseif c.kind == "num" or c.kind == "int" then
    local v = c.value
    if math.type(v) == "integer" then
      self:emit(37, self.b:k_num(v), 5, reg)
    elseif v == 0.0 then
      if signbit(v) then
        self:_load_int(reg, 0)
        self:neg(reg, reg)
      else
        self:emit(37, self.b:k_num(0), 5, reg)
      end
    elseif v == v and v ~= math.huge and v ~= -math.huge
        and v == floor(v) and math.abs(v) < 2 ^ 63 then
      self:emit(37, self.b:k_num(math.tointeger(v)), 5, reg)
    else
      self:load_bits_float(reg, v)
    end
  else
    error("unsupported const kind " .. tostring(c.kind))
  end
end

function Emitter:_pow2(k)
  -- Emit 2.0**k (0 <= k <= 1023) into scratch; return its register word.
  local res = ((self:alloc(1)) << 3) | 5
  self:_load_int(res, 1)
  if k == 0 then return res end
  local factor = ((self:alloc(1)) << 3) | 5
  self:_load_int(factor, 2)
  local n = k
  while n ~= 0 do
    if (n & 1) ~= 0 then self:mul(res, res, factor) end
    n = n >> 1
    if n ~= 0 then self:mul(factor, factor, factor) end
  end
  return res
end

function Emitter:load_bits_float(reg, v)
  -- Load an arbitrary IEEE double exactly: v == mant * 2**exp with an exact
  -- integer mantissa; the power of two is built by squaring.
  if v ~= v then -- NaN
    local z = ((self:alloc(1)) << 3) | 5
    self:_load_int(z, 0)
    self:div(reg, z, z)
    return
  end
  if v == math.huge or v == -math.huge then
    local one = ((self:alloc(1)) << 3) | 5
    local zero = ((self:alloc(1)) << 3) | 5
    self:_load_int(one, 1)
    self:_load_int(zero, 0)
    self:div(reg, one, zero)
    if v < 0 then self:neg(reg, reg) end
    return
  end
  if v == 0.0 then
    self:_load_int(reg, 0)
    if signbit(v) then self:neg(reg, reg) end
    return
  end
  local m, e = math.frexp(v)
  local mant = math.tointeger(m * (2.0 ^ 53))
  local exp = e - 53
  self:_load_int(reg, mant)
  if exp > 0 then
    local p = self:_pow2(exp)
    self:mul(reg, reg, p)
  elseif exp < 0 then
    local k = -exp
    while k > 1023 do
      local p = self:_pow2(1023)
      self:div(reg, reg, p)
      k = k - 1023
    end
    if k ~= 0 then
      local p = self:_pow2(k)
      self:div(reg, reg, p)
    end
  end
end

function Emitter:set_bool(reg, val)
  local c = self.b:k_num(0)
  self:emit(31, c, c, reg)         -- X[reg] = (0 == 0) -> true
  if not val then
    self:emit(133, 5, reg, reg)    -- not
  end
end

function Emitter:set_nil(reg)
  self:emit(102, reg)
end

-- -- arithmetic / compare helpers ------------------------------------------
function Emitter:add(d, a, b) self:emit(68, b, a, d) end
function Emitter:sub(d, a, b) self:emit(90, b, d, a) end
function Emitter:mul(d, a, b) self:emit(88, d, b, a) end
function Emitter:div(d, a, b) self:emit(138, b, d, a) end
function Emitter:mod(d, a, b) self:emit(92, a, d, b) end
function Emitter:neg(d, a) self:emit(40, d, a) end
function Emitter:length(d, a) self:emit(141, d, a) end
function Emitter:cmp_gt(d, a, b) self:emit(48, b, a, d) end
function Emitter:cmp_ge(d, a, b) self:emit(122, b, a, d) end
function Emitter:cmp_lt(d, a, b) self:emit(48, a, b, d) end
function Emitter:cmp_le(d, a, b) self:emit(122, a, b, d) end
function Emitter:cmp_eq(d, a, b) self:emit(4, d, a, b) end

function Emitter:cmp_ne(d, a, b)
  self:cmp_eq(d, a, b)
  self:emit(133, 5, d, d)
end

-- -- high-level helpers ----------------------------------------------------
function Emitter:getglobal(dest, name)
  self:emit(115, dest, self.b:k_str(name), 5)
end

function Emitter:call(base, args_word, results_word)
  self:emit(82, args_word, base, results_word)
end

function Emitter:call_n(base, nargs, nres)
  -- nargs = -1 multret; nres = -1 multret, 0 none, n > 0 count
  local a = (nargs < 0) and 0 or (nargs + 1)
  local r
  if nres < 0 then r = 0 elseif nres == 0 then r = 1 else r = nres + 1 end
  self:call(base, lit(a), lit(r))
end

function Emitter:math_binop(dest, a, b, name)
  local f = self:alloc(3)
  self:getglobal((f << 3) | 5, "math")
  self:emit(121, (f << 3) | 5, self.b:k_str(name), (f << 3) | 5)
  self:emit(104, a, ((f + 1) << 3) | 5, 5)
  self:emit(104, b, ((f + 2) << 3) | 5, 5)
  self:call((f << 3) | 5, lit(3), lit(2))
  self:emit(104, (f << 3) | 5, dest, 5)
end

function Emitter:math_floor_div(dest, a, b)
  local q = self:alloc(1)
  self:div((q << 3) | 5, a, b)
  local f = self:alloc(3)
  self:getglobal((f << 3) | 5, "math")
  self:emit(121, (f << 3) | 5, self.b:k_str("floor"), (f << 3) | 5)
  self:emit(104, (q << 3) | 5, ((f + 1) << 3) | 5, 5)
  self:call((f << 3) | 5, lit(2), lit(2))
  self:emit(104, (f << 3) | 5, dest, 5)
end

-- -- main translation ------------------------------------------------------
function Emitter:translate()
  local f = self.f
  self:emit(91, 5, 5, lit(f.numparams))

  for _, ins in ipairs(f.insns) do
    self:mark_word(ins.idx)
    self:lower(ins)
  end

  self.end_pc = self:pc()

  for _, p in ipairs(self.vmfix) do
    local idx, slot, name = p[1], p[2], p[3]
    local target = self.vmlabels[name]
    self.ins[idx] = Emitter._encode(self.ins[idx], slot, target, idx)
  end

  for _, p in ipairs(self.word_patches) do
    local idx, slot, word = p[1], p[2], p[3]
    local target = self.labels[word]
    if target == nil then
      if word >= self.total_words then
        target = self.end_pc
      else
        error(string.format("unresolved jump target word %d in func %d", word, f.idx))
      end
    end
    self.ins[idx] = Emitter._encode(self.ins[idx], slot, target, idx)
  end

  return self.ins, self.nexttmp + 8
end

function Emitter._encode(t, slot, target_pc, pc)
  -- target_pc and pc are 1-based VM instruction indices
  local word
  if target_pc > pc then
    word = (((target_pc - pc - 1) & 0x1FFFFFFF) << 3) | 1
  else
    word = (((pc - target_pc + 1) & 0x1FFFFFFF) << 3) | 4
  end
  local l = { t[1], t[2], t[3], t[4] }
  l[slot] = word
  return l
end

function Emitter:lower(ins)
  local f = self.f
  local op = (ins.op < #bc.OPS) and bc.OPS[ins.op + 1] or ("OP" .. ins.op)
  local A, B, C, D, aux = ins.A, ins.B, ins.C, ins.D, ins.aux
  local idx = ins.idx

  if op == "NOP" or op == "BREAK" or op == "COVERAGE"
      or op == "PREPVARARGS" or op == "CAPTURE" then
    return
  end

  if op == "MOVE" then
    self:emit(104, X(B), X(A), 5)
  elseif op == "LOADK" then
    self:load_const(X(A), f.consts[D + 1])
  elseif op == "LOADKX" then
    self:load_const(X(A), f.consts[aux + 1])
  elseif op == "LOADN" then
    self:emit(37, self.b:k_num(D), 5, X(A))
  elseif op == "LOADNIL" then
    self:set_nil(X(A))
  elseif op == "LOADB" then
    self:set_bool(X(A), B ~= 0)
    if C ~= 0 then self:jump_word(idx + 1 + C) end
  elseif op == "GETGLOBAL" then
    self:getglobal(X(A), Emitter._str(f, aux))
  elseif op == "SETGLOBAL" then
    local g = self:alloc(2)
    self:getglobal((g << 3) | 5, "getfenv")
    self:call((g << 3) | 5, lit(1), lit(2))
    self:emit(132, (g << 3) | 5, X(A), self.b:k_str(Emitter._str(f, aux)))
  elseif op == "GETUPVAL" then
    if self.urepr[B + 1] == "raw" then
      self:emit(24, 5, lit(B), X(A))
    else
      self:emit(129, 5, X(A), lit(B))
    end
  elseif op == "SETUPVAL" then
    if self.urepr[B + 1] == "raw" then
      error(string.format("SETUPVAL on val-captured upvalue %d in func %d", B, f.idx))
    end
    self:emit(79, lit(B), X(A), 5)
  elseif op == "CLOSEUPVALS" then
    self:emit(143, 5, X(A), 5)
  elseif op == "GETIMPORT" then
    self:_getimport(ins)
  elseif op == "GETTABLE" then
    self:emit(23, X(C), X(B), X(A))
  elseif op == "SETTABLE" then
    self:emit(53, X(B), X(C), X(A))
  elseif op == "GETTABLEKS" then
    self:emit(121, X(A), self.b:k_str(Emitter._str(f, aux)), X(B))
  elseif op == "SETTABLEKS" then
    self:emit(132, X(B), X(A), self.b:k_str(Emitter._str(f, aux)))
  elseif op == "GETTABLEN" then
    self:emit(121, X(A), self.b:k_num(C + 1), X(B))
  elseif op == "SETTABLEN" then
    self:emit(132, X(B), X(A), self.b:k_num(C + 1))
  elseif op == "NEWTABLE" then
    self:emit(145, 5, 5, X(A))
  elseif op == "DUPTABLE" then
    self:_duptable(ins)
  elseif op == "SETLIST" then
    self:_setlist(ins)
  elseif op == "NAMECALL" then
    self:emit(126, self.b:k_str(Emitter._str(f, aux)), X(B), X(A))
  elseif op == "CALL" or op == "CALLFB" then
    self:call(X(A), lit(B), lit(C))
  elseif op == "RETURN" then
    self:_return(ins)
  elseif op == "JUMP" or op == "JUMPBACK" then
    self:jump_word(idx + 1 + D)
  elseif op == "JUMPX" then
    self:jump_word(idx + 1 + ins.E)
  elseif op == "JUMPIF" then
    self:branch(X(A), true, idx + 1 + D)
  elseif op == "JUMPIFNOT" then
    self:branch(X(A), false, idx + 1 + D)
  elseif op == "JUMPIFEQ" or op == "JUMPIFNOTEQ" then
    local rb = aux
    local target = idx + 1 + D
    if op == "JUMPIFEQ" then
      self:jmp_word(89, 4, target, X(A), X(rb), 0)
    else
      self:jmp_word(95, 2, target, X(A), 0, X(rb))
    end
  elseif op == "JUMPIFLE" or op == "JUMPIFLT"
      or op == "JUMPIFNOTLE" or op == "JUMPIFNOTLT" then
    local rb = aux
    local target = idx + 1 + D
    local tmp = self:alloc(1)
    local truthy
    if op == "JUMPIFLE" or op == "JUMPIFNOTLE" then
      self:cmp_le((tmp << 3) | 5, X(A), X(rb))
      truthy = (op == "JUMPIFLE")
    else
      self:cmp_lt((tmp << 3) | 5, X(A), X(rb))
      truthy = (op == "JUMPIFLT")
    end
    self:branch((tmp << 3) | 5, truthy, target)
  elseif op == "JUMPXEQKNIL" or op == "JUMPXEQKB"
      or op == "JUMPXEQKN" or op == "JUMPXEQKS" then
    self:_jumpxeqk(ins)
  elseif op == "ADD" then
    self:add(X(A), X(B), X(C))
  elseif op == "SUB" then
    self:sub(X(A), X(B), X(C))
  elseif op == "MUL" then
    self:mul(X(A), X(B), X(C))
  elseif op == "DIV" then
    self:div(X(A), X(B), X(C))
  elseif op == "MOD" then
    self:mod(X(A), X(B), X(C))
  elseif op == "POW" then
    self:math_binop(X(A), X(B), X(C), "pow")
  elseif op == "IDIV" then
    self:math_floor_div(X(A), X(B), X(C))
  elseif op == "ADDK" or op == "SUBK" or op == "MULK"
      or op == "DIVK" or op == "MODK" or op == "POWK" then
    local kreg = self:alloc(1)
    self:load_const(kreg, f.consts[C + 1])
    local base = op:sub(1, #op - 1)
    if base == "ADD" then
      self:add(X(A), X(B), kreg)
    elseif base == "SUB" then
      self:sub(X(A), X(B), kreg)
    elseif base == "MUL" then
      self:mul(X(A), X(B), kreg)
    elseif base == "DIV" then
      self:div(X(A), X(B), kreg)
    elseif base == "MOD" then
      self:mod(X(A), X(B), kreg)
    elseif base == "POW" then
      self:math_binop(X(A), X(B), kreg, "pow")
    end
  elseif op == "SUBRK" then
    local kreg = self:alloc(1)
    self:load_const(kreg, f.consts[B + 1])
    self:sub(X(A), kreg, X(C))
  elseif op == "DIVRK" then
    local kreg = self:alloc(1)
    self:load_const(kreg, f.consts[B + 1])
    self:div(X(A), kreg, X(C))
  elseif op == "IDIVK" then
    local kreg = self:alloc(1)
    self:load_const(kreg, f.consts[C + 1])
    self:math_floor_div(X(A), X(B), kreg)
  elseif op == "AND" then
    self:_andor(X(A), X(B), X(C), "and")
  elseif op == "OR" then
    self:_andor(X(A), X(B), X(C), "or")
  elseif op == "ANDK" or op == "ORK" then
    local kreg = self:alloc(1)
    self:load_const(kreg, f.consts[C + 1])
    self:_andor(X(A), X(B), kreg, (op == "ANDK") and "and" or "or")
  elseif op == "CONCAT" then
    self:_concat(ins)
  elseif op == "NOT" then
    self:emit(133, 5, X(B), X(A))
  elseif op == "MINUS" then
    self:neg(X(A), X(B))
  elseif op == "LENGTH" then
    self:length(X(A), X(B))
  elseif op == "NEWCLOSURE" then
    local child = f.children[D + 1]
    self:emit(50, X(A), self.pmap[child])
  elseif op == "DUPCLOSURE" then
    local c = f.consts[D + 1]
    self:emit(50, X(A), self.pmap[c.value])
  elseif op == "GETVARARGS" then
    if B == 0 then
      self:emit(94, 5, 5, X(A))
    else
      self:emit(57, 5, lit(B - 1), X(A))
    end
  elseif op == "FORNPREP" then
    self:_fornprep(ins)
  elseif op == "FORNLOOP" then
    self:_fornloop(ins)
  elseif op == "FORGPREP" or op == "FORGPREP_INEXT" or op == "FORGPREP_NEXT" then
    self:_forgprep(ins)
  elseif op == "FORGLOOP" then
    self:_forgloop(ins)
  else
    error(string.format("unhandled Luau op %s in func %d", op, f.idx))
  end
end

-- -- individual lowerings --------------------------------------------------
function Emitter._str(f, cid)
  local c = f.consts[cid + 1]
  if c.kind ~= "str" then
    error(string.format("expected string const %d, got %s", cid, tostring(c.kind)))
  end
  return c.value
end

function Emitter:_getimport(ins)
  local aux = ins.aux
  local count = aux >> 30
  local ids = { (aux >> 20) & 1023, (aux >> 10) & 1023, aux & 1023 }
  local names = {}
  for i = 1, count do names[i] = Emitter._str(self.f, ids[i]) end
  local dest = X(ins.A)
  self:getglobal(dest, names[1])
  for i = 2, #names do
    self:emit(121, dest, self.b:k_str(names[i]), dest)
  end
end

function Emitter:_duptable(ins)
  local c = self.f.consts[ins.D + 1]
  local dest = X(ins.A)
  self:emit(145, 5, 5, dest)
  if c.kind == "table" then return end
  if c.kind == "tablec" then
    for _, kv in ipairs(c.value) do
      local kc = self.f.consts[kv[1] + 1]
      local vc = self.f.consts[kv[2] + 1]
      local kr = self:alloc(1)
      local vr = self:alloc(1)
      self:load_const((kr << 3) | 5, kc)
      self:load_const((vr << 3) | 5, vc)
      self:emit(53, dest, (kr << 3) | 5, (vr << 3) | 5)
    end
    return
  end
  error("DUPTABLE bad const " .. tostring(c.kind))
end

function Emitter:_setlist(ins)
  if ins.C == 0 then
    -- multret: op0 moves X[A+2..E] into the table at X[A]
    if ins.B ~= ins.A + 1 then
      error(string.format("SETLIST multret with B != A+1 (func %d)", self.f.idx))
    end
    self:emit(0, 5, ((ins.aux - 1) << 3) | 5, X(ins.A))
    return
  end
  local count = ins.C - 1
  local start = ins.aux
  local tbl = X(ins.A)
  for j = 0, count - 1 do
    self:emit(132, tbl, X(ins.B + j), self.b:k_num(start + j))
  end
end

function Emitter:_return(ins)
  local A, B = ins.A, ins.B
  if B == 1 then
    self:emit(110)
  elseif B == 2 then
    self:emit(62, 5, X(A), 5)
  elseif B == 0 then
    self:emit(21, 5, 5, X(A))
  else
    local last = A + B - 2
    self:emit(67, X(last), 5, 5)
    self:emit(2)
    self:emit(21, 5, 5, X(A))
  end
end

function Emitter:_andor(dest, a, b, kind)
  local els = self:ulabel("aoe")
  local end_ = self:ulabel("aox")
  if kind == "and" then
    self:branch(a, false, nil, els)
  else
    self:branch(a, true, nil, els)
  end
  self:emit(104, b, dest, 5)
  self:jump_vm(end_)
  self:mark(els)
  self:emit(104, a, dest, 5)
  self:mark(end_)
end

function Emitter:_concat(ins)
  local A, B, C = ins.A, ins.B, ins.C
  local dest = X(A)
  local use, tmp
  if B <= A and A <= C then
    tmp = ((self:alloc(1)) << 3) | 5
    use = tmp
  else
    use = dest
    tmp = nil
  end
  if B == C then
    self:emit(104, X(B), use, 5)
  else
    self:emit(104, X(C), use, 5)
    for r = C - 1, B, -1 do
      self:emit(8, X(r), use, use)
    end
  end
  if tmp ~= nil then
    self:emit(104, tmp, dest, 5)
  end
end

function Emitter:_fornprep(ins)
  local A = ins.A
  local target = ins.idx + 1 + ins.D
  local limit, step, vdx = X(A), X(A + 1), X(A + 2)
  local tmp = self:alloc(1)
  local zero = self:alloc(1)
  local pos = self:ulabel("fpos")
  local done = self:ulabel("fdone")
  self:load_const((zero << 3) | 5, { kind = "num", value = 0 })
  self:cmp_gt((tmp << 3) | 5, step, (zero << 3) | 5)
  self:branch((tmp << 3) | 5, true, nil, pos)
  self:cmp_le((tmp << 3) | 5, limit, vdx)
  self:branch((tmp << 3) | 5, true, nil, done)
  self:jump_word(target)
  self:mark(pos)
  self:cmp_le((tmp << 3) | 5, vdx, limit)
  self:branch((tmp << 3) | 5, true, nil, done)
  self:jump_word(target)
  self:mark(done)
end

function Emitter:_fornloop(ins)
  local A = ins.A
  local target = ins.idx + 1 + ins.D
  local limit, step, vdx = X(A), X(A + 1), X(A + 2)
  local tmp = self:alloc(1)
  local zero = self:alloc(1)
  local pos = self:ulabel("lpos")
  local done = self:ulabel("ldone")
  self:load_const((zero << 3) | 5, { kind = "num", value = 0 })
  self:add(vdx, vdx, step)
  self:cmp_gt((tmp << 3) | 5, step, (zero << 3) | 5)
  self:branch((tmp << 3) | 5, true, nil, pos)
  self:cmp_le((tmp << 3) | 5, limit, vdx)
  self:branch((tmp << 3) | 5, true, target)
  self:jump_vm(done)
  self:mark(pos)
  self:cmp_le((tmp << 3) | 5, vdx, limit)
  self:branch((tmp << 3) | 5, true, target)
  self:mark(done)
end

function Emitter:_forgprep(ins)
  local A = ins.A
  local target = ins.idx + 1 + ins.D
  local gen, state, ctrl = X(A), X(A + 1), X(A + 2)
  local ok = self:ulabel("gok")
  local tmp = self:alloc(1)
  local ftype = self:alloc(2)
  self:getglobal((ftype << 3) | 5, "type")
  self:emit(104, gen, ((ftype + 1) << 3) | 5, 5)
  self:call((ftype << 3) | 5, lit(2), lit(2))
  local fstr = self:alloc(1)
  self:emit(37, self.b:k_str("function"), 5, (fstr << 3) | 5)
  self:cmp_eq((tmp << 3) | 5, (ftype << 3) | 5, (fstr << 3) | 5)
  self:branch((tmp << 3) | 5, true, nil, ok)
  self:emit(104, gen, state, 5)
  self:emit(115, gen, self.b:k_str("next"), 5)
  self:set_nil(ctrl)
  self:mark(ok)
  self:jump_word(target)
end

function Emitter:_forgloop(ins)
  local A = ins.A
  local nvars = ins.aux & 0xff
  local body_target = ins.idx + 1 + ins.D
  local exit_target = ins.idx + 2
  local gen, state, ctrl = X(A), X(A + 1), X(A + 2)

  local n = 3 + nvars
  local base = self:alloc(n)
  self:emit(104, gen, (base << 3) | 5, 5)
  self:emit(104, state, ((base + 1) << 3) | 5, 5)
  self:emit(104, ctrl, ((base + 2) << 3) | 5, 5)
  self:call((base << 3) | 5, lit(3), lit(nvars + 1))
  local nilr = self:alloc(1)
  self:set_nil((nilr << 3) | 5)
  self:jmp_word(89, 4, exit_target, (nilr << 3) | 5, (base << 3) | 5, 0)
  self:emit(104, (base << 3) | 5, ctrl, 5)
  for j = 0, nvars - 1 do
    self:emit(104, ((base + j) << 3) | 5, X(A + 3 + j), 5)
  end
  self:jump_word(body_target)
end

function Emitter:_jumpxeqk(ins)
  local A, D, aux = ins.A, ins.D, ins.aux
  local target = ins.idx + 1 + D
  local notflag = (aux >> 31) & 1
  local tmp = self:alloc(1)
  if ins.op == OPID.JUMPXEQKNIL then
    self:set_nil((tmp << 3) | 5)
  elseif ins.op == OPID.JUMPXEQKB then
    self:set_bool((tmp << 3) | 5, (aux & 1) ~= 0)
  else
    local cid = aux & 0xffffff
    self:load_const((tmp << 3) | 5, self.f.consts[cid + 1])
  end
  local val = self:alloc(1)
  self:cmp_eq((val << 3) | 5, X(A), (tmp << 3) | 5)
  self:branch((val << 3) | 5, notflag == 0, target)
end

-- ---------------------------------------------------------------- planning
local Compiler = {}
Compiler.__index = Compiler

function Compiler.new(builder, funcs)
  local self = setmetatable({}, Compiler)
  self.b = builder
  self.funcs = funcs
  self.pmap = {}
  self.caps = {}
  self.urepr = {}
  self.compiled = {}
  return self
end

function Compiler:scan_captures(f)
  local insns = f.insns
  local i = 1
  while i <= #insns do
    local ins = insns[i]
    if ins.op == OPID.NEWCLOSURE or ins.op == OPID.DUPCLOSURE then
      local child
      if ins.op == OPID.NEWCLOSURE then
        child = f.children[ins.D + 1]
      else
        child = f.consts[ins.D + 1].value
      end
      local caps = {}
      local j = i + 1
      while j <= #insns and insns[j].op == OPID.CAPTURE do
        caps[#caps + 1] = insns[j]
        j = j + 1
      end
      if self.caps[child] == nil then self.caps[child] = caps end
      local par = self.urepr[f.idx] or {}
      local child_repr = {}
      for _, c in ipairs(caps) do
        local typ, src = c.A, c.B
        if typ == 0 then
          child_repr[#child_repr + 1] = "raw"
        elseif typ == 1 then
          child_repr[#child_repr + 1] = "cell"
        elseif typ == 2 then
          child_repr[#child_repr + 1] = par[src + 1] or "cell"
        else
          error("bad capture type " .. tostring(typ))
        end
      end
      self.urepr[child] = child_repr
      self:scan_captures(self.funcs[child + 1])
      i = j
    else
      i = i + 1
    end
  end
end

function Compiler:capture_words(child_idx)
  local out = {}
  for _, c in ipairs(self.caps[child_idx] or {}) do
    local typ, src = c.A, c.B
    local d
    if typ == 0 then d = 1
    elseif typ == 1 then d = 0
    elseif typ == 2 then d = 2
    else error("bad capture type " .. tostring(typ)) end
    if typ == 2 then
      out[#out + 1] = (src << 2) | d
    else
      out[#out + 1] = ((src + 1) << 2) | d
    end
  end
  return out
end

function Compiler:compile_func(f)
  if self.compiled[f.idx] ~= nil then return self.compiled[f.idx] end

  for _, child_idx in ipairs(f.children) do
    self:compile_func(self.funcs[child_idx + 1])
  end

  local em = Emitter.new(self.b, f, self.funcs, self.pmap, self.urepr[f.idx] or {})
  local instrs, regs = em:translate()
  self.compiled[f.idx] = instrs

  if f.main then
    self.b.instrs = instrs
    self.b.regs = max(23, regs)
  else
    local ups = self:capture_words(f.idx)
    local proto_idx = self.b:add_proto(instrs, ups, regs)
    self.pmap[f.idx] = self.b:proto(proto_idx)
  end
  return instrs
end

function Compiler:run(main)
  self:scan_captures(main)
  self:compile_func(main)
end

-- ---------------------------------------------------------------- entry
function M.compile_bytes(data, builder)
  local funcs, main_idx = bc.parse(data)
  local main = funcs[main_idx + 1]
  local c = Compiler.new(builder, funcs)
  c:run(main)
  return builder:bytes(), builder
end

function M.compile_source(src, source_path)
  local tmp_src = (source_path == nil)
  source_path = source_path or os.tmpname()
  local f = assert(io.open(source_path, "wb"))
  f:write(src)
  f:close()
  local binpath = os.tmpname()
  local errpath = os.tmpname()
  local cmd = string.format("%q --binary -O0 %q > %q 2> %q",
    LUAU_COMPILE, source_path, binpath, errpath)
  local ok, why, code = os.execute(cmd)
  local g = io.open(binpath, "rb")
  local data = g and g:read("*a") or ""
  if g then g:close() end
  local e = io.open(errpath, "rb")
  local err = e and e:read("*a") or ""
  if e then e:close() end
  os.remove(binpath)
  os.remove(errpath)
  if tmp_src then os.remove(source_path) end
  if data == "" then
    error(string.format("luau-compile failed (%s %s %s): %s",
      tostring(ok), tostring(why), tostring(code), err:sub(1, 400)))
  end
  return data
end

M.X = X
M.lit = lit
return M
