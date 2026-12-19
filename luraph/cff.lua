-- Source-level control-flow flattening for protected builds.
--
-- Each function/chunk body (and each loop body, so per-iteration locals and
-- upvalue captures keep their exact Lua semantics) is lowered into a
-- state-machine dispatcher:
--
--   local __cff_s = 0x12AB
--   while true do
--     if __cff_s == 0x12AB then ...; __cff_s = 0x34CD
--     elseif __cff_s == 0x34CD then ...
--     else break end
--   end
--
-- Three dispatcher loop shapes are available (`--cff-style`): `branch`
-- (while true + break), `repeat` (repeat ... until false), and `guarded`
-- (while svar ~= done).  All share the same randomized state graph.
--
-- Local bindings are alpha-renamed to unique names and hoisted to the top of
-- their flattening scope.  `if`/`elseif`/`else` and `do` blocks become extra
-- states, nested loops are flattened separately inside the loop body, and
-- `break`/`continue`/`return` are rewritten so dispatcher loops never capture
-- them.  `repeat ... until` is lowered to an outer loop with its condition as
-- a dispatcher state, preserving visibility of body locals in the condition.
--
-- This is a pure source-to-source pass; --canonical skips it.

local M = {}

local KEYWORDS = {}
for w in ([[and break do else elseif end false for function goto if in local nil not or
repeat return then true until while continue type export declare]]):gmatch("%S+") do
  KEYWORDS[w] = true
end

local function is_digit(c) return c and c >= "0" and c <= "9" end
local function is_hex(c)
  return c and ((c >= "0" and c <= "9") or (c >= "a" and c <= "f") or (c >= "A" and c <= "F"))
end
local function is_alpha(c)
  return c and ((c >= "a" and c <= "z") or (c >= "A" and c <= "Z") or c == "_")
end
local function is_alnum(c) return is_alpha(c) or is_digit(c) end

-- ---------------------------------------------------------------- tokenizer
local function tokenize(src)
  local toks = {}
  local i, n = 1, #src
  local function push(kind, text)
    toks[#toks + 1] = { kind = kind, text = text }
  end

  while i <= n do
    local c = src:sub(i, i)
    if c:match("%s") then
      i = i + 1
    elseif c == "-" and src:sub(i + 1, i + 1) == "-" then
      local j
      if src:sub(i + 2, i + 2) == "[" then
        local eq = src:match("^%[(=*)%[", i + 2)
        if eq then
          local close = "]" .. eq .. "]"
          local e = src:find(close, i + 4 + #eq, true)
          j = e and (e + #close - 1) or n
        end
      end
      if not j then
        local e = src:find("\n", i, true)
        j = e and (e - 1) or n
      end
      i = j + 1
    elseif c == "'" or c == '"' then
      local q = c
      local j = i + 1
      while j <= n do
        local d = src:sub(j, j)
        if d == "\\" then
          j = j + 2
        elseif d == q then
          j = j + 1
          break
        else
          j = j + 1
        end
      end
      push("string", src:sub(i, j - 1))
      i = j
    elseif c == "`" then
      local j = i + 1
      while j <= n do
        local d = src:sub(j, j)
        if d == "\\" then
          j = j + 2
        elseif d == "`" then
          j = j + 1
          break
        else
          j = j + 1
        end
      end
      push("interp", src:sub(i, j - 1))
      i = j
    elseif c == "[" and src:match("^%[=*%[", i) then
      local eq = src:match("^%[(=*)%[", i)
      local close = "]" .. eq .. "]"
      local start = i + 2 + #eq
      local e = src:find(close, start, true)
      local j = e and (e + #close - 1) or n
      push("string", src:sub(i, j))
      i = j + 1
    elseif is_alpha(c) then
      local j = i + 1
      while j <= n and is_alnum(src:sub(j, j)) do j = j + 1 end
      push("name", src:sub(i, j - 1))
      i = j
    elseif is_digit(c) or (c == "." and is_digit(src:sub(i + 1, i + 1))) then
      local j = i
      local two = src:sub(i, i + 1):lower()
      if two == "0x" then
        j = i + 2
        while j <= n and (is_hex(src:sub(j, j)) or src:sub(j, j) == "_") do j = j + 1 end
        if src:sub(j, j) == "." and src:sub(j + 1, j + 1) ~= "." then
          j = j + 1
          while j <= n and (is_hex(src:sub(j, j)) or src:sub(j, j) == "_") do j = j + 1 end
        end
        local p = src:sub(j, j):lower()
        if p == "p" then
          j = j + 1
          if src:sub(j, j) == "+" or src:sub(j, j) == "-" then j = j + 1 end
          while j <= n and (is_digit(src:sub(j, j)) or src:sub(j, j) == "_") do j = j + 1 end
        end
      elseif two == "0b" then
        j = i + 2
        while j <= n and (src:sub(j, j) == "0" or src:sub(j, j) == "1" or src:sub(j, j) == "_") do
          j = j + 1
        end
      else
        if c == "." then j = i + 1 end
        while j <= n and (is_digit(src:sub(j, j)) or src:sub(j, j) == "_") do j = j + 1 end
        if src:sub(j, j) == "." and src:sub(j + 1, j + 1) ~= "." then
          j = j + 1
          while j <= n and (is_digit(src:sub(j, j)) or src:sub(j, j) == "_") do j = j + 1 end
        end
        local e = src:sub(j, j):lower()
        if e == "e" then
          j = j + 1
          if src:sub(j, j) == "+" or src:sub(j, j) == "-" then j = j + 1 end
          while j <= n and (is_digit(src:sub(j, j)) or src:sub(j, j) == "_") do j = j + 1 end
        end
      end
      push("number", src:sub(i, j - 1))
      i = j
    else
      local three = src:sub(i, i + 2)
      local two = src:sub(i, i + 1)
      if three == "..." or three == "..=" or three == "//=" or three == "<<=" or three == ">>=" then
        push("op", three)
        i = i + 3
      elseif two == ".." or two == "==" or two == "~=" or two == "<=" or two == ">="
          or two == "::" or two == "//" or two == "<<" or two == ">>" or two == "+="
          or two == "-=" or two == "*=" or two == "/=" or two == "%=" or two == "^="
          or two == "&&" or two == "||" or two == "->" then
        push("op", two)
        i = i + 2
      else
        push("op", c)
        i = i + 1
      end
    end
  end
  return toks
end

-- ------------------------------------------------------------------- parser
local Parser = {}
Parser.__index = Parser

local function new_parser(toks)
  return setmetatable({ toks = toks, pos = 1 }, Parser)
end

function Parser:peek(k)
  return self.toks[self.pos + (k or 0)]
end

function Parser:at(text)
  local t = self:peek()
  return t ~= nil and t.text == text
end

function Parser:accept(text)
  if self:at(text) then
    local t = self:peek()
    self.pos = self.pos + 1
    return t
  end
  return nil
end

function Parser:expect(text)
  local t = self:accept(text)
  if not t then
    local got = self:peek()
    error("cff: expected '" .. text .. "' near '" .. (got and got.text or "<eof>") .. "'")
  end
  return t
end

function Parser:parse_name()
  local t = self:peek()
  if not t or t.kind ~= "name" then
    error("cff: expected identifier near '" .. (t and t.text or "<eof>") .. "'")
  end
  self.pos = self.pos + 1
  return t.text
end

local function raw_join(parts)
  local out = {}
  local prev
  for _, p in ipairs(parts) do
    if prev and is_alnum(prev:sub(-1)) and is_alnum(p:sub(1, 1)) then
      out[#out + 1] = " "
    end
    out[#out + 1] = p
    prev = p
  end
  return table.concat(out)
end

function Parser:parse_type()
  local parts = {}
  local function add(t)
    if t then parts[#parts + 1] = t.text end
  end
  local function take()
    local t = self:peek()
    if not t then error("cff: unterminated type") end
    self.pos = self.pos + 1
    return t
  end
  local function scan_balanced(open, close)
    add(take())
    local depth = 1
    while depth > 0 do
      local t = take()
      if t.text == open then depth = depth + 1
      elseif t.text == close then depth = depth - 1 end
      add(t)
    end
  end
  local function scan_generic()
    add(take())
    local depth = 1
    while depth > 0 do
      local x = take()
      if x.text == "<" then depth = depth + 1
      elseif x.text == "<<" then depth = depth + 2
      elseif x.text == ">" then depth = depth - 1
      elseif x.text == ">>" then depth = depth - 2 end
      add(x)
    end
  end
  local parse_simple
  parse_simple = function()
    local t = self:peek()
    if not t then error("cff: missing type") end
    if t.text == "{" then
      scan_balanced("{", "}")
    elseif t.text == "(" then
      scan_balanced("(", ")")
    elseif t.text == "..." then
      add(take())
      local n = self:peek()
      if n and (n.kind == "name" or n.kind == "string" or n.text == "{"
          or n.text == "(" or n.text == "...") then
        parse_simple()
      end
    elseif t.text == "typeof" then
      add(take())
      if self:at("(") then scan_balanced("(", ")") end
    else
      add(take())
      if t.kind == "name" then
        while self:at(".") do
          add(take())
          local n = self:peek()
          if not n or n.kind ~= "name" then error("cff: bad dotted type") end
          add(take())
        end
        if self:at("<") then scan_generic() end
      end
    end
    while self:at("?") do add(take()) end
    if self:at("->") then
      add(take())
      parse_simple()
    end
  end
  if self:at("|") or self:at("&") then add(take()) end
  parse_simple()
  while self:at("|") or self:at("&") do
    add(take())
    parse_simple()
  end
  return raw_join(parts)
end

function Parser:parse_expr_list()
  local out = {}
  out[1] = self:parse_expr()
  while self:at(",") do
    self:accept(",")
    out[#out + 1] = self:parse_expr()
  end
  return out
end

local BINPREC = {
  ["or"] = { 1, false }, ["and"] = { 2, false },
  ["<"] = { 3, false }, [">"] = { 3, false }, ["<="] = { 3, false },
  [">="] = { 3, false }, ["~="] = { 3, false }, ["=="] = { 3, false },
  ["|"] = { 4, false }, ["~"] = { 5, false }, ["&"] = { 6, false },
  ["<<"] = { 7, false }, [">>"] = { 7, false },
  [".."] = { 8, true },
  ["+"] = { 9, false }, ["-"] = { 9, false },
  ["*"] = { 10, false }, ["/"] = { 10, false }, ["//"] = { 10, false }, ["%"] = { 10, false },
  ["^"] = { 12, true },
}

function Parser:parse_expr(min_prec)
  min_prec = min_prec or 1
  local left = self:parse_unary()
  while true do
    local t = self:peek()
    local info = t and BINPREC[t.text]
    if not info or info[1] < min_prec then break end
    self.pos = self.pos + 1
    local next_min = info[2] and info[1] or (info[1] + 1)
    local right = self:parse_expr(next_min)
    left = { kind = "binary", op = t.text, left = left, right = right }
  end
  return left
end

function Parser:parse_unary()
  local t = self:peek()
  if t and (t.text == "not" or t.text == "-" or t.text == "#" or t.text == "~") then
    self.pos = self.pos + 1
    return { kind = "unary", op = t.text, expr = self:parse_expr(11) }
  end
  return self:parse_simple()
end

function Parser:parse_args()
  if self:at("(") then
    self:accept("(")
    local args = {}
    if not self:at(")") then args = self:parse_expr_list() end
    self:expect(")")
    return args
  elseif self:peek() and (self:peek().kind == "string" or self:peek().kind == "interp") then
    local t = self:peek()
    self.pos = self.pos + 1
    return { { kind = t.kind == "interp" and "interp" or "literal", text = t.text } }
  elseif self:at("{") then
    return { self:parse_table() }
  end
  error("cff: expected call arguments near '" .. (self:peek() and self:peek().text or "<eof>") .. "'")
end

function Parser:parse_suffixes(base)
  local suffixes = {}
  while true do
    if self:at(".") then
      self:accept(".")
      local name = self:parse_name()
      suffixes[#suffixes + 1] = { kind = "field", name = name }
    elseif self:at("[") then
      self:accept("[")
      local key = self:parse_expr()
      self:expect("]")
      suffixes[#suffixes + 1] = { kind = "index", expr = key }
    elseif self:at(":") then
      self:accept(":")
      local name = self:parse_name()
      local args = self:parse_args()
      suffixes[#suffixes + 1] = { kind = "method", name = name, args = args }
    elseif self:at("(") or self:at("{")
        or (self:peek() and (self:peek().kind == "string" or self:peek().kind == "interp")) then
      local args = self:parse_args()
      suffixes[#suffixes + 1] = { kind = "call", args = args }
    elseif self:at("::") then
      self:accept("::")
      local typ = self:parse_type()
      suffixes[#suffixes + 1] = { kind = "assert", typ = typ }
    else
      break
    end
  end
  if #suffixes == 0 then return base end
  return { kind = "suffix", base = base, suffixes = suffixes }
end

function Parser:parse_prefixexp()
  local t = self:peek()
  local base
  if t and t.text == "(" then
    self:accept("(")
    local inner = self:parse_expr()
    self:expect(")")
    base = { kind = "paren", expr = inner }
  elseif t and t.kind == "name" then
    self.pos = self.pos + 1
    base = { kind = "name", name = t.text }
  else
    error("cff: expected expression near '" .. (t and t.text or "<eof>") .. "'")
  end
  return self:parse_suffixes(base)
end

function Parser:parse_table()
  self:expect("{")
  local fields = {}
  while not self:at("}") do
    if self:at("[") then
      self:accept("[")
      local key = self:parse_expr()
      self:expect("]")
      self:expect("=")
      local val = self:parse_expr()
      fields[#fields + 1] = { kind = "indexed", key = key, value = val }
    elseif self:peek() and self:peek().kind == "name" and self:peek(1) and self:peek(1).text == "=" then
      local name = self:parse_name()
      self:expect("=")
      local val = self:parse_expr()
      fields[#fields + 1] = { kind = "named", name = name, value = val }
    else
      local val = self:parse_expr()
      fields[#fields + 1] = { kind = "array", value = val }
    end
    if self:at(",") or self:at(";") then
      self:accept(self:peek().text)
    else
      break
    end
  end
  self:expect("}")
  return { kind = "table", fields = fields }
end

function Parser:parse_funcbody()
  self:expect("(")
  local params = {}
  local vararg = false
  local vararg_typ
  while not self:at(")") do
    if self:at("...") then
      self:accept("...")
      vararg = true
      if self:at(":") then
        self:accept(":")
        vararg_typ = self:parse_type()
      end
    else
      local name = self:parse_name()
      local typ
      if self:at(":") then
        self:accept(":")
        typ = self:parse_type()
      end
      params[#params + 1] = { name = name, typ = typ }
    end
    if not self:accept(",") then break end
  end
  self:expect(")")
  local rettype
  if self:at(":") then
    self:accept(":")
    rettype = self:parse_type()
  end
  local body = self:parse_block({ ["end"] = true })
  self:expect("end")
  return { params = params, vararg = vararg, vararg_typ = vararg_typ, rettype = rettype, body = body }
end

function Parser:parse_simple()
  local t = self:peek()
  if not t then error("cff: unexpected end of input in expression") end
  if t.kind == "number" then
    self.pos = self.pos + 1
    return { kind = "literal", text = t.text }
  elseif t.kind == "string" then
    self.pos = self.pos + 1
    return { kind = "literal", text = t.text }
  elseif t.kind == "interp" then
    self.pos = self.pos + 1
    return { kind = "interp", text = t.text }
  elseif t.text == "nil" or t.text == "true" or t.text == "false" then
    self.pos = self.pos + 1
    return { kind = "literal", text = t.text }
  elseif t.text == "..." then
    self.pos = self.pos + 1
    return { kind = "vararg", text = "..." }
  elseif t.text == "function" then
    self.pos = self.pos + 1
    local fn = self:parse_funcbody()
    return { kind = "function", func = fn }
  elseif t.text == "{" then
    return self:parse_table()
  elseif t.text == "if" then
    self.pos = self.pos + 1
    local clauses = {}
    local cond = self:parse_expr()
    self:expect("then")
    local value = self:parse_expr()
    clauses[#clauses + 1] = { cond = cond, value = value }
    while self:accept("elseif") do
      local c = self:parse_expr()
      self:expect("then")
      local v = self:parse_expr()
      clauses[#clauses + 1] = { cond = c, value = v }
    end
    self:expect("else")
    local else_ = self:parse_expr()
    return { kind = "ifexpr", clauses = clauses, else_ = else_ }
  elseif t.kind == "name" or t.text == "(" then
    return self:parse_prefixexp()
  end
  error("cff: unexpected token '" .. t.text .. "' in expression")
end

function Parser:parse_statement()
  local t = self:peek()
  if not t then error("cff: unexpected eof") end
  local w = t.text
  if w == ";" then
    self.pos = self.pos + 1
    return { kind = "raw", raw = ";" }
  elseif w == "if" then
    self.pos = self.pos + 1
    local clauses = {}
    local cond = self:parse_expr()
    self:expect("then")
    local block = self:parse_block({ ["elseif"] = true, ["else"] = true, ["end"] = true })
    clauses[#clauses + 1] = { cond = cond, block = block }
    while self:accept("elseif") do
      local c = self:parse_expr()
      self:expect("then")
      local b = self:parse_block({ ["elseif"] = true, ["else"] = true, ["end"] = true })
      clauses[#clauses + 1] = { cond = c, block = b }
    end
    local else_
    if self:accept("else") then
      else_ = self:parse_block({ ["end"] = true })
    end
    self:expect("end")
    return { kind = "if", clauses = clauses, else_ = else_ }
  elseif w == "while" then
    self.pos = self.pos + 1
    local cond = self:parse_expr()
    self:expect("do")
    local block = self:parse_block({ ["end"] = true })
    self:expect("end")
    return { kind = "while", cond = cond, block = block }
  elseif w == "repeat" then
    self.pos = self.pos + 1
    local block = self:parse_block({ ["until"] = true })
    self:expect("until")
    local cond = self:parse_expr()
    return { kind = "repeat", block = block, cond = cond }
  elseif w == "do" then
    self.pos = self.pos + 1
    local block = self:parse_block({ ["end"] = true })
    self:expect("end")
    return { kind = "do", block = block }
  elseif w == "for" then
    self.pos = self.pos + 1
    local names = {}
    while true do
      local name = self:parse_name()
      local typ
      if self:at(":") then
        self:accept(":")
        typ = self:parse_type()
      end
      names[#names + 1] = { name = name, typ = typ }
      if self:accept(",") then
        -- continue namelist
      else
        break
      end
    end
    if self:accept("=") then
      if #names ~= 1 then error("cff: numeric for must have one variable") end
      local start = self:parse_expr()
      self:expect(",")
      local stop = self:parse_expr()
      local step
      if self:accept(",") then step = self:parse_expr() end
      self:expect("do")
      local block = self:parse_block({ ["end"] = true })
      self:expect("end")
      return { kind = "fornum", var = names[1], start = start, stop = stop, step = step, block = block }
    else
      self:expect("in")
      local exprs = self:parse_expr_list()
      self:expect("do")
      local block = self:parse_block({ ["end"] = true })
      self:expect("end")
      return { kind = "forin", vars = names, exprs = exprs, block = block }
    end
  elseif w == "function" then
    self.pos = self.pos + 1
    local base = self:parse_name()
    local fields = {}
    while self:accept(".") do
      fields[#fields + 1] = self:parse_name()
    end
    local method
    if self:accept(":") then method = self:parse_name() end
    local func = self:parse_funcbody()
    return { kind = "funcdecl", target = { base = base, fields = fields, method = method }, func = func }
  elseif w == "local" then
    self.pos = self.pos + 1
    if self:accept("function") then
      local name = self:parse_name()
      local func = self:parse_funcbody()
      return { kind = "localfunc", name = name, func = func }
    end
    local names = {}
    while true do
      local name = self:parse_name()
      local typ
      if self:at(":") then
        self:accept(":")
        typ = self:parse_type()
      end
      names[#names + 1] = { name = name, typ = typ }
      if not self:accept(",") then break end
    end
    local exprs = {}
    if self:accept("=") then exprs = self:parse_expr_list() end
    return { kind = "local", names = names, exprs = exprs }
  elseif w == "return" then
    self.pos = self.pos + 1
    local exprs = {}
    local nt = self:peek()
    if nt and nt.text ~= ";" and nt.text ~= "end" and nt.text ~= "else"
        and nt.text ~= "elseif" and nt.text ~= "until" then
      exprs = self:parse_expr_list()
    end
    self:accept(";")
    return { kind = "return", exprs = exprs }
  elseif w == "break" then
    self.pos = self.pos + 1
    return { kind = "break" }
  elseif w == "continue" then
    self.pos = self.pos + 1
    return { kind = "continue" }
  elseif w == "goto" then
    self.pos = self.pos + 1
    local name = self:parse_name()
    return { kind = "raw", raw = "goto " .. name }
  elseif w == "::" then
    self.pos = self.pos + 1
    local name = self:parse_name()
    self:expect("::")
    return { kind = "raw", raw = "::" .. name .. "::" }
  elseif (w == "type" or w == "export") then
    local p1, p2 = self:peek(1), self:peek(2)
    local is_alias = (w == "export" and p1 and p1.text == "type")
      or (w == "type" and p1 and p1.kind == "name" and p2
          and (p2.text == "=" or p2.text == "<"))
    if is_alias then
      local export = self:accept("export")
      self:expect("type")
      local name = self:parse_name()
      local gen_parts = {}
      if self:at("<") then
        local depth = 0
        repeat
          local x = self:peek()
          if not x then error("cff: unterminated type generic") end
          self.pos = self.pos + 1
          gen_parts[#gen_parts + 1] = x.text
          if x.text == "<" then depth = depth + 1
          elseif x.text == "<<" then depth = depth + 2
          elseif x.text == ">" then depth = depth - 1
          elseif x.text == ">>" then depth = depth - 2 end
        until depth <= 0
      end
      self:expect("=")
      local rhs = self:parse_type()
      local raw = (export and "export " or "") .. "type " .. name
        .. (#gen_parts > 0 and raw_join(gen_parts) or "") .. "=" .. rhs
      return { kind = "typealias", raw = raw }
    end
  end
  -- Expression statement / assignment.
  local first = self:parse_prefixexp()
  local op = self:peek() and self:peek().text
  if self:at(",") or op == "=" or op == "+=" or op == "-=" or op == "*="
      or op == "/=" or op == "//=" or op == "%=" or op == "^=" or op == "..=" then
    local lhs = { first }
    while self:accept(",") do
      lhs[#lhs + 1] = self:parse_prefixexp()
    end
    local aop = self:peek() and self:peek().text
    if not aop or not (aop == "=" or aop == "+=" or aop == "-=" or aop == "*="
        or aop == "/=" or aop == "//=" or aop == "%=" or aop == "^=" or aop == "..=") then
      error("cff: expected assignment operator near '" .. (aop or "<eof>") .. "'")
    end
    self.pos = self.pos + 1
    local rhs = self:parse_expr_list()
    return { kind = "assign", lhs = lhs, op = aop, rhs = rhs }
  elseif op == "::" then
    -- A call/expression statement with a Luau type assertion.
    local suffixes = { { kind = "assert", typ = (function() self:accept("::"); return self:parse_type() end)() } }
    if first.kind == "suffix" then
      for _, s in ipairs(suffixes) do first.suffixes[#first.suffixes + 1] = s end
    else
      first = { kind = "suffix", base = first, suffixes = suffixes }
    end
    return { kind = "call", expr = first }
  end
  return { kind = "call", expr = first }
end

function Parser:parse_block(stops)
  local stmts = {}
  while true do
    local t = self:peek()
    if not t then break end
    if stops[t.text] then break end
    if t.text == ";" then
      self.pos = self.pos + 1
    else
      local s = self:parse_statement()
      if not (s.kind == "raw" and s.raw == ";") then
        stmts[#stmts + 1] = s
      end
    end
  end
  return { kind = "block", stmts = stmts }
end

function Parser:parse_chunk()
  local block = self:parse_block({})
  if self:peek() then error("cff: unexpected trailing token '" .. self:peek().text .. "'") end
  return block
end

-- --------------------------------------------------------------------- PRNG
local function rng_new(seed)
  seed = seed & 0x7FFFFFFFFFFFFFFF
  if seed == 0 then seed = 0x2545F4914F6CDD1D end
  return { state = seed }
end

local function rng_next(r)
  local x = r.state
  x = x ~ (x << 13)
  x = x ~ (x >> 7)
  x = x ~ (x << 17)
  r.state = x & 0x7FFFFFFFFFFFFFFF
  return r.state
end

local function rng_int(r, n)
  if n <= 0 then return 0 end
  return rng_next(r) % n
end

local function rng_range(r, a, b)
  return a + rng_int(r, b - a + 1)
end

local LETTERS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"

local function new_allocator(seed, used)
  local a = { rng = rng_new(seed), used = used or {} }
  function a:new_name()
    while true do
      local parts = { "_cff" }
      for _ = 1, 5 do
        local k = rng_int(self.rng, #LETTERS) + 1
        parts[#parts + 1] = LETTERS:sub(k, k)
      end
      local s = table.concat(parts)
      if not self.used[s] and not KEYWORDS[s] then
        self.used[s] = true
        return s
      end
    end
  end
  function a:new_state_id(ids)
    while true do
      local v = rng_range(self.rng, 0x1000, 0xFFFFFF)
      if not ids[v] then
        ids[v] = true
        return v
      end
    end
  end
  return a
end

-- ------------------------------------------------------------- interpolation
local function find_matching_brace(s, start_i)
  local depth = 1
  local j = start_i + 1
  local quote
  while j <= #s do
    local c = s:sub(j, j)
    if quote then
      if c == "\\" then
        j = j + 1
      elseif c == quote then
        quote = nil
      end
    elseif c == "'" or c == '"' or c == "`" then
      quote = c
    elseif c == "{" then
      depth = depth + 1
    elseif c == "}" then
      depth = depth - 1
      if depth == 0 then return j end
    end
    j = j + 1
  end
  error("cff: unterminated interpolation expression")
end

local function find_format_colon(s)
  local depth = 0
  local quote
  local i = 1
  local best
  while i <= #s do
    local c = s:sub(i, i)
    if quote then
      if c == "\\" then i = i + 1
      elseif c == quote then quote = nil end
    elseif c == "'" or c == '"' or c == "`" then
      quote = c
    elseif c == "(" or c == "[" or c == "{" then
      depth = depth + 1
    elseif c == ")" or c == "]" or c == "}" then
      depth = depth - 1
    elseif c == ":" and depth == 0 then
      if s:sub(i + 1, i + 1) ~= ":" and s:sub(i - 1, i - 1) ~= ":" then
        if not best then best = i end
      end
    end
    i = i + 1
  end
  return best
end

local function parse_expr_text(text)
  local p = new_parser(tokenize(text))
  local e = p:parse_expr()
  if p:peek() then
    error("cff: trailing token in interpolation near '" .. p:peek().text .. "'")
  end
  return e
end

local function split_interp(raw)
  local inner = raw:sub(2, raw:sub(-1) == "`" and -2 or -1)
  local parts = {}
  local buf = {}
  local function flush()
    if #buf > 0 then
      parts[#parts + 1] = { kind = "raw", text = table.concat(buf) }
      buf = {}
    end
  end
  local i = 1
  while i <= #inner do
    local c = inner:sub(i, i)
    if c == "\\" then
      buf[#buf + 1] = inner:sub(i, i + 1)
      i = i + 2
    elseif c == "{" then
      flush()
      local j = find_matching_brace(inner, i)
      local exprtext = inner:sub(i + 1, j - 1)
      local ok, node = pcall(parse_expr_text, exprtext)
      local suffix = ""
      if not ok then
        local colon = find_format_colon(exprtext)
        if not colon then error(node) end
        suffix = exprtext:sub(colon)
        node = parse_expr_text(exprtext:sub(1, colon - 1))
      end
      parts[#parts + 1] = { kind = "expr", node = node, suffix = suffix }
      i = j + 1
    else
      buf[#buf + 1] = c
      i = i + 1
    end
  end
  flush()
  return parts
end

-- ------------------------------------------------------------------ resolver
local function lookup(env, name)
  for i = #env, 1, -1 do
    local v = env[i][name]
    if v then return v end
  end
  return nil
end

local function push_scope(env) env[#env + 1] = {} end
local function pop_scope(env) env[#env] = nil end

local resolve_block, resolve_stmt, resolve_expr, resolve_func

function resolve_expr(e, env, A)
  local k = e.kind
  if k == "name" then
    local u = lookup(env, e.name)
    if u then e.name = u end
  elseif k == "literal" or k == "vararg" then
    -- unchanged
  elseif k == "binary" then
    resolve_expr(e.left, env, A)
    resolve_expr(e.right, env, A)
  elseif k == "unary" then
    resolve_expr(e.expr, env, A)
  elseif k == "paren" then
    resolve_expr(e.expr, env, A)
  elseif k == "function" then
    resolve_func(e.func, env, A, false)
  elseif k == "table" then
    for _, f in ipairs(e.fields) do
      if f.kind == "indexed" then
        resolve_expr(f.key, env, A)
        resolve_expr(f.value, env, A)
      else
        resolve_expr(f.value, env, A)
      end
    end
  elseif k == "suffix" then
    resolve_expr(e.base, env, A)
    for _, s in ipairs(e.suffixes) do
      if s.kind == "index" then
        resolve_expr(s.expr, env, A)
      elseif s.kind == "call" or s.kind == "method" then
        for _, arg in ipairs(s.args) do resolve_expr(arg, env, A) end
      end
    end
  elseif k == "ifexpr" then
    for _, c in ipairs(e.clauses) do
      resolve_expr(c.cond, env, A)
      resolve_expr(c.value, env, A)
    end
    resolve_expr(e.else_, env, A)
  elseif k == "interp" then
    local parts = split_interp(e.text)
    for _, p in ipairs(parts) do
      if p.kind == "expr" then resolve_expr(p.node, env, A) end
    end
    e.parts = parts
  else
    error("cff: cannot resolve expression kind " .. tostring(k))
  end
end

function resolve_func(func, env, A, is_method)
  push_scope(env)
  if is_method then env[#env]["self"] = "self" end
  for _, p in ipairs(func.params) do
    local unique = A:new_name()
    env[#env][p.name] = unique
    p.name = unique
  end
  resolve_block(func.body, env, A)
  pop_scope(env)
end

function resolve_stmt(s, env, A)
  local k = s.kind
  if k == "local" then
    for _, e in ipairs(s.exprs) do resolve_expr(e, env, A) end
    for _, n in ipairs(s.names) do
      local unique = A:new_name()
      env[#env][n.name] = unique
      n.name = unique
    end
  elseif k == "localfunc" then
    local unique = A:new_name()
    env[#env][s.name] = unique
    s.name = unique
    resolve_func(s.func, env, A, false)
  elseif k == "funcdecl" then
    local u = lookup(env, s.target.base)
    if u then s.target.base = u end
    resolve_func(s.func, env, A, s.target.method ~= nil)
  elseif k == "assign" then
    for _, e in ipairs(s.lhs) do resolve_expr(e, env, A) end
    for _, e in ipairs(s.rhs) do resolve_expr(e, env, A) end
  elseif k == "call" then
    resolve_expr(s.expr, env, A)
  elseif k == "return" then
    for _, e in ipairs(s.exprs) do resolve_expr(e, env, A) end
  elseif k == "if" then
    for _, c in ipairs(s.clauses) do
      resolve_expr(c.cond, env, A)
      resolve_block(c.block, env, A)
    end
    if s.else_ then resolve_block(s.else_, env, A) end
  elseif k == "while" then
    resolve_expr(s.cond, env, A)
    resolve_block(s.block, env, A)
  elseif k == "repeat" then
    -- Locals declared in a repeat body are visible in the until condition.
    push_scope(env)
    for _, st in ipairs(s.block.stmts) do resolve_stmt(st, env, A) end
    resolve_expr(s.cond, env, A)
    pop_scope(env)
  elseif k == "do" then
    resolve_block(s.block, env, A)
  elseif k == "fornum" then
    resolve_expr(s.start, env, A)
    resolve_expr(s.stop, env, A)
    if s.step then resolve_expr(s.step, env, A) end
    push_scope(env)
    local unique = A:new_name()
    env[#env][s.var.name] = unique
    s.var.name = unique
    resolve_block(s.block, env, A)
    pop_scope(env)
  elseif k == "forin" then
    for _, e in ipairs(s.exprs) do resolve_expr(e, env, A) end
    push_scope(env)
    for _, v in ipairs(s.vars) do
      local unique = A:new_name()
      env[#env][v.name] = unique
      v.name = unique
    end
    resolve_block(s.block, env, A)
    pop_scope(env)
  elseif k == "break" or k == "continue" or k == "raw" or k == "typealias" then
    -- unchanged
  else
    error("cff: cannot resolve statement kind " .. tostring(k))
  end
end

function resolve_block(block, env, A)
  push_scope(env)
  for _, s in ipairs(block.stmts) do resolve_stmt(s, env, A) end
  pop_scope(env)
end

-- --------------------------------------------------------------- rendering
local Flattener = {}
Flattener.__index = Flattener

local CFF_STYLES = { "branch", "repeat", "guarded" }
local CFF_STYLE_SET = { branch = true, ["repeat"] = true, guarded = true }

local function new_flattener(A, opts)
  opts = opts or {}
  local style = opts.style or "branch"
  assert(style == "auto" or CFF_STYLE_SET[style],
    "cff: unknown dispatcher style " .. tostring(style))
  local self = setmetatable({
    A = A,
    opts = opts,
    style = style,
    dead = (opts.dead ~= false),
    rng = rng_new(((opts.seed or 1) ~ 0x9e3779b97f4a7c15) & 0x7FFFFFFFFFFFFFFF),
    stats = { scopes = 0, states = 0, hoisted = 0, style = style },
  }, Flattener)
  if style == "auto" then
    self.style = CFF_STYLES[rng_int(self.rng, #CFF_STYLES) + 1]
    self.stats.style = self.style
  end
  return self
end

local function fmt_id(id) return string.format("0x%X", id) end

function Flattener:render_expr(e)
  local k = e.kind
  if k == "name" then
    return e.name
  elseif k == "literal" then
    return e.text
  elseif k == "vararg" then
    return "..."
  elseif k == "binary" then
    return "(" .. self:render_expr(e.left) .. " " .. e.op .. " " .. self:render_expr(e.right) .. ")"
  elseif k == "unary" then
    return "(" .. e.op .. " " .. self:render_expr(e.expr) .. ")"
  elseif k == "paren" then
    return "(" .. self:render_expr(e.expr) .. ")"
  elseif k == "function" then
    return self:render_function(e.func)
  elseif k == "table" then
    local parts = {}
    for _, f in ipairs(e.fields) do
      if f.kind == "named" then
        parts[#parts + 1] = f.name .. " = " .. self:render_expr(f.value)
      elseif f.kind == "indexed" then
        parts[#parts + 1] = "[" .. self:render_expr(f.key) .. "] = " .. self:render_expr(f.value)
      else
        parts[#parts + 1] = self:render_expr(f.value)
      end
    end
    return "{" .. table.concat(parts, ", ") .. "}"
  elseif k == "suffix" then
    local out = { self:render_expr(e.base) }
    for _, s in ipairs(e.suffixes) do
      if s.kind == "field" then
        out[#out + 1] = "." .. s.name
      elseif s.kind == "index" then
        out[#out + 1] = "[" .. self:render_expr(s.expr) .. "]"
      elseif s.kind == "call" then
        local args = {}
        for _, a in ipairs(s.args) do args[#args + 1] = self:render_expr(a) end
        out[#out + 1] = "(" .. table.concat(args, ", ") .. ")"
      elseif s.kind == "method" then
        local args = {}
        for _, a in ipairs(s.args) do args[#args + 1] = self:render_expr(a) end
        out[#out + 1] = ":" .. s.name .. "(" .. table.concat(args, ", ") .. ")"
      elseif s.kind == "assert" then
        out[#out + 1] = " :: " .. s.typ
      end
    end
    return table.concat(out)
  elseif k == "ifexpr" then
    local parts = {}
    for i, c in ipairs(e.clauses) do
      parts[#parts + 1] = (i == 1 and "if " or "elseif ") .. self:render_expr(c.cond)
        .. " then " .. self:render_expr(c.value)
    end
    parts[#parts + 1] = "else " .. self:render_expr(e.else_)
    return "(" .. table.concat(parts, " ") .. ")"
  elseif k == "interp" then
    local out = { "`" }
    for _, p in ipairs(e.parts or {}) do
      if p.kind == "raw" then
        out[#out + 1] = p.text
      else
        out[#out + 1] = "{" .. self:render_expr(p.node) .. p.suffix .. "}"
      end
    end
    out[#out + 1] = "`"
    return table.concat(out)
  end
  error("cff: cannot render expression kind " .. tostring(k))
end

function Flattener:render_params(func)
  local parts = {}
  for _, p in ipairs(func.params) do
    parts[#parts + 1] = p.name .. (p.typ and (": " .. p.typ) or "")
  end
  if func.vararg then
    parts[#parts + 1] = "..." .. (func.vararg_typ and (": " .. func.vararg_typ) or "")
  end
  return table.concat(parts, ", ")
end

function Flattener:render_function(func)
  local ret = func.rettype and (": " .. func.rettype) or ""
  local body = self:flatten_scope(func.body, { loop_type = nil })
  return "function(" .. self:render_params(func) .. ")" .. ret .. "\n" .. body .. "\nend"
end

function Flattener:render_funcdecl(s)
  local target = { s.target.base }
  for _, f in ipairs(s.target.fields) do target[#target + 1] = "." .. f end
  if s.target.method then target[#target + 1] = ":" .. s.target.method end
  local ret = s.func.rettype and (": " .. s.func.rettype) or ""
  local body = self:flatten_scope(s.func.body, { loop_type = nil })
  return "function " .. table.concat(target) .. "(" .. self:render_params(s.func) .. ")"
    .. ret .. "\n" .. body .. "\nend"
end

function Flattener:render_loop_statement(s)
  if s.kind == "while" then
    local body = self:flatten_scope(s.block, { loop_type = "while" })
    return "while " .. self:render_expr(s.cond) .. " do\n" .. body .. "\nend"
  elseif s.kind == "repeat" then
    return self:transform_repeat(s)
  elseif s.kind == "fornum" then
    local v = s.var.name .. (s.var.typ and (": " .. s.var.typ) or "")
    local body = self:flatten_scope(s.block, { loop_type = "for" })
    local parts = { v, " = ", self:render_expr(s.start), ", ", self:render_expr(s.stop) }
    if s.step then
      parts[#parts + 1] = ", "
      parts[#parts + 1] = self:render_expr(s.step)
    end
    parts[#parts + 1] = " do\n" .. body .. "\nend"
    return "for " .. table.concat(parts)
  elseif s.kind == "forin" then
    local vars = {}
    for _, v in ipairs(s.vars) do
      vars[#vars + 1] = v.name .. (v.typ and (": " .. v.typ) or "")
    end
    local exprs = {}
    for _, e in ipairs(s.exprs) do exprs[#exprs + 1] = self:render_expr(e) end
    local body = self:flatten_scope(s.block, { loop_type = "for" })
    return "for " .. table.concat(vars, ", ") .. " in " .. table.concat(exprs, ", ")
      .. " do\n" .. body .. "\nend"
  end
  error("cff: render_loop_statement on " .. tostring(s.kind))
end

function Flattener:new_state_scope(ctx)
  local S = {
    states = {},
    ids = {},
    hoisted = {},
    hoisted_set = {},
    pre = {},
    ctx = ctx or {},
    svar = self.A:new_name(),
    used_break = false,
    used_continue = false,
  }
  S.done = self.A:new_state_id(S.ids)
  S.brk = self.A:new_state_id(S.ids)
  S.cont = self.A:new_state_id(S.ids)
  self.stats.scopes = self.stats.scopes + 1
  return S
end

function Flattener:add_state(S, code, forced_id)
  local id = forced_id or self.A:new_state_id(S.ids)
  if not S.ids[id] then S.ids[id] = true end
  S.states[#S.states + 1] = { id = id, code = code }
  self.stats.states = self.stats.states + 1
  return id
end

function Flattener:add_dead_state(S)
  if not self.dead or #S.states == 0 then return end
  local id = self.A:new_state_id(S.ids)
  local k = rng_range(self.rng, 17, 9999)
  local code = S.svar .. " = (" .. S.svar .. " + " .. k .. ") - " .. S.svar
    .. "; " .. S.svar .. " = " .. fmt_id(id) .. "; break"
  self:add_state(S, code, id)
end

function Flattener:add_hoisted(S, name, typ)
  if not S.hoisted_set[name] then
    S.hoisted_set[name] = true
    S.hoisted[#S.hoisted + 1] = { name = name, typ = typ }
    self.stats.hoisted = self.stats.hoisted + 1
  end
end

function Flattener:render_dispatcher(S, entry)
  local out = {}
  if #S.hoisted > 0 then
    local parts = {}
    for _, h in ipairs(S.hoisted) do
      parts[#parts + 1] = h.name .. (h.typ and (": " .. h.typ) or "")
    end
    out[#out + 1] = "local " .. table.concat(parts, ", ")
  end
  if S.global then
    out[#out + 1] = S.svar .. " = " .. fmt_id(entry)
  else
    out[#out + 1] = "local " .. S.svar .. " = " .. fmt_id(entry)
  end
  if self.style == "repeat" then
    out[#out + 1] = "repeat"
  elseif self.style == "guarded" then
    out[#out + 1] = "while " .. S.svar .. " ~= " .. fmt_id(S.done) .. " do"
  else
    out[#out + 1] = "while true do"
  end
  local order = {}
  for i, st in ipairs(S.states) do order[i] = st end
  for i = #order, 2, -1 do
    local j = rng_int(self.rng, i) + 1
    order[i], order[j] = order[j], order[i]
  end
  for i, st in ipairs(order) do
    local kw = (i == 1) and "if " or "elseif "
    out[#out + 1] = kw .. S.svar .. " == " .. fmt_id(st.id) .. " then\n" .. st.code
  end
  if self.style == "guarded" then
    out[#out + 1] = "else " .. S.svar .. " = " .. fmt_id(S.done) .. " end"
  else
    out[#out + 1] = "else break end"
  end
  if self.style == "repeat" then
    out[#out + 1] = "until false"
  else
    out[#out + 1] = "end"
  end
  return out
end

function Flattener:_compile_block(S, block, next_id, ctx)
  local nid = next_id
  for i = #block.stmts, 1, -1 do
    nid = self:_compile_stmt(S, block.stmts[i], nid, ctx)
  end
  return nid
end

function Flattener:_compile_stmt(S, s, next_id, ctx)
  local sv = S.svar
  local k = s.kind
  local function simple(code)
    if code == nil or code == "" then return next_id end
    return self:add_state(S, code .. "; " .. sv .. " = " .. fmt_id(next_id))
  end

  if k == "local" then
    for _, n in ipairs(s.names) do self:add_hoisted(S, n.name, n.typ) end
    if #s.exprs == 0 then return next_id end
    local lhs, rhs = {}, {}
    for _, n in ipairs(s.names) do lhs[#lhs + 1] = n.name end
    for _, e in ipairs(s.exprs) do rhs[#rhs + 1] = self:render_expr(e) end
    return simple(table.concat(lhs, ", ") .. " = " .. table.concat(rhs, ", "))
  elseif k == "localfunc" then
    self:add_hoisted(S, s.name, nil)
    return simple(s.name .. " = " .. self:render_function(s.func))
  elseif k == "funcdecl" then
    return simple(self:render_funcdecl(s))
  elseif k == "assign" then
    local lhs, rhs = {}, {}
    for _, e in ipairs(s.lhs) do lhs[#lhs + 1] = self:render_expr(e) end
    for _, e in ipairs(s.rhs) do rhs[#rhs + 1] = self:render_expr(e) end
    return simple(table.concat(lhs, ", ") .. " " .. s.op .. " " .. table.concat(rhs, ", "))
  elseif k == "call" then
    return simple(self:render_expr(s.expr))
  elseif k == "return" then
    local exprs = {}
    for _, e in ipairs(s.exprs) do exprs[#exprs + 1] = self:render_expr(e) end
    local ret = #exprs > 0 and ("return " .. table.concat(exprs, ", ")) or "return"
    return self:add_state(S, sv .. " = nil; " .. ret)
  elseif k == "break" then
    S.used_break = true
    return self:add_state(S, sv .. " = " .. fmt_id(S.brk) .. "; break")
  elseif k == "continue" then
    if ctx and ctx.loop_type == "repeat" then
      S.used_continue = true
      return self:add_state(S, sv .. " = " .. fmt_id(S.done) .. "; break")
    elseif ctx and (ctx.loop_type == "while" or ctx.loop_type == "for") then
      S.used_continue = true
      return self:add_state(S, sv .. " = " .. fmt_id(S.cont) .. "; break")
    end
    error("cff: continue outside a loop")
  elseif k == "if" then
    local entries = {}
    for _, cl in ipairs(s.clauses) do
      entries[#entries + 1] = {
        cond = cl.cond,
        entry = self:_compile_block(S, cl.block, next_id, ctx),
      }
    end
    local else_entry = s.else_ and self:_compile_block(S, s.else_, next_id, ctx) or next_id
    local parts = {}
    for i, e in ipairs(entries) do
      parts[#parts + 1] = (i == 1 and "if " or "elseif ") .. self:render_expr(e.cond)
        .. " then " .. sv .. " = " .. fmt_id(e.entry)
    end
    parts[#parts + 1] = "else " .. sv .. " = " .. fmt_id(else_entry) .. " end"
    return self:add_state(S, table.concat(parts, " "))
  elseif k == "do" then
    return self:_compile_block(S, s.block, next_id, ctx)
  elseif k == "while" or k == "repeat" or k == "fornum" or k == "forin" then
    return simple(self:render_loop_statement(s))
  elseif k == "typealias" then
    S.pre[#S.pre + 1] = s.raw
    return next_id
  elseif k == "raw" then
    if s.raw == ";" then return next_id end
    return simple(s.raw)
  end
  error("cff: cannot flatten statement kind " .. tostring(k))
end

function Flattener:flatten_scope(block, ctx)
  local S = self:new_state_scope(ctx)
  local entry = self:_compile_block(S, block, S.done, ctx or {})
  if #S.states == 0 then
    return table.concat(S.pre, "\n")
  end
  S.global = (#S.hoisted >= 250)
  self:add_dead_state(S)
  local out = {}
  for _, p in ipairs(S.pre) do out[#out + 1] = p end
  local disp = self:render_dispatcher(S, entry)
  for _, line in ipairs(disp) do out[#out + 1] = line end
  if ctx and (ctx.loop_type == "while" or ctx.loop_type == "for") then
    if S.used_break then
      local cleanup = S.global and (S.svar .. " = nil; ") or ""
      out[#out + 1] = "if " .. S.svar .. " == " .. fmt_id(S.brk) .. " then " .. cleanup .. "break end"
    end
    if S.used_continue then
      local cleanup = S.global and (S.svar .. " = nil; ") or ""
      out[#out + 1] = "if " .. S.svar .. " == " .. fmt_id(S.cont) .. " then " .. cleanup .. "continue end"
    end
    if S.global then out[#out + 1] = S.svar .. " = nil" end
  elseif S.global then
    out[#out + 1] = S.svar .. " = nil"
  end
  return table.concat(out, "\n")
end

function Flattener:transform_repeat(s)
  local ctx = { loop_type = "repeat" }
  local S = self:new_state_scope(ctx)
  local entry = self:_compile_block(S, s.block, S.done, ctx)
  local cond = self:render_expr(s.cond)
  if #S.states == 0 then return "" end
  S.global = (#S.hoisted >= 250)
  self:add_dead_state(S)
  local out = {}
  for _, p in ipairs(S.pre) do out[#out + 1] = p end
  out[#out + 1] = "while true do"
  local disp = self:render_dispatcher(S, entry)
  for _, line in ipairs(disp) do out[#out + 1] = line end
  local cleanup = S.global and (S.svar .. " = nil; ") or ""
  out[#out + 1] = "if " .. S.svar .. " == " .. fmt_id(S.brk) .. " then " .. cleanup .. "break end"
  if S.global then out[#out + 1] = S.svar .. " = nil" end
  out[#out + 1] = "if " .. cond .. " then break end"
  out[#out + 1] = "end"
  return table.concat(out, "\n")
end

-- ---------------------------------------------------------------------- API
function M.transform(src, opts)
  opts = opts or {}
  local toks = tokenize(src)
  local used = {}
  for _, t in ipairs(toks) do
    if t.kind == "name" then used[t.text] = true end
  end
  for w in pairs(KEYWORDS) do used[w] = true end
  local p = new_parser(toks)
  local block = p:parse_chunk()
  local seed = opts.seed or os.time()
  local A = new_allocator((seed ~ 0x6a09e667f3bcc909) & 0x7FFFFFFFFFFFFFFF, used)
  local env = {}
  resolve_block(block, env, A)
  local F = new_flattener(A, opts)
  local out = F:flatten_scope(block, { loop_type = nil })
  if out ~= "" then out = out .. "\n" end
  return { source = out, stats = F.stats }
end

M._internals = {
  tokenize = tokenize,
  new_parser = new_parser,
  parse_type = Parser.parse_type,
  resolve_block = resolve_block,
  resolve_stmt = resolve_stmt,
  resolve_expr = resolve_expr,
  resolve_func = resolve_func,
}

return M
