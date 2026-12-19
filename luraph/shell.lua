-- Per-build polymorphism for the outer Luraph loader shell.
--
-- Protected builds randomize the loader wrapper just like real v14.7 samples:
-- all loader locals/parameters are alpha-renamed, the initial builtin alias
-- list is shuffled and split across local statements, setup statements and
-- constants are randomized, opaque dead branches are inserted, the anti-dump
-- tail is shuffled, the loader body uses direct/wrap/helper wrapper shapes,
-- and the top-level entry statement uses a seed-selected form matching the two
-- real corpus shapes: `return(function(...) ... end)(...)` or
-- `return({...}):<method>()(...)` (the table-method form used by the other
-- real v14.7 corpus samples).  Neither entry form introduces loadstring.  Blob decoding
-- semantics and the hidden anti-tamper argument wiring are preserved.
--
-- The canonical path never calls this module, so --canonical stays exact.

local M = {}

local cff = require("cff")
local internals = cff._internals

local KEYWORDS = {}
for w in ([[and break do else elseif end false for function goto if in local nil not or
repeat return then true until while continue type export declare]]):gmatch("%S+") do
  KEYWORDS[w] = true
end

local LETTERS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"

local function rng_new(seed)
  seed = seed & 0x7fffffffffffffff
  if seed == 0 then seed = 0x2545F4914F6CDD1D end
  return { state = seed }
end

local function rng_next(r)
  local x = r.state
  x = x ~ (x << 13)
  x = x ~ (x >> 7)
  x = x ~ (x << 17)
  r.state = x & 0x7fffffffffffffff
  return r.state
end

local function rng_int(r, n)
  if n <= 0 then return 0 end
  return rng_next(r) % n
end

local function rng_range(r, a, b)
  return a + rng_int(r, b - a + 1)
end

local function shuffle(rng, list)
  for i = #list, 2, -1 do
    local j = rng_int(rng, i) + 1
    list[i], list[j] = list[j], list[i]
  end
  return list
end

local function new_allocator(rng, used)
  local A = { rng = rng, used = used }
  function A:new_name()
    while true do
      local len = rng_int(self.rng, 3) + 1
      local out = {}
      for i = 1, len do
        local k = rng_int(self.rng, #LETTERS) + 1
        out[i] = LETTERS:sub(k, k)
      end
      local s = table.concat(out)
      if not self.used[s] and not KEYWORDS[s] then
        self.used[s] = true
        return s
      end
    end
  end
  return A
end

-- ---------------------------------------------------------------- renderer
local function render_expr(e)
  local k = e.kind
  if k == "name" then
    return e.name
  elseif k == "literal" or k == "vararg" then
    return e.text
  elseif k == "binary" then
    return "(" .. render_expr(e.left) .. " " .. e.op .. " " .. render_expr(e.right) .. ")"
  elseif k == "unary" then
    local sep = (e.op == "not") and " " or ""
    return "(" .. e.op .. sep .. render_expr(e.expr) .. ")"
  elseif k == "paren" then
    return "(" .. render_expr(e.expr) .. ")"
  elseif k == "function" then
    return "function(" .. render_params(e.func) .. ")" .. render_func_rest(e.func)
  elseif k == "table" then
    local parts = {}
    for _, f in ipairs(e.fields) do
      if f.kind == "named" then
        parts[#parts + 1] = f.name .. "=" .. render_expr(f.value)
      elseif f.kind == "indexed" then
        parts[#parts + 1] = "[" .. render_expr(f.key) .. "]=" .. render_expr(f.value)
      else
        parts[#parts + 1] = render_expr(f.value)
      end
    end
    return "{" .. table.concat(parts, ",") .. "}"
  elseif k == "suffix" then
    local out = { render_expr(e.base) }
    for _, s in ipairs(e.suffixes) do
      if s.kind == "field" then
        out[#out + 1] = "." .. s.name
      elseif s.kind == "index" then
        out[#out + 1] = "[" .. render_expr(s.expr) .. "]"
      elseif s.kind == "call" then
        local args = {}
        for _, a in ipairs(s.args) do args[#args + 1] = render_expr(a) end
        out[#out + 1] = "(" .. table.concat(args, ",") .. ")"
      elseif s.kind == "method" then
        local args = {}
        for _, a in ipairs(s.args) do args[#args + 1] = render_expr(a) end
        out[#out + 1] = ":" .. s.name .. "(" .. table.concat(args, ",") .. ")"
      elseif s.kind == "assert" then
        out[#out + 1] = "::" .. s.typ
      end
    end
    return table.concat(out)
  elseif k == "ifexpr" then
    local parts = {}
    for i, c in ipairs(e.clauses) do
      parts[#parts + 1] = (i == 1 and "if " or "elseif ") .. render_expr(c.cond)
        .. " then " .. render_expr(c.value) .. " "
    end
    parts[#parts + 1] = "else " .. render_expr(e.else_)
    return "(" .. table.concat(parts) .. ")"
  elseif k == "interp" then
    local out = { "`" }
    for _, p in ipairs(e.parts or {}) do
      if p.kind == "raw" then
        out[#out + 1] = p.text
      else
        out[#out + 1] = "{" .. render_expr(p.node) .. p.suffix .. "}"
      end
    end
    out[#out + 1] = "`"
    return table.concat(out)
  end
  error("shell: cannot render expression kind " .. tostring(k))
end

function render_params(func)
  local parts = {}
  for _, p in ipairs(func.params) do
    parts[#parts + 1] = p.name .. (p.typ and (":" .. p.typ) or "")
  end
  if func.vararg then
    parts[#parts + 1] = "..." .. (func.vararg_typ and (":" .. func.vararg_typ) or "")
  end
  return table.concat(parts, ",")
end

function render_block(block)
  local parts = {}
  for _, s in ipairs(block.stmts) do
    local text = render_stmt(s)
    if text ~= "" then parts[#parts + 1] = text end
  end
  if #parts == 0 then return "" end
  return table.concat(parts, ";") .. ";"
end

function render_func_rest(func)
  local ret = func.rettype and (":" .. func.rettype) or ""
  return ret .. " " .. render_block(func.body) .. " end"
end

function render_stmt(s)
  local k = s.kind
  if k == "local" then
    local names = {}
    for _, n in ipairs(s.names) do
      names[#names + 1] = n.name .. (n.typ and (":" .. n.typ) or "")
    end
    local out = "local " .. table.concat(names, ",")
    if #s.exprs > 0 then
      local exprs = {}
      for _, e in ipairs(s.exprs) do exprs[#exprs + 1] = render_expr(e) end
      out = out .. "=" .. table.concat(exprs, ",")
    end
    return out
  elseif k == "localfunc" then
    return "local function " .. s.name .. "(" .. render_params(s.func) .. ")"
      .. render_func_rest(s.func)
  elseif k == "funcdecl" then
    local target = { s.target.base }
    for _, f in ipairs(s.target.fields) do target[#target + 1] = "." .. f end
    if s.target.method then target[#target + 1] = ":" .. s.target.method end
    return "function " .. table.concat(target) .. "(" .. render_params(s.func) .. ")"
      .. render_func_rest(s.func)
  elseif k == "assign" then
    local lhs = {}
    for _, e in ipairs(s.lhs) do lhs[#lhs + 1] = render_expr(e) end
    local rhs = {}
    for _, e in ipairs(s.rhs) do rhs[#rhs + 1] = render_expr(e) end
    return table.concat(lhs, ",") .. s.op .. table.concat(rhs, ",")
  elseif k == "call" then
    return render_expr(s.expr)
  elseif k == "return" then
    if #s.exprs == 0 then return "return" end
    local exprs = {}
    for _, e in ipairs(s.exprs) do exprs[#exprs + 1] = render_expr(e) end
    return "return " .. table.concat(exprs, ",")
  elseif k == "if" then
    local out = {}
    for i, c in ipairs(s.clauses) do
      out[#out + 1] = (i == 1 and "if " or "elseif ") .. render_expr(c.cond)
        .. " then " .. render_block(c.block)
    end
    if s.else_ then out[#out + 1] = "else " .. render_block(s.else_) end
    out[#out + 1] = "end"
    return table.concat(out, " ")
  elseif k == "while" then
    return "while " .. render_expr(s.cond) .. " do " .. render_block(s.block) .. " end"
  elseif k == "repeat" then
    return "repeat " .. render_block(s.block) .. " until " .. render_expr(s.cond)
  elseif k == "do" then
    return "do " .. render_block(s.block) .. " end"
  elseif k == "fornum" then
    local var = s.var.name .. (s.var.typ and (":" .. s.var.typ) or "")
    local out = "for " .. var .. "=" .. render_expr(s.start) .. "," .. render_expr(s.stop)
    if s.step then out = out .. "," .. render_expr(s.step) end
    return out .. " do " .. render_block(s.block) .. " end"
  elseif k == "forin" then
    local vars = {}
    for _, v in ipairs(s.vars) do
      vars[#vars + 1] = v.name .. (v.typ and (":" .. v.typ) or "")
    end
    local exprs = {}
    for _, e in ipairs(s.exprs) do exprs[#exprs + 1] = render_expr(e) end
    return "for " .. table.concat(vars, ",") .. " in " .. table.concat(exprs, ",")
      .. " do " .. render_block(s.block) .. " end"
  elseif k == "break" then
    return "break"
  elseif k == "continue" then
    return "continue"
  elseif k == "typealias" or k == "raw" then
    return s.raw
  end
  error("shell: cannot render statement kind " .. tostring(k))
end

function M.render_chunk(block)
  return render_block(block):gsub(";$", ";")
end

-- ------------------------------------------------------------- AST helpers
local function literal(text)
  return { kind = "literal", text = tostring(text) }
end

local function name_node(name)
  return { kind = "name", name = name }
end

local function make_dead_stmt(rng, tag)
  local a = rng_range(rng, 10000, 99999)
  local b = a + 1 + rng_range(rng, 1, 9999)
  local c = rng_range(rng, 0, 999999)
  return {
    kind = "if",
    clauses = { {
      cond = {
        kind = "binary", op = "==",
        left = literal(a), right = literal(b),
      },
      block = {
        kind = "block",
        stmts = { {
          kind = "local",
          names = { { name = "__shell_dead_" .. tag } },
          exprs = { literal(c) },
        } },
      },
    } },
  }
end

local function add_dead_stmts(rng, block, count, tagbase)
  local n = #block.stmts
  -- Insert only before the final statement (usually return), and never
  -- between a local declaration and its first use in the same expression.
  for i = 1, count do
    local lo = math.min(2, n)
    local pos = rng_range(rng, lo, math.max(lo, n))
    local dead = make_dead_stmt(rng, tagbase .. "_" .. i)
    table.insert(block.stmts, pos, dead)
    n = n + 1
  end
end

local function make_local_stmt(pairs, from, to)
  local names, exprs = {}, {}
  for i = from, to do
    names[#names + 1] = pairs[i][1]
    exprs[#exprs + 1] = pairs[i][2]
  end
  return { kind = "local", names = names, exprs = exprs }
end

local function find_stmt_kind(stmts, kind, nth)
  local seen = 0
  for i, s in ipairs(stmts) do
    if s.kind == kind then
      seen = seen + 1
      if seen == (nth or 1) then return s, i end
    end
  end
  return nil
end

local function find_literal_in(e, target, seen)
  seen = seen or {}
  if type(e) ~= "table" then return end
  if e.kind == "literal" and e.text == target then
    seen[#seen + 1] = e
  end
  for k, v in pairs(e) do
    if k ~= "literal" and type(v) == "table" then
      -- Recurse into child nodes only; skip parent links (there are none).
      find_literal_in(v, target, seen)
    end
  end
  return seen
end

local function safe_level(text)
  local level = 1
  while text:find("]" .. string.rep("=", level) .. "]", 1, true) do
    level = level + 1
  end
  return level
end

local function long_literal(blob)
  local level = safe_level(blob)
  local eq = string.rep("=", level)
  return "[" .. eq .. "[" .. blob .. "]" .. eq .. "]"
end

-- ----------------------------------------------------------- shell transform
local function split_template(s)
  local lph = s:find("LPH>", 1, true)
  local start = (lph and (lph - 10)) or 1
  if start < 1 then start = 1 end
  local i1 = s:find("[=[", start, true)
  assert(i1, "shell: blob1 open marker not found")
  local j1 = s:find("]=]", i1, true)
  assert(j1, "shell: blob1 close marker not found")
  local i2 = s:find("[=[", j1, true)
  assert(i2, "shell: blob2 open marker not found")
  local j2 = s:find("]=]", i2, true)
  assert(j2, "shell: blob2 close marker not found")
  return s:sub(1, i1 - 1), s:sub(j1 + 3, i2 - 1), s:sub(j2 + 3)
end

-- Wrap the random inner loader body in one of several outer call shapes.
-- All shapes are semantically equivalent to the canonical
-- `return(function() body end)()(...)` while changing the visible wrapper
-- structure and the way top-level varargs reach the compiled program.
local function call_expr(base, args)
  return { kind = "suffix", base = base, suffixes = { { kind = "call", args = args or {} } } }
end

local function vararg_expr()
  return { kind = "vararg", text = "..." }
end

local function apply_wrapper_style(block, style, rng)
  local stmt = block.stmts[1]
  local top = stmt.exprs[1]
  assert(top.kind == "suffix" and top.base.kind == "paren"
    and top.base.expr.kind == "function", "shell: return function wrapper not found")
  local inner_expr = top.base.expr
  if style == nil or style == "direct" then
    return "direct"
  elseif style == "auto" then
    local choices = { "direct", "wrap", "helper" }
    style = choices[rng_range(rng, 1, #choices)]
    if style == "direct" then return style end
  end
  local body_stmts = {}
  if style == "wrap" then
    body_stmts[1] = {
      kind = "local",
      names = { { name = "__shell_wrap_result" } },
      exprs = { call_expr({ kind = "paren", expr = inner_expr }, {}) },
    }
    body_stmts[2] = {
      kind = "return",
      exprs = { call_expr(name_node("__shell_wrap_result"), { vararg_expr() }) },
    }
  elseif style == "helper" then
    body_stmts[1] = {
      kind = "local",
      names = { { name = "__shell_wrap_fn" } },
      exprs = { inner_expr },
    }
    body_stmts[2] = {
      kind = "local",
      names = { { name = "__shell_wrap_result" } },
      exprs = { call_expr(name_node("__shell_wrap_fn"), {}) },
    }
    body_stmts[3] = {
      kind = "return",
      exprs = { call_expr(name_node("__shell_wrap_result"), { vararg_expr() }) },
    }
  else
    error("shell: unknown wrapper style " .. tostring(style))
  end
  local wrapper_func = {
    params = {},
    vararg = true,
    body = { kind = "block", stmts = body_stmts },
  }
  stmt.exprs[1] = call_expr(
    { kind = "paren", expr = { kind = "function", func = wrapper_func } },
    { vararg_expr() })
  return style
end

local ENTRY_STYLES = { "return", "table" }
local ENTRY_STYLE_SET = {}
for _, style in ipairs(ENTRY_STYLES) do ENTRY_STYLE_SET[style] = true end

local function fresh_table_key(rng, used)
  while true do
    local len = rng_range(rng, 1, 2)
    local out = {}
    for i = 1, len do
      local k = rng_int(rng, #LETTERS) + 1
      out[i] = LETTERS:sub(k, k)
    end
    local s = table.concat(out)
    if not used[s] and not KEYWORDS[s] then
      used[s] = true
      return s
    end
  end
end

-- Change the top-level entry statement while preserving the exact call
-- semantics of the loader wrapper:
--
--   return(function(...) ... end)(...)
--   return({...}):M()(...)
--
-- The second form mirrors the 403 `return({...})` samples in the real v14.7
-- corpus: a named-field table of methods/values called via `:<method>()(...)`.
-- The loader method returns the loader's callable wrapper and the trailing
-- `(...)` invokes it with the top-level varargs, so it works identically for
-- direct/wrap/helper outer wrapper shapes.  Additional harmless fields vary
-- the table shape per seed.  Neither form uses loadstring.
local function apply_entry_style(block, style, rng)
  if style == nil then style = "auto" end
  if style == "auto" then
    style = ENTRY_STYLES[rng_int(rng, #ENTRY_STYLES) + 1]
  end
  assert(ENTRY_STYLE_SET[style], "shell: unknown entry style " .. tostring(style))
  local stmt = block.stmts[1]
  assert(#block.stmts == 1 and stmt.kind == "return" and #stmt.exprs == 1,
    "shell: unexpected top-level entry statement")
  local top = stmt.exprs[1]
  assert(top.kind == "suffix" and top.base.kind == "paren"
    and top.base.expr.kind == "function", "shell: entry function wrapper not found")
  if style == "return" then
    return style
  elseif style == "table" then
    local used_keys = {}
    local method_name = fresh_table_key(rng, used_keys)
    local inner_fn = {
      kind = "function",
      func = {
        params = {},
        vararg = true,
        body = {
          kind = "block",
          stmts = { { kind = "return", exprs = { top } } },
        },
      },
    }
    local method_fn = {
      kind = "function",
      func = {
        params = { { name = "__shell_table_self" } },
        vararg = true,
        body = {
          kind = "block",
          stmts = { { kind = "return", exprs = { inner_fn } } },
        },
      },
    }
    local fields = {
      { kind = "named", name = method_name, value = method_fn },
    }
    local extras = rng_int(rng, 3)
    for _ = 1, extras do
      local key = fresh_table_key(rng, used_keys)
      local val
      local choice = rng_int(rng, 4)
      if choice == 0 then
        val = literal(tostring(rng_range(rng, 0, 65535)))
      elseif choice == 1 then
        val = literal((rng_int(rng, 2) == 0) and "true" or "false")
      elseif choice == 2 then
        val = literal("nil")
      else
        val = {
          kind = "function",
          func = {
            params = { { name = "__shell_decoy_arg" } },
            body = {
              kind = "block",
              stmts = { { kind = "return", exprs = { name_node("__shell_decoy_arg") } } },
            },
          },
        }
      end
      fields[#fields + 1] = { kind = "named", name = key, value = val }
    end
    shuffle(rng, fields)
    local table_node = { kind = "table", fields = fields }
    stmt.exprs[1] = {
      kind = "suffix",
      base = { kind = "paren", expr = table_node },
      suffixes = {
        { kind = "method", name = method_name, args = {} },
        { kind = "call", args = { vararg_expr() } },
      },
    }
  end
  return style
end

local function new_outer_parts(outer, opts, rng, A)
  local stmts = outer.body.stmts
  assert(#stmts >= 14, "shell: unexpected loader body shape")
  local s1, s2, s3, s4, s5, s6, s7, s8, s9, s10, s11, s12, s13, s14 =
    stmts[1], stmts[2], stmts[3], stmts[4], stmts[5], stmts[6], stmts[7],
    stmts[8], stmts[9], stmts[10], stmts[11], stmts[12], stmts[13], stmts[14]
  assert(s1.kind == "local" and #s1.names == 14 and #s1.exprs == 14,
    "shell: initial loader aliases not found")
  assert(s2.kind == "fornum" and s3.kind == "local" and s4.kind == "do"
    and s5.kind == "assign" and s6.kind == "local" and #s6.names == 2
    and s7.kind == "assign" and s8.kind == "local" and s9.kind == "assign"
    and s10.kind == "assign" and s11.kind == "assign" and s12.kind == "local"
    and s13.kind == "call" and s14.kind == "return",
    "shell: unexpected loader statement layout")

  -- Build alias name/rhs pairs (role associations are by original template
  -- names, which are stable in the canonical loader template).
  local pairs_list = {}
  local role = {}
  for i = 1, 14 do
    local nm = s1.names[i]
    local pair = { nm, s1.exprs[i] }
    pairs_list[#pairs_list + 1] = pair
    role[nm.name] = pair
  end
  local byte_pair = assert(role["U"], "shell: missing string.char alias")
  local table_pair = assert(role["c"], "shell: missing byte table alias")
  local ordered = {}
  for _, p in ipairs(pairs_list) do ordered[#ordered + 1] = p end
  shuffle(rng, ordered)

  -- Split the alias list into one to three local statements.  The first
  -- statement is emitted before the 0..255 byte-table loop (which needs the
  -- char alias and the table alias); remaining chunks are emitted after it
  -- and before the probe block.
  local nchunks = rng_range(rng, 1, 3)
  local sizes = {}
  local remaining = #ordered
  for ci = 1, nchunks do
    if ci == nchunks then
      sizes[ci] = remaining
    else
      local lo = (ci == 1) and 2 or 1
      local hi = remaining - (nchunks - ci)
      local take = rng_range(rng, lo, math.max(lo, hi))
      sizes[ci] = take
      remaining = remaining - take
    end
  end
  local first_size = sizes[1]
  assert(first_size >= 2, "shell: invalid alias split")

  -- Guarantee both required aliases land in the first chunk, then shuffle
  -- that chunk so string.char / {} do not occupy a fixed position.
  for _, required in ipairs({ byte_pair, table_pair }) do
    local idx
    for i = 1, #ordered do
      if ordered[i] == required then idx = i; break end
    end
    assert(idx, "shell: alias pair missing")
    if idx > first_size then
      local other = (required == byte_pair) and table_pair or byte_pair
      local choices = {}
      for i = 1, first_size do
        if ordered[i] ~= other then choices[#choices + 1] = i end
      end
      local swap_at = choices[rng_int(rng, #choices) + 1]
      ordered[idx], ordered[swap_at] = ordered[swap_at], ordered[idx]
    end
  end
  for i = first_size, 2, -1 do
    local j = rng_int(rng, i) + 1
    ordered[i], ordered[j] = ordered[j], ordered[i]
  end

  local chunks = {}
  local idx = 1
  for ci = 1, nchunks do
    local names, exprs = {}, {}
    for j = idx, idx + sizes[ci] - 1 do
      names[#names + 1] = ordered[j][1]
      exprs[#exprs + 1] = ordered[j][2]
    end
    chunks[ci] = { kind = "local", names = names, exprs = exprs }
    idx = idx + sizes[ci]
  end
  assert(idx == #ordered + 1, "shell: alias chunk split mismatch")
  local first_names = {}
  for _, n in ipairs(chunks[1].names) do first_names[#first_names + 1] = n end
  assert(#first_names >= 2, "shell: invalid alias split")

  -- Randomize the loader's environment probe constants.
  local probe_lits = find_literal_in(s4, "20624")
  for _, lit in ipairs(probe_lits) do
    lit.text = tostring(rng_range(rng, 2, 90000))
  end
  local fail_lits = find_literal_in(s4, "20.0")
  for _, lit in ipairs(fail_lits) do
    local fail = rng_range(rng, 6, 40)
    lit.text = string.format("%d.0", fail)
  end

  -- Randomize the chunk-name repeat count "Luraph"..string.rep(" ", N).
  local body_bin = s12.exprs[1]
  local space_lit = nil
  do
    -- s12 RHS: E(X,U,"Luraph"..c(" ",N),nil)
    local call = body_bin and body_bin.suffixes and body_bin.suffixes[1]
    if call and call.kind == "call" then
      local arg3 = call.args[3]
      if arg3 and arg3.kind == "binary" and arg3.op == ".." then
        local rc = arg3.right
        local rcall = rc and rc.suffixes and rc.suffixes[1]
        if rcall and rcall.kind == "call" and #rcall.args >= 2 then
          space_lit = rcall.args[2]
        end
      end
    end
  end
  if space_lit and space_lit.kind == "literal" then
    space_lit.text = tostring(rng_range(rng, 1, 4))
  end

  -- Shuffle the decompressed-container post-processing order (string.rep
  -- assignment vs buffer.fromstring conversion) where safe.
  local post_a, post_b = s10, s11
  if rng_int(rng, 2) == 0 then post_a, post_b = s11, s10 end

  -- Assemble setup statements: chunk1, optional pack alias, byte loop,
  -- remaining chunks, optional pack alias, probe block.
  local setup = {}
  local pack_placed = false
  local function maybe_pack()
    if not pack_placed and rng_int(rng, 3) == 0 then
      setup[#setup + 1] = s3
      pack_placed = true
    end
  end
  setup[#setup + 1] = chunks[1]
  maybe_pack()
  setup[#setup + 1] = s2
  for ci = 2, nchunks do
    maybe_pack()
    setup[#setup + 1] = chunks[ci]
  end
  if not pack_placed and rng_int(rng, 2) == 0 then
    setup[#setup + 1] = s3
    pack_placed = true
  end
  setup[#setup + 1] = s4
  if not pack_placed then
    setup[#setup + 1] = s3
    pack_placed = true
  end

  local all = {}
  for _, s in ipairs(setup) do all[#all + 1] = s end
  all[#all + 1] = s5
  all[#all + 1] = s6
  all[#all + 1] = s7
  all[#all + 1] = s8
  all[#all + 1] = s9
  all[#all + 1] = post_a
  all[#all + 1] = post_b
  all[#all + 1] = s12
  all[#all + 1] = s13

  -- Final loader call and anti-dump tail.  References use the original
  -- lexical names here; the resolver alpha-renames them consistently.
  local final_call = s14.exprs[1]
  local call_suffix = final_call.suffixes and final_call.suffixes[#final_call.suffixes]
  assert(final_call.kind == "suffix" and call_suffix and call_suffix.kind == "call",
    "shell: final VM call not found")
  if opts.pass_vm_source then
    call_suffix.args[#call_suffix.args + 1] = name_node("U")
  end
  if opts.antidump then
    all[#all + 1] = {
      kind = "local",
      names = { { name = "__shell_antidump_result" } },
      exprs = { final_call },
    }
    local clears = { "U", "f", "I", "D", "x" }
    shuffle(rng, clears)
    for _, v in ipairs(clears) do
      all[#all + 1] = {
        kind = "assign", op = "=",
        lhs = { name_node(v) },
        rhs = { literal("nil") },
      }
    end
    all[#all + 1] = {
      kind = "return",
      exprs = { name_node("__shell_antidump_result") },
    }
  else
    all[#all + 1] = s14
  end

  outer.body.stmts = all

  -- Opaque dead branches in the loader body and inside the decompressor.
  add_dead_stmts(rng, outer.body, rng_range(rng, 1, 2), "outer")
  local decomp = s7.rhs and s7.rhs[1]
  if decomp and decomp.kind == "function" then
    add_dead_stmts(rng, decomp.func.body, rng_range(rng, 0, 2), "decomp")
  end
end

function M.assemble(vm_bytes, bc_bytes, template_path, opts)
  opts = opts or {}
  local f = assert(io.open(template_path, "rb"), "shell: cannot open " .. template_path)
  local template = f:read("*a")
  f:close()

  local before, middle, after = split_template(template)
  local placeholder1 = "__LURAPH_SHELL_BLOB1_7f3a__"
  local placeholder2 = "__LURAPH_SHELL_BLOB2_9c5e__"
  local synthetic = before .. '"' .. placeholder1 .. '"'
    .. middle .. '"' .. placeholder2 .. '"' .. after

  local used = {}
  for _, t in ipairs(internals.tokenize(synthetic)) do
    if t.kind == "name" then used[t.text] = true end
  end
  for w in pairs(KEYWORDS) do used[w] = true end

  local seed = opts.seed or os.time()
  local rng = rng_new((seed ~ 0x3c6ef372fe94f82b) & 0x7fffffffffffffff)
  local parser = internals.new_parser(internals.tokenize(synthetic))
  local block = parser:parse_chunk()

  -- Locate return(<function>)()(...).
  assert(#block.stmts == 1 and block.stmts[1].kind == "return"
    and #block.stmts[1].exprs == 1, "shell: unexpected top-level wrapper")
  local top = block.stmts[1].exprs[1]
  assert(top.kind == "suffix" and top.base.kind == "paren"
    and top.base.expr.kind == "function", "shell: return function wrapper not found")
  local outer = top.base.expr.func

  new_outer_parts(outer, opts, rng, nil)
  local wrapper_style = apply_wrapper_style(block, opts.shell_style or "direct", rng)
  local entry_style = apply_entry_style(block, opts.entry_style or "auto", rng)

  local A = new_allocator(rng, used)
  local env = {}
  internals.resolve_block(block, env, A)

  local rendered = M.render_chunk(block)
  assert(select(2, rendered:gsub('"' .. placeholder1 .. '"', "X")) == 1,
    "shell: blob1 placeholder mismatch")
  assert(select(2, rendered:gsub('"' .. placeholder2 .. '"', "X")) == 1,
    "shell: blob2 placeholder mismatch")

  local pack = require("pack")
  local blob1 = pack.make_blob(vm_bytes)
  local blob2 = pack.make_blob(bc_bytes)
  rendered = rendered:gsub('"' .. placeholder1 .. '"', function() return long_literal(blob1) end, 1)
  rendered = rendered:gsub('"' .. placeholder2 .. '"', function() return long_literal(blob2) end, 1)

  local watermark = "-- This file was protected using Luraph Obfuscator v14.7 [https://lura.ph/]\n\n"
  return watermark .. rendered, {
    shell_style = wrapper_style,
    entry_style = entry_style,
  }
end

M._internals = {
  split_template = split_template,
  new_allocator = new_allocator,
}

return M
