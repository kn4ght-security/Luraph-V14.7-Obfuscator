-- Per-build polymorphism for the canonical Luraph v14.7 VM source.
--
-- The VM is a table of handler functions.  This module rewrites that table
-- without changing its semantics:
--   * renames every handler key (and every :key(...) call),
--   * shuffles the table entries,
--   * replaces the three container magic offsets,
--   * inserts opaque dead branches,
--   * re-encodes integer literals (hex / sums / differences),
--   * optionally wraps the entry point so the container buffer is dropped
--     immediately after execution (anti-dump).
--
-- Every rewrite is deliberately conservative: no local is renamed, no
-- expression is reordered, and the handler bodies are untouched apart from
-- the inserted dead branches.

local M = {}

local KEYWORDS = {}
for w in ([[and break do else elseif end false for function goto if in local nil not or
repeat return then true until while continue type export declare]]):gmatch("%S+") do
  KEYWORDS[w] = true
end

local function is_digit(c) return c >= "0" and c <= "9" end
local function is_hex(c)
  return (c >= "0" and c <= "9") or (c >= "a" and c <= "f") or (c >= "A" and c <= "F")
end
local function is_alpha(c)
  return (c >= "a" and c <= "z") or (c >= "A" and c <= "Z") or c == "_"
end
local function is_alnum(c) return is_alpha(c) or is_digit(c) end
local function is_space(c) return c == " " or c == "\t" or c == "\n" or c == "\r" end

-- ---------------------------------------------------------------- tokenizer
local function tokenize(src)
  local toks = {}
  local i, n = 1, #src
  local function push(kind, text, s, e)
    toks[#toks + 1] = { kind = kind, text = text, s = s, e = e }
  end

  while i <= n do
    local c = src:sub(i, i)
    if is_space(c) then
      local j = i + 1
      while j <= n and is_space(src:sub(j, j)) do j = j + 1 end
      push("space", src:sub(i, j - 1), i, j - 1)
      i = j
    elseif c == "-" and src:sub(i + 1, i + 1) == "-" then
      local j
      if src:sub(i + 2, i + 2) == "[" then
        local eq = src:match("^%[(=*)%[", i + 2)
        if eq then
          local close = "]" .. eq .. "]"
          local e = src:find(close, i + 2 + #eq + 2, true)
          j = e and (e + #close - 1) or n
        end
      end
      if not j then
        local e = src:find("\n", i, true)
        j = e and (e - 1) or n
      end
      push("comment", src:sub(i, j), i, j)
      i = j + 1
    elseif c == "'" or c == '"' then
      local q = c
      local j = i + 1
      while j <= n do
        local d = src:sub(j, j)
        if d == "\\" then j = j + 2
        elseif d == q then j = j + 1; break
        else j = j + 1 end
      end
      push("string", src:sub(i, j - 1), i, j - 1)
      i = j
    elseif c == "[" then
      local eq = src:match("^%[(=*)%[", i)
      if eq then
        local close = "]" .. eq .. "]"
        local e = src:find(close, i + #eq + 2, true)
        local j = e and (e + #close - 1) or n
        push("string", src:sub(i, j), i, j)
        i = j + 1
      else
        push("op", "[", i, i)
        i = i + 1
      end
    elseif is_digit(c) or (c == "." and is_digit(src:sub(i + 1, i + 1))) then
      local j = i
      local two = src:sub(i, i + 1):lower()
      if two == "0x" then
        j = i + 2
        while j <= n and (is_hex(src:sub(j, j)) or src:sub(j, j) == "_") do j = j + 1 end
      elseif two == "0b" then
        j = i + 2
        while j <= n and (src:sub(j, j) == "0" or src:sub(j, j) == "1" or src:sub(j, j) == "_") do j = j + 1 end
      else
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
      push("number", src:sub(i, j - 1), i, j - 1)
      i = j
    elseif is_alpha(c) then
      local j = i + 1
      while j <= n and is_alnum(src:sub(j, j)) do j = j + 1 end
      push("name", src:sub(i, j - 1), i, j - 1)
      i = j
    else
      local three = src:sub(i, i + 2)
      local two = src:sub(i, i + 1)
      if three == "..." or three == "..=" or three == "//=" or three == "<<=" or three == ">>=" then
        push("op", three, i, i + 2)
        i = i + 3
      elseif two == ".." or two == "==" or two == "~=" or two == "<=" or two == ">="
          or two == "::" or two == "//" or two == "<<" or two == ">>" or two == "+="
          or two == "-=" or two == "*=" or two == "/=" or two == "%=" or two == "^="
          or two == "&&" or two == "||" or two == "->" then
        push("op", two, i, i + 1)
        i = i + 2
      else
        push("op", c, i, i)
        i = i + 1
      end
    end
  end
  return toks
end

local function next_sig(toks, i)
  while i <= #toks and (toks[i].kind == "space" or toks[i].kind == "comment") do i = i + 1 end
  return i
end

local function prev_sig(toks, i)
  while i >= 1 and (toks[i].kind == "space" or toks[i].kind == "comment") do i = i - 1 end
  return i
end

local function concat_toks(toks, a, b)
  local out = {}
  for i = a, b do out[#out + 1] = toks[i].text end
  return table.concat(out)
end

-- -------------------------------------------------------------------- PRNG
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

local function rng_hex(r, digits)
  local out = {}
  for i = 1, digits do
    out[i] = string.format("%x", rng_int(r, 16))
  end
  return table.concat(out)
end

-- ------------------------------------------------------------ table parsing
local function find_vm_table(toks)
  for i = 1, #toks do
    if toks[i].kind == "name" and toks[i].text == "return" then
      local a = next_sig(toks, i + 1)
      local b = next_sig(toks, a + 1)
      if toks[a] and toks[a].text == "(" and toks[b] and toks[b].text == "{" then
        local depth = 0
        for j = b, #toks do
          local t = toks[j]
          if t.kind == "op" and t.text == "{" then
            depth = depth + 1
          elseif t.kind == "op" and t.text == "}" then
            depth = depth - 1
            if depth == 0 then
              return i, b, j
            end
          end
        end
      end
    end
  end
  return nil
end

local function split_entries(toks, open_idx, close_idx)
  local entries = {}
  local start = open_idx + 1
  local brace, paren, bracket = 0, 0, 0
  local blocks = {}

  local function at_top()
    return brace == 0 and paren == 0 and bracket == 0 and #blocks == 0
  end

  for i = open_idx + 1, close_idx - 1 do
    local t = toks[i]
    if t.kind == "op" then
      if t.text == "{" then brace = brace + 1
      elseif t.text == "}" then brace = brace - 1
      elseif t.text == "(" then paren = paren + 1
      elseif t.text == ")" then paren = paren - 1
      elseif t.text == "[" then bracket = bracket + 1
      elseif t.text == "]" then bracket = bracket - 1
      elseif t.text == "," and at_top() then
        entries[#entries + 1] = { start = start, stop = i - 1 }
        start = i + 1
      end
    elseif t.kind == "name" then
      local w = t.text
      if w == "function" or w == "if" or w == "do" or w == "repeat" then
        blocks[#blocks + 1] = w
      elseif w == "end" or w == "until" then
        if #blocks > 0 then blocks[#blocks] = nil end
      end
    end
  end
  entries[#entries + 1] = { start = start, stop = close_idx - 1 }

  for _, e in ipairs(entries) do
    while e.start <= e.stop and (toks[e.start].kind == "space" or toks[e.start].kind == "comment") do
      e.start = e.start + 1
    end
    while e.stop >= e.start and (toks[e.stop].kind == "space" or toks[e.stop].kind == "comment") do
      e.stop = e.stop - 1
    end
  end
  return entries
end

local function entry_key(toks, e)
  local i = next_sig(toks, e.start)
  if i > e.stop then return nil end
  local t = toks[i]
  if t.kind ~= "name" then return nil end
  local j = next_sig(toks, i + 1)
  if j <= e.stop and toks[j].kind == "op" and toks[j].text == "=" then
    return t.text, i
  end
  return nil
end

local function entry_text(toks, e)
  local out = {}
  for i = e.start, e.stop do out[#out + 1] = toks[i].text end
  return table.concat(out)
end

-- ------------------------------------------------------------- transformations
local function new_name(rng, used)
  local letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
  while true do
    local s = "h"
    for _ = 1, 5 do
      local k = rng_int(rng, #letters) + 1
      s = s .. letters:sub(k, k)
    end
    if not used[s] and not KEYWORDS[s] then
      used[s] = true
      return s
    end
  end
end

local function dead_stmt(rng, used)
  local a = rng_range(rng, 10000, 99999)
  local b = a + 1 + rng_int(rng, 1000)
  local name = new_name(rng, used)
  local c = rng_range(rng, 0, 999)
  return ("if %d==%d then local %s=%d; end;"):format(a, b, name, c)
end

local function parse_int(text)
  local t = text:gsub("_", "")
  if t:match("^0[xX]%x+$") then
    return tonumber(t)
  elseif t:match("^%d+$") then
    return tonumber(t)
  end
  return nil
end

local function is_int_token(text)
  return text:match("^%d+$") ~= nil or text:match("^0[xX]%x+$") ~= nil
end

function M.transform(src, opts)
  opts = opts or {}
  local rng = rng_new(opts.seed or (os.time() & 0x7FFFFFFFFFFFFFFF))
  local magic = opts.magic or {}
  local magic_const = magic.const or 51309
  local magic_proto = magic.proto or 1746
  local magic_instr = magic.instr or 7821

  local toks = tokenize(src)
  local return_idx, open_idx, close_idx = find_vm_table(toks)
  assert(open_idx, "poly: top-level VM table not found")

  -- Collect every identifier so generated names cannot collide.
  local used = {}
  for _, t in ipairs(toks) do
    if t.kind == "name" then used[t.text] = true end
  end
  for k in pairs(KEYWORDS) do used[k] = true end

  -- Randomise the container magic offsets.
  for _, t in ipairs(toks) do
    if t.kind == "number" then
      local v = parse_int(t.text)
      if v == 51309 then t.text = tostring(magic_const)
      elseif v == 1746 then t.text = tostring(magic_proto)
      elseif v == 7821 then t.text = tostring(magic_instr)
      end
    end
  end

  local entries = split_entries(toks, open_idx, close_idx)

  -- Rename the handler keys.
  local rename = {}
  if opts.rename ~= false then
    for _, e in ipairs(entries) do
      local key, idx = entry_key(toks, e)
      if key and not rename[key] then
        rename[key] = new_name(rng, used)
        e.key_idx = idx
        e.key_old = key
      end
    end
    for _, e in ipairs(entries) do
      if e.key_idx then
        toks[e.key_idx].text = rename[e.key_old]
      end
    end
    for i, t in ipairs(toks) do
      if t.kind == "name" and rename[t.text] then
        local p = prev_sig(toks, i - 1)
        if p >= 1 and toks[p].kind == "op" and toks[p].text == ":" then
          t.text = rename[t.text]
        elseif p >= 1 and toks[p].kind == "op" and toks[p].text == "." then
          -- A handful of entries are passed as values (c.h, c.Z, R.G, R.J)
          -- instead of being called as methods.  The keys are unique to the
          -- VM table, so rename every matching field read.
          t.text = rename[t.text]
        end
      end
    end
  end

  -- Extract, decorate and shuffle the entries.
  local texts = {}
  for _, e in ipairs(entries) do
    local text = entry_text(toks, e)
    if opts.dead ~= false and text:match("^%s*[A-Za-z_][A-Za-z0-9_]*%s*=%s*function") then
      local dead = dead_stmt(rng, used)
      text = text:gsub("function%s*(%b())", function(params)
        return "function" .. params .. dead
      end, 1)
    end
    texts[#texts + 1] = text
  end
  if opts.shuffle ~= false then
    for i = #texts, 2, -1 do
      local j = rng_int(rng, i) + 1
      texts[i], texts[j] = texts[j], texts[i]
    end
  end

  -- Rebuild the table and insert a top-level opaque branch.
  local before = concat_toks(toks, 1, return_idx - 1)
  if opts.dead ~= false then before = before .. dead_stmt(rng, used) end
  before = before .. concat_toks(toks, return_idx, open_idx)
  local after = concat_toks(toks, close_idx, #toks)
  local final = before .. table.concat(texts, ",") .. after

  -- Re-encode integer literals without changing their values.
  local toks2 = tokenize(final)
  local parts = {}
  for i, t in ipairs(toks2) do
    if opts.renumber ~= false and t.kind == "number" and is_int_token(t.text) then
      local v = parse_int(t.text)
      if v and v >= 3 then
        local roll = rng_int(rng, 100)
        local repl = t.text
        if roll < 28 then
          repl = string.format("0x%X", v)
        elseif roll < 44 and v <= 1000000 then
          local a = rng_range(rng, 0, v)
          repl = string.format("(%d+%d)", a, v - a)
        elseif roll < 54 then
          local b = rng_range(rng, 0, 1000)
          repl = string.format("(%d-%d)", v + b, b)
        end
        local prev = prev_sig(toks2, i - 1)
        local nxt = next_sig(toks2, i + 1)
        if prev >= 1 and toks2[prev].kind == "op" and toks2[prev].text == ".." then
          repl = " " .. repl
        end
        if nxt <= #toks2 and toks2[nxt].kind == "op" and toks2[nxt].text == ".." then
          repl = repl .. " "
        end
        t.text = repl
      end
    end
    parts[#parts + 1] = t.text
  end
  final = table.concat(parts)

  -- Anti-dump: drop the container buffer as soon as the entry point returns.
  if opts.antidump then
    local buf = src:match("^%s*local%s+([A-Za-z_][A-Za-z0-9_]*)%s*=%s*%.%.%.") or "R"
    local res = new_name(rng, used)
    local t2 = tokenize(final)
    local ri, oi, ci = find_vm_table(t2)
    if ri then
      t2[ri].text = "local " .. res .. "="
      local last = #t2
      while last >= 1 and (t2[last].kind == "space" or t2[last].kind == "comment") do last = last - 1 end
      if last >= 1 and t2[last].kind == "op" and t2[last].text == ";" then
        t2[last].text = t2[last].text .. buf .. "=nil;return " .. res .. ";"
      else
        t2[last].text = t2[last].text .. ";" .. buf .. "=nil;return " .. res .. ";"
      end
      final = concat_toks(t2, 1, #t2)
    end
  end

  final = "-- " .. rng_hex(rng, 16) .. "\n" .. final
  return {
    source = final,
    magic = { const = magic_const, proto = magic_proto, instr = magic_instr },
  }
end

M._internals = { tokenize = tokenize, find_vm_table = find_vm_table, split_entries = split_entries, entry_key = entry_key }

return M
