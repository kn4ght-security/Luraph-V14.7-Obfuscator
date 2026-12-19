-- Runtime protection layer: hidden anti-tamper guard + anti-dump wiring.
--
-- The guard is no longer emitted as a visible prelude.  Instead it is
-- generated per build (random identifiers, XOR-encoded data tables, split
-- checksum literals), injected inside the shuffled VM entry handler body in
-- blob1 before it runs.  The loader shell starts exactly like the canonical
-- shell and passes the decoded VM source to the VM as a hidden second
-- argument; the guard consumes it before the handler body continues.
--
-- The guard validates the host's native Luau builtins (setfenv failure and
-- debug.info metadata contracts), malformed-error semantics, hook absence,
-- and a masked self-checksum of the decoded VM source plus the container
-- checksum.  Metadata/cases/errors are read from assets/ at build time and
-- encoded into the guard.

local M = {}

local KEYWORDS = {}
for w in ([[and break do else elseif end false for function goto if in local nil not or
repeat return then true until while continue type export declare]]):gmatch("%S+") do
  KEYWORDS[w] = true
end

local function read_file(path)
  local f = assert(io.open(path, "rb"), "cannot read " .. path)
  local d = f:read("*a")
  f:close()
  return d
end

local function hash32(s, seed)
  local h = seed
  for i = 1, #s do
    h = h ~ s:byte(i)
    h = (h + ((h << 5) & 0xffffffff) + (h >> 3)) & 0xffffffff
  end
  return h
end

function M.hash(s)
  return string.format("%08x%08x", hash32(s, 2166136261), hash32(s, 3735928559))
end

-- ------------------------------------------------------------------- PRNG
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

local function rng_hex(r, digits)
  local out = {}
  for i = 1, digits do
    out[i] = string.format("%x", rng_int(r, 16))
  end
  return table.concat(out)
end

local LETTERS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"

local function new_name(rng, used)
  while true do
    local out = {}
    for i = 1, 5 do
      local k = rng_int(rng, #LETTERS) + 1
      out[i] = LETTERS:sub(k, k)
    end
    local s = "h" .. table.concat(out)
    if not used[s] and not KEYWORDS[s] then
      used[s] = true
      return s
    end
  end
end

local function collect_used(src)
  local used = {}
  for w in src:gmatch("[A-Za-z_][A-Za-z0-9_]*") do used[w] = true end
  for w in pairs(KEYWORDS) do used[w] = true end
  return used
end

-- ----------------------------------------------------------------- helpers
local function hex_xor(s, key)
  local out = {}
  for i = 1, #s do
    out[i] = string.format("%02x", s:byte(i) ~ key)
  end
  return table.concat(out)
end

local function render(tpl, map)
  return (tpl:gsub("%${([%a_][%w_]*)}", function(k)
    local v = map[k]
    assert(v ~= nil, "protect: missing template key " .. k)
    return v
  end))
end

local function load_assets(assets_dir)
  local at = read_file(assets_dir .. "/antitamper.lua")
  local block = at:match("local PROTECTED_BUILTINS%s*=%s*{(.-)}")
  assert(block, "protect: PROTECTED_BUILTINS not found in antitamper.lua")
  local paths = {}
  for item in block:gmatch("[%a_][%w_%.]*") do
    paths[#paths + 1] = item
  end
  local meta = assert(loadfile(assets_dir .. "/at_meta.lua"))()
  local cases = assert(loadfile(assets_dir .. "/at_cases.lua"))()
  local errors = assert(loadfile(assets_dir .. "/at_errors.lua"))()
  assert(#meta == #paths, "protect: at_meta / PROTECTED_BUILTINS mismatch")
  assert(#cases == #errors, "protect: at_cases / at_errors mismatch")
  local common_src = meta[1].source
  for i = 1, #meta do
    local m = meta[i]
    assert(m.source == common_src and m.line == -1 and m.arity == 0 and m.is_vararg == true,
      "protect: unexpected at_meta contract shape")
    assert(type(m.name) == "string" and #m.name > 0, "protect: bad meta name")
  end
  return {
    paths = paths,
    meta = meta,
    cases = cases,
    errors = errors,
    common_src = common_src,
  }
end

local GUARD_TEMPLATE = [==[
do
local ${vm}=${u};${u}=nil;
local ${bc}=buffer.tostring(${buf});
local ${dec}=function(${ph},${pk})local ${pt}={};for ${i}=1,#${ph},2 do local ${pa}=string.byte(${ph},${i});local ${pb}=string.byte(${ph},${i}+1);if ${pa}<58 then ${pa}=${pa}-48 else ${pa}=${pa}-87 end;if ${pb}<58 then ${pb}=${pb}-48 else ${pb}=${pb}-87 end;${pt}[#${pt}+1]=string.char(bit32.bxor(${pa}*16+${pb},${pk}));end;return table.concat(${pt});end;
local ${pay}=${dec}("${payload}",${key});
local ${F}={};
do local ${p}=1;while ${p}<=#${pay} do local ${n}=string.byte(${pay},${p})*256+string.byte(${pay},${p}+1);${F}[#${F}+1]=string.sub(${pay},${p}+2,${p}+1+${n});${p}=${p}+${n}+2;end;end;
local ${bad}=function()local ${z}=0;for ${i}=0,${limit} do ${z}=bit32.bxor(${z},${i});end;error(${F}[${failmsg}]);end;
local ${dbg}=_G.debug;
if type(${dbg})~="table" or type(${dbg}.info)~="function" then error(${F}[${debugmsg}]);end;
local ${resolve}=function(${pp})local ${cur}=_G;for ${part} in string.gmatch(${pp},${F}[${splitpat}]) do if type(${cur})~="table" then return nil;end;${cur}=${cur}[${part}];end;return ${cur};end;
for ${i}=1,${nbuiltins} do
local ${t}=${resolve}(${F}[${path_base}+${i}-1]);
if type(${t})~="function" then ${bad}();end;
local ${ok},${msg}=pcall(setfenv,${t},{});
if ${ok} or ${msg}~=${F}[${setmsg}] then ${bad}();end;
local ${src},${ln},${nm},${ar},${va},${id}=${dbg}.info(${t},${F}[${opt}]);
if ${src}~=${F}[${srcidx}] or ${ln}~=-1 or ${nm}~=${F}[${name_base}+${i}-1] or ${ar}~=0 or ${va}~=true or ${id}~=${t} then ${bad}();end;
end;
local ${handler}=function(${pe})return ${pe};end;
if xpcall(getfenv,${handler},-7106) then ${bad}();end;
if xpcall(setfenv,${handler},-15302) then ${bad}();end;
local ${loadfn}=load or loadstring;
local ${norm}=function(${pe})local ${s}=tostring(${pe});${s}=string.gsub(${s},${F}[${normpat1}],${F}[${empty}]);${s}=string.gsub(${s},${F}[${normpat2}],${F}[${normrepl}]);return ${s};end;
for ${i}=1,${ncase} do
local ${lf}=${loadfn}(${F}[${prefix}]..${F}[${body_base}+${i}-1]..${F}[${suffix}]);
if not ${lf} then ${bad}();end;
local ${fn}=${lf}();
local ${ok},${res}=pcall(${fn});
local ${obs};
if ${ok} then ${obs}=${F}[${okprefix}]..tostring(${res});else ${obs}=${F}[${errprefix}]..${norm}(${res});end;
if ${obs}~=${F}[${expect_base}+${i}-1] then ${bad}();end;
end;
local ${env}=_G;
if type(getfenv)=="function" then local ${eok},${ee}=pcall(getfenv,1);if ${eok} and type(${ee})=="table" then ${env}=${ee};end;end;
for ${i}=1,${nhook} do
local ${hn}=${F}[${hook_base}+${i}-1];
if rawget(_G,${hn})~=nil then ${bad}();end;
if ${env}~=_G and rawget(${env},${hn})~=nil then ${bad}();end;
end;
if type(${dbg})=="table" and type(${dbg}.gethook)=="function" then local ${hok},${hook}=pcall(${dbg}.gethook);if ${hok} and ${hook}~=nil then ${bad}();end;end;
local ${h32}=function(${ps},${pseed})local ${h}=${pseed};for ${i}=1,#${ps} do ${h}=bit32.bxor(${h},string.byte(${ps},${i}));${h}=bit32.band(${h}+bit32.lshift(${h},5)+bit32.rshift(${h},3),0xffffffff);end;return ${h};end;
local ${dig}=function(${ps})return string.format(${F}[${fmt}],${h32}(${ps},2166136261),${h32}(${ps},3735928559));end;
if type(${vm})~="string" or type(${bc})~="string" then ${bad}();end;
local ${eh}="${vmhashslot}";
local ${vm2}=string.gsub(${vm},${eh},${F}[${marker}],1);
if ${dig}(${vm2})~=${eh} then ${bad}();end;
if ${dig}(${bc})~=${F}[${bchash}] then ${bad}();end;
end;
]==]

local function make_guard(assets_dir, opts, used, rng)
  local assets = load_assets(assets_dir)
  local fields = {}
  local findex = {}
  local function intern(s)
    s = tostring(s)
    local idx = findex[s]
    if idx then return idx end
    fields[#fields + 1] = s
    idx = #fields
    findex[s] = idx
    return idx
  end
  local function push(s)
    s = tostring(s)
    fields[#fields + 1] = s
    return #fields
  end

  -- Static encoded strings (never appear in plaintext in the guard).
  local i_debugmsg = intern("The debug library is required on Luau platforms. Please open a support ticket.")
  local i_failmsg = intern("Luraph integrity check failed")
  local i_setmsg = intern("'setfenv' cannot change environment of given object")
  local i_splitpat = intern("[^%.]+")
  local i_opt = intern("slnaf")
  local i_normpat1 = intern("^.-:%d+: ")
  local i_normpat2 = intern("0x%x+")
  local i_normrepl = intern("0x?")
  local i_empty = intern("")
  local i_prefix = intern("return function() ")
  local i_suffix = intern(" end")
  local i_okprefix = intern("OK:")
  local i_errprefix = intern("ERR:")
  local i_fmt = intern("%08x%08x")
  local i_srcidx = intern(assets.common_src)

  local nbuiltins = #assets.paths
  local i_path_base = #fields + 1
  for i = 1, nbuiltins do push(assets.paths[i]) end
  local i_name_base = #fields + 1
  for i = 1, nbuiltins do push(assets.meta[i].name) end

  local ncase = #assets.cases
  local i_body_base = #fields + 1
  for i = 1, ncase do push(assets.cases[i].body) end
  local i_expect_base = #fields + 1
  for i = 1, ncase do push(assets.errors[i]) end

  local hooks = {
    "hookfunction", "hookmetamethod", "replaceclosure",
    "setnamecallmethod", "getnamecallmethod", "newcclosure",
  }
  local i_hook_base = #fields + 1
  for i = 1, #hooks do push(hooks[i]) end

  local marker = rng_hex(rng, 16)
  local i_marker = intern(marker)
  local bchash = assert(opts.bc_hash, "protect: bc_hash required")
  assert(#bchash == 16, "protect: bad bc_hash")
  local i_bchash = intern(bchash)

  local payload_parts = {}
  for _, field in ipairs(fields) do
    assert(#field <= 65535, "protect: guard field too long")
    payload_parts[#payload_parts + 1] = string.char((#field >> 8) & 0xff, #field & 0xff)
    payload_parts[#payload_parts + 1] = field
  end
  local payload = table.concat(payload_parts)
  local key = 1 + rng_int(rng, 254)
  local payload_hex = hex_xor(payload, key)

  local slot = rng_hex(rng, 16)
  assert(not opts.vm_source:find(slot, 1, true), "protect: slot collision")

  local limit = opts.punish_limit or 1610625064
  local limit_a = limit // 2
  local limit_expr = string.format("(%d+%d)", limit_a, limit - limit_a)

  local map = {
    u = opts.uvar,
    buf = opts.bufvar,
    vm = new_name(rng, used),
    bc = new_name(rng, used),
    dec = new_name(rng, used),
    pay = new_name(rng, used),
    F = new_name(rng, used),
    p = new_name(rng, used),
    n = new_name(rng, used),
    bad = new_name(rng, used),
    z = new_name(rng, used),
    i = new_name(rng, used),
    dbg = new_name(rng, used),
    resolve = new_name(rng, used),
    cur = new_name(rng, used),
    part = new_name(rng, used),
    t = new_name(rng, used),
    ok = new_name(rng, used),
    msg = new_name(rng, used),
    src = new_name(rng, used),
    ln = new_name(rng, used),
    nm = new_name(rng, used),
    ar = new_name(rng, used),
    va = new_name(rng, used),
    id = new_name(rng, used),
    handler = new_name(rng, used),
    loadfn = new_name(rng, used),
    norm = new_name(rng, used),
    s = new_name(rng, used),
    lf = new_name(rng, used),
    fn = new_name(rng, used),
    res = new_name(rng, used),
    obs = new_name(rng, used),
    env = new_name(rng, used),
    eok = new_name(rng, used),
    ee = new_name(rng, used),
    hn = new_name(rng, used),
    hok = new_name(rng, used),
    hook = new_name(rng, used),
    h32 = new_name(rng, used),
    dig = new_name(rng, used),
    eh = new_name(rng, used),
    vm2 = new_name(rng, used),
    ph = new_name(rng, used),
    pk = new_name(rng, used),
    pt = new_name(rng, used),
    pa = new_name(rng, used),
    pb = new_name(rng, used),
    pp = new_name(rng, used),
    pe = new_name(rng, used),
    ps = new_name(rng, used),
    pseed = new_name(rng, used),
    h = new_name(rng, used),
    payload = payload_hex,
    key = tostring(key),
    limit = limit_expr,
    failmsg = tostring(i_failmsg),
    debugmsg = tostring(i_debugmsg),
    setmsg = tostring(i_setmsg),
    splitpat = tostring(i_splitpat),
    opt = tostring(i_opt),
    srcidx = tostring(i_srcidx),
    nbuiltins = tostring(nbuiltins),
    path_base = tostring(i_path_base),
    name_base = tostring(i_name_base),
    ncase = tostring(ncase),
    body_base = tostring(i_body_base),
    expect_base = tostring(i_expect_base),
    normpat1 = tostring(i_normpat1),
    normpat2 = tostring(i_normpat2),
    normrepl = tostring(i_normrepl),
    empty = tostring(i_empty),
    prefix = tostring(i_prefix),
    suffix = tostring(i_suffix),
    okprefix = tostring(i_okprefix),
    errprefix = tostring(i_errprefix),
    nhook = tostring(#hooks),
    hook_base = tostring(i_hook_base),
    fmt = tostring(i_fmt),
    marker = tostring(i_marker),
    bchash = tostring(i_bchash),
    vmhashslot = slot,
  }
  local code = render(GUARD_TEMPLATE, map)
  -- Collapse the template's layout whitespace (all string literals are safe).
  code = code:gsub("%s+", " ")
  return code, slot, marker
end

-- Find the entry-handler method name (the `:F()` call on the VM table).
local function find_entry_method(vm_source, poly)
  local toks = poly._internals.tokenize(vm_source)
  local res = vm_source:match("return%s+([A-Za-z_][A-Za-z0-9_]*)%s*;?%s*$")
  local open_i, close_i
  if res then
    local stmt_i
    for i = 1, #toks do
      if toks[i].kind == "name" and toks[i].text == "local" then
        local a = i + 1
        while a <= #toks and (toks[a].kind == "space" or toks[a].kind == "comment") do a = a + 1 end
        if toks[a] and toks[a].kind == "name" and toks[a].text == res then
          local b = a + 1
          while b <= #toks and (toks[b].kind == "space" or toks[b].kind == "comment") do b = b + 1 end
          if toks[b] and toks[b].kind == "op" and toks[b].text == "=" then
            stmt_i = i
            break
          end
        end
      end
    end
    if stmt_i then
      -- local <res>=(<table>):<entry>()
      local i = stmt_i + 1
      while i <= #toks and (toks[i].kind == "space" or toks[i].kind == "comment") do i = i + 1 end
      -- res name
      i = i + 1
      while i <= #toks and (toks[i].kind == "space" or toks[i].kind == "comment") do i = i + 1 end
      if toks[i] and toks[i].kind == "op" and toks[i].text == "=" then
        i = i + 1
        while i <= #toks and (toks[i].kind == "space" or toks[i].kind == "comment") do i = i + 1 end
        if toks[i] and toks[i].kind == "op" and toks[i].text == "(" then
          i = i + 1
          while i <= #toks and (toks[i].kind == "space" or toks[i].kind == "comment") do i = i + 1 end
          if toks[i] and toks[i].kind == "op" and toks[i].text == "{" then
            open_i = i
            local depth = 0
            for j = i, #toks do
              local t = toks[j]
              if t.kind == "op" then
                if t.text == "{" then depth = depth + 1
                elseif t.text == "}" then
                  depth = depth - 1
                  if depth == 0 then close_i = j; break end
                end
              end
            end
          end
        end
      end
    end
  end
  if not open_i then
    local ri, oi, ci = poly._internals.find_vm_table(toks)
    if ri then open_i, close_i = oi, ci end
  end
  if not close_i then return nil end
  -- Move past the closing ')' of the table grouping.
  local i = close_i + 1
  while i <= #toks and (toks[i].kind == "space" or toks[i].kind == "comment") do i = i + 1 end
  if toks[i] and toks[i].kind == "op" and toks[i].text == ")" then i = i + 1 end
  while i <= #toks and (toks[i].kind == "space" or toks[i].kind == "comment") do i = i + 1 end
  if toks[i] and toks[i].kind == "op" and toks[i].text == ":" then
    i = i + 1
    while i <= #toks and (toks[i].kind == "space" or toks[i].kind == "comment") do i = i + 1 end
    if toks[i] and toks[i].kind == "name" then return toks[i].text end
  end
  return nil
end

-- Inject the guard at the very start of the entry handler body so the
-- checks live inside one of the shuffled VM handler functions.
local function inject_into_entry(vm_source, guard_code, poly)
  local method = find_entry_method(vm_source, poly)
  if not method then return nil end
  local toks = poly._internals.tokenize(vm_source)
  for i = 1, #toks do
    local t = toks[i]
    if t.kind == "name" and t.text == method then
      local a = i + 1
      while a <= #toks and (toks[a].kind == "space" or toks[a].kind == "comment") do a = a + 1 end
      local b = a + 1
      while b <= #toks and (toks[b].kind == "space" or toks[b].kind == "comment") do b = b + 1 end
      if toks[a] and toks[b] and toks[a].kind == "op" and toks[a].text == "="
          and toks[b].kind == "name" and toks[b].text == "function" then
        local c = b + 1
        while c <= #toks and (toks[c].kind == "space" or toks[c].kind == "comment") do c = c + 1 end
        if toks[c] and toks[c].kind == "op" and toks[c].text == "(" then
          local depth = 0
          for j = c, #toks do
            local tj = toks[j]
            if tj.kind == "op" then
              if tj.text == "(" then depth = depth + 1
              elseif tj.text == ")" then
                depth = depth - 1
                if depth == 0 then
                  local pos = tj.e + 1
                  return vm_source:sub(1, pos - 1) .. guard_code .. vm_source:sub(pos)
                end
              end
            end
          end
        end
      end
    end
  end
  return nil
end

-- Fallback: insert the guard after the (huge) VM table literal and before
-- the entry call.
local function inject_after_vm_table(vm_source, guard_code, tblvar, poly)
  local toks = poly._internals.tokenize(vm_source)

  -- Antidump shape: local <res>=(<table>):<entry>();R=nil;return <res>;
  local res = vm_source:match("return%s+([A-Za-z_][A-Za-z0-9_]*)%s*;?%s*$")
  if res then
    local stmt_marker = "local " .. res .. "="
    local stmt_s, stmt_e = vm_source:find(stmt_marker, 1, true)
    if stmt_s then
      local expr_s = stmt_e + 1
      if vm_source:sub(expr_s, expr_s) == "(" then
        -- locate matching ')' for the table expression via tokenizer
        local open_i
        for i, t in ipairs(toks) do
          if t.s == expr_s then open_i = i; break end
        end
        if open_i then
          local depth = 0
          local close_i
          for i = open_i, #toks do
            local t = toks[i]
            if t.kind == "op" then
              if t.text == "(" then depth = depth + 1
              elseif t.text == ")" then
                depth = depth - 1
                if depth == 0 then close_i = i; break end
              end
            end
          end
          if close_i then
            local expr_e = toks[close_i].e
            local expr_str = vm_source:sub(expr_s, expr_e)
            local call_s
            for i = close_i + 1, #toks do
              local t = toks[i]
              if t.kind ~= "space" and t.kind ~= "comment" then
                if t.kind == "op" and t.text == ":" then call_s = t.s end
                break
              end
            end
            if call_s then
              local head = vm_source:sub(1, stmt_s - 1)
              local trailer = vm_source:sub(call_s):match("^(:[%a_][%w_]*%s*%(%s*%);).*$")
              local tail_marker = nil
              if trailer then
                local tail_s = vm_source:find(trailer, call_s, true)
                local after = vm_source:sub(tail_s + #trailer)
                -- after == "<buf>=nil;return <res>;" (possibly with spaces)
                tail_marker = after
                if not tail_marker:match("^%s*[A-Za-z_][A-Za-z0-9_]*%s*=%s*nil%s*;%s*return%s+" .. res .. "%s*;?%s*$") then
                  tail_marker = nil
                end
              end
              if tail_marker then
                local tail_s = vm_source:find(tail_marker, call_s, true)
                local call_str = vm_source:sub(call_s, tail_s - 1)
                return head
                  .. "local " .. tblvar .. "=" .. expr_str .. ";"
                  .. guard_code
                  .. "local " .. res .. "=" .. tblvar .. call_str
                  .. tail_marker
              end
            end
          end
        end
      end
    end
  end

  -- Non-antidump shape: return(<table>):<entry>();
  local ri, oi, ci = poly._internals.find_vm_table(toks)
  if ri then
    local ret_t = toks[ri]
    local open_t = toks[oi]
    local close_t = toks[ci]
    local prev_i = oi - 1
    while prev_i >= 1 and (toks[prev_i].kind == "space" or toks[prev_i].kind == "comment") do prev_i = prev_i - 1 end
    local open_paren = toks[prev_i]
    if open_paren and open_paren.kind == "op" and open_paren.text == "(" then
      local next_i = ci + 1
      while next_i <= #toks and (toks[next_i].kind == "space" or toks[next_i].kind == "comment") do next_i = next_i + 1 end
      local close_paren = toks[next_i]
      if close_paren and close_paren.kind == "op" and close_paren.text == ")" then
        local expr_str = vm_source:sub(open_paren.s, close_paren.e)
        local call_s
        for j = next_i + 1, #toks do
          local t = toks[j]
          if t.kind ~= "space" and t.kind ~= "comment" then
            if t.kind == "op" and t.text == ":" then call_s = t.s end
            break
          end
        end
        if call_s then
          local prefix = vm_source:sub(1, ret_t.s - 1)
          local call_str = vm_source:sub(call_s)
          return prefix
            .. "local " .. tblvar .. "=" .. expr_str .. ";"
            .. guard_code
            .. "return " .. tblvar .. call_str
        end
      end
    end
  end

  -- Last-resort fallback for unusual --vm inputs: guard before the return.
  local ri2 = poly._internals.find_vm_table(toks)
  if ri2 then
    local ret_t = toks[ri2]
    return vm_source:sub(1, ret_t.s - 1) .. guard_code .. vm_source:sub(ret_t.s)
  end
  error("protect: could not locate VM table for guard injection")
end

function M.inject(vm_source, assets_dir, opts)
  opts = opts or {}
  local used = collect_used(vm_source)
  local rng = rng_new((opts.seed or os.time()) ~ 0x5bd1e995)
  local uvar = new_name(rng, used)

  -- Capture the decoded VM source passed by the loader as a hidden 2nd arg.
  local m_s, m_e, bufvar = vm_source:find("local%s+([A-Za-z_][A-Za-z0-9_]*)%s*=%s*%.%.%.%s*;")
  assert(m_s, "protect: VM chunk vararg header not found")
  vm_source = vm_source:sub(1, m_s - 1)
    .. "local " .. bufvar .. "," .. uvar .. "=...;"
    .. vm_source:sub(m_e + 1)

  local poly = require("poly")
  local guard_code, slot, marker = make_guard(assets_dir, {
    bc_hash = opts.bc_hash or (opts.bc_bytes and M.hash(opts.bc_bytes)),
    punish_limit = opts.punish_limit,
    uvar = uvar,
    bufvar = bufvar,
    vm_source = vm_source,
  }, used, rng)
  assert(opts.bc_hash or opts.bc_bytes, "protect: bc_hash/bc_bytes required")

  local with_slot = inject_into_entry(vm_source, guard_code, poly)
  if not with_slot then
    local tblvar = new_name(rng, used)
    with_slot = inject_after_vm_table(vm_source, guard_code, tblvar, poly)
  end
  assert(select(2, with_slot:gsub(slot, slot)) == 1, "protect: guard slot not unique")

  -- Self-checksum: hash the source with the expected-hash slot replaced by
  -- the runtime marker; then embed that hash in the slot.  At run time the
  -- guard masks the same slot back to the marker and compares the digest.
  local masked = with_slot:gsub(slot, marker, 1)
  local expected = M.hash(masked)
  local final = with_slot:gsub(slot, expected, 1)
  local first_expected = final:find(expected, 1, true)
  local slot_pos = with_slot:find(slot, 1, true)
  assert(first_expected == slot_pos, "protect: expected hash literal collision")

  return {
    source = final,
    vm_hash = expected,
  }
end

-- Retained only for callers that still inspect the old prelude API.  The CLI
-- and self-test no longer use a visible prelude; anti-tamper lives in blob1.
function M.prelude(assets_dir, opts)
  error("visible anti-tamper prelude is disabled; use protect.inject")
end

return M
