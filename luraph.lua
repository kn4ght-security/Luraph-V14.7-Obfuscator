#!/usr/bin/env lua5.4
-- Luraph v14.7 obfuscator replica (canonical/sample flavor).
--
--   lua5.4 luraph.lua input.lua output.lua [options]
--
-- Options:
--   --assets DIR      format assets (default: <script>/assets)
--   --vm FILE         VM source used for blob1 (default: assets/vm.lua)
--   --template FILE   loader shell template (default: assets/template.lua)
--   --container FILE  also write the intermediate container bytes
--   --seed N          deterministic build seed (default: fresh random)
--   --canonical       exact canonical output (no poly/protection layers)
--   --poly / --no-poly          per-build VM polymorphism (default: on)
--   --cff / --no-cff            source-level control-flow flattening (default: on)
--   --cff-style S               flattening dispatcher: branch|repeat|guarded|auto
--   --shell-style S             loader wrapper: direct|wrap|helper|auto
--   --entry-style S             top-level entry form: return|table|auto
--   --antitamper / --no-antitamper  hidden anti-tamper guard inside VM blob (default: on)
--   --antidump / --no-antidump      anti-dump buffer clearing (default: on)
--   --squish          watermark line 1, blank line 2, code line 3
--   --punish-limit N  anti-tamper punishment loop cap (default: reference)
--
-- Pipeline: Lua source -> CFF flattening -> luau-compile --binary -O0 -> flat
-- v14.7 container -> LZ/base85 blobs -> polymorphic VM / randomized magic ->
-- injected hidden anti-tamper guard in blob1 + polymorphic loader shell +
-- anti-dump tail -> executable .lua artifact.

local function dirname(p)
  return (p and p:match("^(.*)[/\\]")) or "."
end

local here = dirname(arg and arg[0])
package.path = here .. "/luraph/?.lua;" .. here .. "/?.lua;" .. package.path

local compiler = require("compiler")
local container = require("container")
local artifact = require("artifact")
local poly = require("poly")
local cff = require("cff")
local protect = require("protect")
local squish = require("squish")

local function read_file(path, mode)
  local f = assert(io.open(path, mode or "rb"), "cannot open " .. path)
  local d = f:read("*a")
  f:close()
  return d
end

local function write_file(path, data)
  local f = assert(io.open(path, "wb"), "cannot write " .. path)
  f:write(data)
  f:close()
  return f
end

local function fresh_seed()
  local f = io.open("/dev/urandom", "rb")
  if f then
    local b = f:read(8)
    f:close()
    if b and #b == 8 then
      local a, c = string.unpack("<I4I4", b)
      return (a ~ (c << 32)) & 0x7FFFFFFFFFFFFFFF
    end
  end
  local t = os.time()
  local clk = math.floor((os.clock() % 1) * 1e9)
  return (t * 1315423911 ~ clk) & 0x7FFFFFFFFFFFFFFF
end

local function derive_magic(seed)
  seed = seed & 0x7FFFFFFFFFFFFFFF
  -- Keep the three ranges disjoint from each other and from the canonical
  -- values, while staying positive and comfortably ULEB-friendly.
  return {
    const = 52309 + (seed % 30000),
    proto = 1946 + ((seed >> 3) % 3000),
    instr = 8121 + ((seed >> 7) % 12000),
  }
end

local input, output
local assets = here .. "/assets"
local vm_path, template_path, container_out
local seed
local canonical = false
local use_poly = true
local use_cff = true
local cff_style = "branch"
local shell_style = "direct"
local entry_style = "auto"
local use_antitamper = true
local use_antidump = true
local use_squish = false
local punish_limit

local i = 1
while arg and i <= #arg do
  local a = arg[i]
  if a == "--assets" then
    i = i + 1; assets = arg[i]
  elseif a == "--vm" then
    i = i + 1; vm_path = arg[i]
  elseif a == "--template" then
    i = i + 1; template_path = arg[i]
  elseif a == "--container" then
    i = i + 1; container_out = arg[i]
  elseif a == "--seed" then
    i = i + 1; seed = tonumber(arg[i])
    assert(seed, "--seed expects an integer")
  elseif a == "--punish-limit" then
    i = i + 1; punish_limit = tonumber(arg[i])
    assert(punish_limit, "--punish-limit expects an integer")
  elseif a == "--canonical" then
    canonical = true
  elseif a == "--poly" then
    use_poly = true
  elseif a == "--no-poly" then
    use_poly = false
  elseif a == "--cff" then
    use_cff = true
  elseif a == "--no-cff" then
    use_cff = false
  elseif a == "--cff-style" then
    i = i + 1; cff_style = arg[i]
  elseif a == "--shell-style" then
    i = i + 1; shell_style = arg[i]
  elseif a == "--entry-style" then
    i = i + 1; entry_style = arg[i]
  elseif a == "--antitamper" then
    use_antitamper = true
  elseif a == "--no-antitamper" then
    use_antitamper = false
  elseif a == "--antidump" then
    use_antidump = true
  elseif a == "--no-antidump" then
    use_antidump = false
  elseif a == "--squish" then
    use_squish = true
  elseif a == "-h" or a == "--help" then
    print("usage: lua5.4 luraph.lua input.lua output.lua [--assets DIR] [--vm FILE] [--template FILE] [--container FILE] [--seed N] [--canonical] [--poly|--no-poly] [--cff|--no-cff] [--cff-style S] [--shell-style S] [--entry-style S] [--antitamper|--no-antitamper] [--antidump|--no-antidump] [--squish] [--punish-limit N]")
    os.exit(0)
  elseif a:sub(1, 2) == "--" then
    error("unknown option " .. a)
  elseif not input then
    input = a
  elseif not output then
    output = a
  else
    error("unexpected argument " .. a)
  end
  i = i + 1
end

if not input or not output then
  print("usage: lua5.4 luraph.lua input.lua output.lua [--assets DIR] [--vm FILE] [--template FILE] [--container FILE] [--seed N] [--canonical] [--poly|--no-poly] [--cff|--no-cff] [--cff-style S] [--shell-style S] [--entry-style S] [--antitamper|--no-antitamper] [--antidump|--no-antidump] [--squish] [--punish-limit N]")
  os.exit(1)
end

local CFF_STYLE_SET = { branch = true, ["repeat"] = true, guarded = true, auto = true }
local SHELL_STYLE_SET = { direct = true, wrap = true, helper = true, auto = true }
local ENTRY_STYLE_SET = { ["return"] = true, table = true, auto = true }
assert(CFF_STYLE_SET[cff_style], "unknown --cff-style " .. tostring(cff_style))
assert(SHELL_STYLE_SET[shell_style], "unknown --shell-style " .. tostring(shell_style))
assert(ENTRY_STYLE_SET[entry_style], "unknown --entry-style " .. tostring(entry_style))

if canonical and use_squish then
  error("--squish cannot be combined with --canonical (canonical output must stay byte-identical)")
end

if canonical then
  use_poly = false
  use_cff = false
  use_antitamper = false
  use_antidump = false
end

vm_path = vm_path or (assets .. "/vm.lua")
template_path = template_path or (assets .. "/template.lua")
if not seed then
  seed = tonumber(os.getenv("LURAPH_SEED") or "") or fresh_seed()
end
seed = seed & 0x7FFFFFFFFFFFFFFF

local magic = derive_magic(seed)
if canonical then
  magic = { const = 51309, proto = 1746, instr = 7821 }
end

local src = read_file(input)
local cff_stats
if not canonical and use_cff then
  local res = cff.transform(src, { seed = seed, style = cff_style })
  src = res.source
  cff_stats = res.stats
end
local bin = compiler.compile_source(src)
local b = container.Builder.new(assets, magic)
local bc, builder = compiler.compile_bytes(bin, b)

if container_out then write_file(container_out, bc) end

local vm = read_file(vm_path)
local vm_out = vm
local transformed = false
if canonical then
  transformed = false
elseif use_poly or use_antidump then
  vm_out = poly.transform(vm, {
    seed = seed,
    magic = magic,
    rename = use_poly,
    shuffle = use_poly,
    dead = use_poly,
    renumber = use_poly,
    antidump = use_antidump,
  }).source
  transformed = true
else
  -- Magic-only polymorphism still needs the numeric literals rewritten.
  vm_out = poly.transform(vm, {
    seed = seed,
    magic = magic,
    rename = false,
    shuffle = false,
    dead = false,
    renumber = false,
    antidump = false,
  }).source
  transformed = true
end

if use_antitamper then
  vm_out = protect.inject(vm_out, assets, {
    seed = seed,
    bc_bytes = bc,
    punish_limit = punish_limit,
  }).source
end

local art, shell_meta = artifact.assemble(vm_out, bc, template_path, {
  antidump = use_antidump,
  pass_vm_source = use_antitamper,
  shell_poly = not canonical,
  shell_style = shell_style,
  entry_style = entry_style,
  seed = seed,
})
if use_squish then
  art = squish.minify(art)
  local wm = "-- This file was protected using Luraph Obfuscator v14.7 [https://lura.ph/]\n\n"
  assert(art:sub(1, #wm) == wm, "squish layout mismatch (watermark/blank line)")
  assert(not art:find("\r", #wm + 1, true) and not art:find("\n", #wm + 1, true),
    "squish produced more than 3 lines")
end
write_file(output, art)

print(string.format("wrote %s (%d bytes): bc=%d, instrs=%d, protos=%d, seed=%d, magic=%d/%d/%d%s%s%s%s%s%s",
  output, #art, #bc, #builder.instrs, #builder.protos, seed,
  magic.const, magic.proto, magic.instr,
  transformed and ", poly" or "",
  cff_stats and (", cff[" .. tostring(cff_stats.style or cff_style) .. ":"
    .. tostring(cff_stats.scopes) .. "s/" .. tostring(cff_stats.states) .. "st]") or "",
  use_antitamper and ", antitamper" or "",
  use_antidump and ", antidump" or "",
  use_squish and ", squish" or "",
  (not canonical) and (", shell=" .. ((shell_meta and shell_meta.shell_style) or shell_style)
    .. ", entry=" .. ((shell_meta and shell_meta.entry_style) or entry_style)) or ""))
