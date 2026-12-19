#!/usr/bin/env lua5.4
-- Standalone self-test: obfuscate each source with the replica, run the direct
-- source and the protected artifact through Luau, and compare outputs.

local function dirname(p) return (p and p:match("^(.*)[/\\]")) or "." end
local here = dirname(arg and arg[0])
package.path = here .. "/luraph/?.lua;" .. here .. "/?.lua;" .. package.path

local compiler = require("compiler")
local container = require("container")
local artifact = require("artifact")
local poly = require("poly")
local cff = require("cff")
local protect = require("protect")
local squish = require("squish")

local LUAU = os.getenv("LUAU") or "/tmp/opencode/luau/build/luau"
local TMP = "/tmp/opencode/replica_selftest"
local ASSETS = here .. "/assets"

local function read_file(p)
  local f = assert(io.open(p, "rb")); local d = f:read("*a"); f:close(); return d
end
local function write_file(p, d)
  local f = assert(io.open(p, "wb")); f:write(d); f:close()
end
local function sh(cmd) os.execute(cmd) end
local function read_out(p)
  local f = io.open(p, "rb"); if not f then return "" end
  local d = f:read("*a"); f:close(); return d
end

local CASES = {
  varargs = [[
local function f(...) local t={...} return #t, t[1], t[60] end
print(f(1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,
31,32,33,34,35,36,37,38,39,40,41,42,43,44,45,46,47,48,49,50,51,52,53,54,55,56,57,58,59,60))
]],
  closures = [[
local function outer(x)
  local n=x
  return function(y) n+=y return n end
end
local c=outer(10)
print(c(5),c(7))
local fs={}
for i=1,3 do fs[i]=function() return i end end
print(fs[1](),fs[2](),fs[3]())
]],
  loops = [[
local s=0
for i=1,10 do if i%2==0 then continue end s+=i end
for i=3,1,-1 do s+=i end
local i=0 repeat i+=1 until i>=3
while i>0 do i-=1 end
print(s,i)
local out={}
for k,v in ipairs({"a","b","c"}) do out[#out+1]=k..v end
print(table.concat(out))
]],
  tables = [[
local t={3,1,2}
table.sort(t)
table.insert(t,4)
print(table.concat(t,","),table.remove(t),#t)
local u={a={b={}}}
u.a.b.c=1 u.a.b["d"]=2
print(u.a.b.c,u.a.b.d)
]],
  strings = [[
local s="Hello, Luraph!"
print(s:upper(),#s,s:sub(1,5),string.format("%d-%s",42,"ok"))
print(string.gsub("a1b2","%d","#"))
print(string.match("hello 42","(%a+) (%d+)"))
]],
  meta = [[
local mt={__index=function(_,k) return "missing:"..k end,__add=function(a,b) return a.v+b.v end}
local a=setmetatable({v=7},mt)
local b=setmetatable({v=8},mt)
print(a.v,b.v,a+b,a.zzz)
]],
  pcall_co = [[
local ok,err=pcall(function() error("boom") end)
print("pcall",ok,tostring(err):match("boom")~=nil)
local co=coroutine.create(function(x) local y=coroutine.yield(x+1) return y*2 end)
print("co1",coroutine.resume(co,5))
print("co2",coroutine.resume(co,10))
print("co3",coroutine.status(co))
]],
  floats = [[
print(0.1,1.5,-0.25,1e-10,1e10,2^0.5)
print(2^53,2^62,-2^62,9007199254740993)
print(-0.0,1/(-0.0),math.huge,-math.huge,0/0~=0/0)
]],
  longstr = (function()
    local s = string.rep("abcdefghijklmnopqrstuvwxyz0123456789", 18)
    return ("local s=[==[%s]==] print(#s,s:sub(1,10),s:sub(-10))"):format(s)
  end)(),
  binstr = 'local s="\\0\\1\\2\\127\\128\\255abc" print(#s,string.byte(s,1),string.byte(s,4),string.byte(s,5),string.byte(s,6),s:sub(7))',
  interp = [[
print(`value={1+2}`, `x={2*3}`)
]],
  locals210 = (function()
    local t = {}
    for i = 0, 209 do t[#t + 1] = ("local v%d=%d"):format(i, i) end
    t[#t + 1] = "print(v0,v105,v209)"
    return table.concat(t, "\n")
  end)(),
}

os.execute("mkdir -p " .. TMP)
local vm = read_file(ASSETS .. "/vm.lua")
local template = ASSETS .. "/template.lua"
local pass, fail = 0, 0

local function build_artifact(src, sp, mode, seed, opts)
  opts = opts or {}
  local compile_src = src
  if mode ~= "canonical" then
    local cres = cff.transform(src, { seed = seed, style = opts.cff_style })
    compile_src = cres.source
  end
  local bcbin = compiler.compile_source(compile_src, sp .. "." .. mode .. ".build.lua")
  local magic
  if mode == "canonical" then
    magic = { const = 51309, proto = 1746, instr = 7821 }
  else
    magic = {
      const = 52309 + (seed % 30000),
      proto = 1946 + ((seed >> 3) % 3000),
      instr = 8121 + ((seed >> 7) % 12000),
    }
  end
  local b = container.Builder.new(ASSETS, magic)
  local bcbytes = compiler.compile_bytes(bcbin, b)
  local artifact_bc = bcbytes
  local vm_out = vm
  if mode ~= "canonical" then
    vm_out = poly.transform(vm, {
      seed = seed, magic = magic, antidump = true,
    }).source
    vm_out = protect.inject(vm_out, ASSETS, {
      seed = seed,
      bc_bytes = bcbytes,
      punish_limit = 16,
    }).source
    if opts.tamper_vm then
      vm_out = vm_out:gsub("^%-%- %x+", "-- tampered-vm", 1)
      assert(vm_out:find("tampered%-vm"), "selftest: could not tamper VM source")
    end
    if opts.tamper_bc then
      artifact_bc = bcbytes .. "\0"
    end
  end
  local out, meta = artifact.assemble(vm_out, artifact_bc, template, {
    antidump = mode ~= "canonical",
    pass_vm_source = mode ~= "canonical",
    shell_poly = mode ~= "canonical",
    shell_style = opts.shell_style,
    entry_style = opts.entry_style,
    seed = seed,
  })
  if mode ~= "canonical" then
    out = squish.minify(out)
    local wm = "-- This file was protected using Luraph Obfuscator v14.7 [https://lura.ph/]"
    assert(not out:find("\r"), "selftest: protected artifact contains CR")
    assert(select(2, out:gsub("\n", "")) == 2, "selftest: protected artifact must have exactly 3 lines")
    assert(out:sub(1, #wm + 2) == wm .. "\n\n", "selftest: Luraph watermark/blank line layout mismatch")
    local payload = out:sub(#wm + 3)
    assert(payload ~= "" and not payload:find("[\r\n]"),
      "selftest: protected payload is not a single line 3")
    assert(not out:find("__lph", 1, true), "selftest: visible anti-tamper marker leaked")
  end
  return out, meta
end

local seed = 0x51A7
for name, src in pairs(CASES) do
  local sp = TMP .. "/" .. name .. ".lua"
  local ap = TMP .. "/" .. name .. ".art.lua"
  local cp = TMP .. "/" .. name .. ".canon.lua"
  local o1 = TMP .. "/" .. name .. ".direct.out"
  local o2 = TMP .. "/" .. name .. ".vm.out"
  local o3 = TMP .. "/" .. name .. ".canon.out"
  local ok, err = pcall(function()
    write_file(sp, src)
    seed = seed + 1
    write_file(ap, build_artifact(src, sp, "protected", seed))
    write_file(cp, build_artifact(src, sp, "canonical", seed))
  end)
  if not ok then
    print(("FAIL %-12s build: %s"):format(name, tostring(err):sub(1, 160)))
    fail = fail + 1
  else
    sh(("%q %q > %q 2>&1"):format(LUAU, sp, o1))
    sh(("%q %q > %q 2>&1"):format(LUAU, ap, o2))
    sh(("%q %q > %q 2>&1"):format(LUAU, cp, o3))
    local a, v, c = read_out(o1), read_out(o2), read_out(o3)
    if a == v and a == c then
      print(("PASS %-12s %s"):format(name, (a:gsub("\n", " | "):sub(1, 70))))
      pass = pass + 1
    else
      print(("FAIL %-12s direct=%q protected=%q canonical=%q"):format(
        name, a:sub(1, 100), v:sub(1, 100), c:sub(1, 100)))
      fail = fail + 1
    end
  end
end

-- Source-level CFF check: the flattened source itself must run identically
-- through Luau and actually contain the dispatcher state machine.
local cff_src = CASES.loops
local cff_sp = TMP .. "/cff_loops.lua"
local cff_out1 = TMP .. "/cff_loops.direct.out"
local cff_out2 = TMP .. "/cff_loops.cff.out"
local cff_res = cff.transform(cff_src, { seed = 0xCFF1 })
write_file(cff_sp .. ".direct", cff_src)
write_file(cff_sp .. ".flat", cff_res.source)
sh(("%q %q > %q 2>&1"):format(LUAU, cff_sp .. ".direct", cff_out1))
sh(("%q %q > %q 2>&1"):format(LUAU, cff_sp .. ".flat", cff_out2))
if read_out(cff_out1) == read_out(cff_out2)
    and cff_res.source:find("while true do", 1, true)
    and cff_res.stats.states > 0 then
  print(("PASS %-12s %s"):format("cff", "flattened source matches direct output"))
  pass = pass + 1
else
  print("FAIL cff          flattened source mismatched or not flattened")
  fail = fail + 1
end

-- Alternate CFF dispatcher styles: repeat-until and guarded-while shapes
-- must produce the same runtime output and differ structurally from branch.
for _, style in ipairs({ "repeat", "guarded" }) do
  local alt = cff.transform(cff_src, { seed = 0xCFF2, style = style })
  local dp = TMP .. "/cff_loops_" .. style .. ".direct"
  local fp = TMP .. "/cff_loops_" .. style .. ".flat"
  local od = TMP .. "/cff_loops_" .. style .. ".direct.out"
  local of = TMP .. "/cff_loops_" .. style .. ".flat.out"
  write_file(dp, cff_src)
  write_file(fp, alt.source)
  sh(("%q %q > %q 2>&1"):format(LUAU, dp, od))
  sh(("%q %q > %q 2>&1"):format(LUAU, fp, of))
  local marker = (style == "repeat") and "until false" or " ~= 0x"
  if read_out(od) == read_out(of) and alt.stats.style == style
      and alt.source:find(marker, 1, true) and alt.source ~= cff_res.source then
    print(("PASS %-12s %s dispatcher matches direct output"):format("cff_" .. style, style))
    pass = pass + 1
  else
    print(("FAIL %-12s output mismatch or missing %s shape"):format("cff_" .. style, style))
    fail = fail + 1
  end
end

-- Loader-shell polymorphism: protected builds with different seeds must not
-- share the same outer return(function...) wrapper.
local function strip_blobs_and_strings(src)
  local out = {}
  local i, n = 1, #src
  while i <= n do
    local c = src:sub(i, i)
    if c == '"' or c == "'" then
      local q = c
      local j = i + 1
      while j <= n do
        local d = src:sub(j, j)
        if d == "\\" then j = j + 2
        elseif d == q then j = j + 1; break
        else j = j + 1 end
      end
      out[#out + 1] = "S"
      i = j
    elseif c == "[" then
      local eq = src:match("^%[(=*)%[", i)
      if eq then
        local close = "]" .. eq .. "]"
        local e = src:find(close, i + #eq + 2, true)
        out[#out + 1] = "S"
        i = e and (e + #close) or (n + 1)
      else
        out[#out + 1] = c
        i = i + 1
      end
    else
      out[#out + 1] = c
      i = i + 1
    end
  end
  return table.concat(out)
end

local poly_src = 'local t=0 for i=1,4 do t+=i end print("poly",t)'
local poly_sp = TMP .. "/poly_shell.lua"
write_file(poly_sp, poly_src)
local ok_p1, art_p1 = pcall(function()
  return build_artifact(poly_src, poly_sp, "protected", 0x1111,
    { entry_style = "return" })
end)
local ok_p2, art_p2 = pcall(function()
  return build_artifact(poly_src, poly_sp, "protected", 0x2222,
    { entry_style = "return" })
end)
if ok_p1 and ok_p2 then
  local wm = "-- This file was protected using Luraph Obfuscator v14.7 [https://lura.ph/]\n\n"
  local shell1 = strip_blobs_and_strings(art_p1:sub(#wm + 1):match("^[^\n]*"))
  local shell2 = strip_blobs_and_strings(art_p2:sub(#wm + 1):match("^[^\n]*"))
  if shell1 ~= shell2 and shell1:find("return(function()", 1, true)
      and shell2:find("return(function()", 1, true) then
    print(("PASS %-12s %s"):format("shell_poly", "wrapper differs across seeds"))
    pass = pass + 1
  else
    print("FAIL shell_poly   wrapper did not change across seeds")
    fail = fail + 1
  end
else
  print("FAIL shell_poly   build failed: " .. tostring(ok_p1 and art_p2 or art_p1):sub(1, 120))
  fail = fail + 1
end

-- Alternate loader wrapper shapes: direct, wrap and helper with the same
-- source/seed must all execute identically but render distinct wrappers.
do
  local style_art = {}
  local ok_styles = true
  local direct_sp = TMP .. "/shell_styles_src.lua"
  local direct_op = TMP .. "/shell_styles.direct.out"
  write_file(direct_sp, poly_src)
  sh(("%q %q > %q 2>&1"):format(LUAU, direct_sp, direct_op))
  local direct_bytes = read_out(direct_op)
  for _, style in ipairs({ "direct", "wrap", "helper" }) do
    local sp = TMP .. "/shell_styles_" .. style .. ".lua"
    write_file(sp, poly_src)
    local okb, artb = pcall(function()
      return build_artifact(poly_src, sp, "protected", 0x3333,
        { shell_style = style, entry_style = "return" })
    end)
    if not okb then
      print(("FAIL %-12s build %s: %s"):format("shell_" .. style, style, tostring(artb):sub(1, 120)))
      ok_styles = false
    else
      local ap = TMP .. "/shell_styles_" .. style .. ".art.lua"
      local aout = TMP .. "/shell_styles_" .. style .. ".out"
      write_file(ap, artb)
      sh(("%q %q > %q 2>&1"):format(LUAU, ap, aout))
      local wm = "-- This file was protected using Luraph Obfuscator v14.7 [https://lura.ph/]\n\n"
      style_art[style] = strip_blobs_and_strings(artb:sub(#wm + 1):match("^[^\n]*"))
      if read_out(aout) ~= direct_bytes then
        print(("FAIL %-12s output mismatch"):format("shell_" .. style))
        ok_styles = false
      end
    end
  end
  if ok_styles and style_art.direct and style_art.wrap and style_art.helper
      and style_art.direct ~= style_art.wrap
      and style_art.direct ~= style_art.helper
      and style_art.wrap ~= style_art.helper then
    print(("PASS %-12s direct/wrap/helper wrappers all distinct"):format("shell_styles"))
    pass = pass + 1
  else
    print("FAIL shell_styles wrapper shapes missing or not distinct")
    fail = fail + 1
  end
end

-- Top-level entry polymorphism: both real corpus entry forms must run
-- identically and render a distinct top-level shape:
--   return(function(...) ... end)(...)
--   return({...}):method()(...)
local function entry_shape_of(payload)
  if payload:match("^return%(function") then return "return" end
  if payload:match("^return%({") then
    local method = payload:match(
      "}%):([A-Za-z_][A-Za-z0-9_]*)%(%)%(%.%.%.%);?$")
    if method and payload:find(method .. "=function(", 1, true) then
      return "table"
    end
  end
  return "unknown"
end

do
  local entry_styles = { "return", "table" }
  local direct_sp = TMP .. "/entry_styles_src.lua"
  local direct_op = TMP .. "/entry_styles.direct.out"
  write_file(direct_sp, poly_src)
  sh(("%q %q > %q 2>&1"):format(LUAU, direct_sp, direct_op))
  local direct_bytes = read_out(direct_op)
  local sigs, ok_entries = {}, true
  local wm = "-- This file was protected using Luraph Obfuscator v14.7 [https://lura.ph/]\n\n"
  for _, style in ipairs(entry_styles) do
    local sp = TMP .. "/entry_styles_" .. style .. ".lua"
    write_file(sp, poly_src)
    local okb, artb, meta = pcall(function()
      return build_artifact(poly_src, sp, "protected", 0x4444,
        { shell_style = "direct", entry_style = style })
    end)
    if not okb then
      print(("FAIL %-12s build %s: %s"):format("entry_" .. style, style,
        tostring(artb):sub(1, 140)))
      ok_entries = false
    else
      local ap = TMP .. "/entry_styles_" .. style .. ".art.lua"
      local aout = TMP .. "/entry_styles_" .. style .. ".out"
      write_file(ap, artb)
      sh(("%q %q > %q 2>&1"):format(LUAU, ap, aout))
      local payload = artb:sub(#wm + 1):match("^[^\n]*")
      local sig = strip_blobs_and_strings(payload)
      local shape = entry_shape_of(payload)
      sigs[style] = sig
      if not meta or meta.entry_style ~= style or shape ~= style
          or read_out(aout) ~= direct_bytes then
        print(("FAIL %-12s meta=%s shape=%s output=%s"):format(
          "entry_" .. style,
          tostring(meta and meta.entry_style), tostring(shape),
          tostring(read_out(aout) == direct_bytes)))
        ok_entries = false
      end
    end
  end
  if ok_entries then
    for i = 1, #entry_styles do
      for j = i + 1, #entry_styles do
        if sigs[entry_styles[i]] == sigs[entry_styles[j]] then
          ok_entries = false
        end
      end
    end
  end
  if ok_entries then
    print(("PASS %-12s both real entry forms execute identically and are distinct"):format(
      "entry_styles"))
    pass = pass + 1
  else
    print("FAIL entry_styles entry wrappers missing, duplicated, or mismatched")
    fail = fail + 1
  end
end

-- Default protected builds choose the entry form by seed; across seeds both
-- real corpus top-level shapes (return-function and table-method) must appear.
do
  local direct_sp = TMP .. "/entry_poly_src.lua"
  local direct_op = TMP .. "/entry_poly.direct.out"
  write_file(direct_sp, poly_src)
  sh(("%q %q > %q 2>&1"):format(LUAU, direct_sp, direct_op))
  local direct_bytes = read_out(direct_op)
  local seen, seen_count, ok_poly = {}, 0, true
  local wm = "-- This file was protected using Luraph Obfuscator v14.7 [https://lura.ph/]\n\n"
  for k = 1, 10 do
    local sp = TMP .. "/entry_poly_" .. k .. ".lua"
    write_file(sp, poly_src)
    local okb, artb, meta = pcall(function()
      return build_artifact(poly_src, sp, "protected", 0x7100 + k)
    end)
    if not okb then
      print(("FAIL %-12s build %d: %s"):format("entry_poly", k,
        tostring(artb):sub(1, 120)))
      ok_poly = false
    else
      local ap = TMP .. "/entry_poly_" .. k .. ".art.lua"
      local aout = TMP .. "/entry_poly_" .. k .. ".out"
      write_file(ap, artb)
      sh(("%q %q > %q 2>&1"):format(LUAU, ap, aout))
      local payload = artb:sub(#wm + 1):match("^[^\n]*")
      local shape = entry_shape_of(payload)
      local style = meta and meta.entry_style
      if not style or shape ~= style or read_out(aout) ~= direct_bytes then
        ok_poly = false
      end
      if style and not seen[style] then
        seen[style] = true
        seen_count = seen_count + 1
      end
    end
  end
  if ok_poly and seen_count == 2 then
    print(("PASS %-12s seed-selected entry forms vary (%d shapes)"):format(
      "entry_poly", seen_count))
    pass = pass + 1
  else
    print(("FAIL %-12s entry forms did not vary correctly (shapes=%d)"):format(
      "entry_poly", seen_count))
    fail = fail + 1
  end
end

-- Canonical regression: exact 51,587-byte canonical reference must remain
-- byte-identical when the reference fixtures are available.
if io.open("/tmp/opencode/cli_test.lua", "rb") and io.open("/tmp/opencode/cli.canon.lua", "rb") then
  local canon_out = TMP .. "/canonical_cli.lua"
  sh(("%q %q /tmp/opencode/cli_test.lua %q --canonical > /dev/null 2>&1"):format(
    "lua5.4", here .. "/luraph.lua", canon_out))
  local got = read_out(canon_out)
  local want = read_out("/tmp/opencode/cli.canon.lua")
  if #got == 51587 and got == want then
    print(("PASS %-12s canonical output is 51587 bytes and byte-identical"):format("canonical"))
    pass = pass + 1
  else
    print(("FAIL %-12s canonical bytes=%d expected=51587 identical=%s"):format(
      "canonical", #got, tostring(got == want)))
    fail = fail + 1
  end
  local canon_squish_out = TMP .. "/canonical_squish.lua"
  os.remove(canon_squish_out)
  local cs_ok = os.execute(("%q %q /tmp/opencode/cli_test.lua %q --canonical --squish >/dev/null 2>&1"):format(
    "lua5.4", here .. "/luraph.lua", canon_squish_out))
  if not cs_ok and read_out(canon_squish_out) == "" then
    print(("PASS %-12s --canonical --squish rejected"):format("canon_squish"))
    pass = pass + 1
  else
    print("FAIL canon_squish canonical+squish was not rejected")
    fail = fail + 1
  end
end

-- Negative tamper tests: a modified decoded VM source, modified container
-- bytes, and a hooked host builtin must all fail the hidden guard.
local function run_capture(path, outpath)
  local ok, why, code = os.execute(("%q %q > %q 2>&1"):format(LUAU, path, outpath))
  local rc = 0
  if not ok then
    if type(why) == "number" then rc = why else rc = code or 1 end
  end
  return rc, read_out(outpath)
end

local tamper_src = 'print("tamper-case")'
local tamper_sp = TMP .. "/tamper_case.lua"
write_file(tamper_sp, tamper_src)
local tamper_seed = 0x7A11
local tamper_cases = {
  {
    name = "tamper_vm",
    build = function()
      return build_artifact(tamper_src, tamper_sp, "protected", tamper_seed, { tamper_vm = true })
    end,
  },
  {
    name = "tamper_bc",
    build = function()
      return build_artifact(tamper_src, tamper_sp, "protected", tamper_seed, { tamper_bc = true })
    end,
  },
  {
    name = "tamper_hook",
    build = function()
      return 'tostring=function() return "hooked" end;'
        .. build_artifact(tamper_src, tamper_sp, "protected", tamper_seed)
    end,
  },
}
for _, tc in ipairs(tamper_cases) do
  local tp = TMP .. "/" .. tc.name .. ".lua"
  local op = TMP .. "/" .. tc.name .. ".out"
  local ok, built = pcall(tc.build)
  if not ok then
    print(("FAIL %-12s build: %s"):format(tc.name, tostring(built):sub(1, 120)))
    fail = fail + 1
  else
    write_file(tp, built)
    local rc, out = run_capture(tp, op)
    if rc ~= 0 and out:find("Luraph integrity check failed", 1, true) then
      print(("PASS %-12s rejected tamper (exit=%d)"):format(tc.name, rc))
      pass = pass + 1
    else
      print(("FAIL %-12s exit=%d output=%q"):format(tc.name, rc, out:sub(1, 120)))
      fail = fail + 1
    end
  end
end

print(("-- %d passed, %d failed"):format(pass, fail))
os.exit(fail == 0 and 0 or 1)
