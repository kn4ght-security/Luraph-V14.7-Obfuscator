-- Assemble a full Luraph v14.7-shaped .lua file: the original loader shell
-- with blob1 = protected VM source, blob2 = container bytes (LZ + base85).

local pack = require("pack")

local M = {}

function M.load_shell(path)
  local f = assert(io.open(path, "rb"))
  local s = f:read("*a")
  f:close()

  local lph = s:find("LPH>", 1, true)
  local start = (lph and (lph - 10)) or 1
  if start < 1 then start = 1 end
  local i1 = s:find("[=[", start, true)
  assert(i1, "blob1 open marker not found")
  local j1 = s:find("]=]", i1, true)
  assert(j1, "blob1 close marker not found")
  local i2 = s:find("[=[", j1, true)
  assert(i2, "blob2 open marker not found")
  local j2 = s:find("]=]", i2, true)
  assert(j2, "blob2 close marker not found")

  return s:sub(1, i1 + 2), s:sub(j1, i2 + 2), s:sub(j2)
end

local function long_open(level)
  return "[" .. string.rep("=", level) .. "["
end

local function long_close(level)
  return "]" .. string.rep("=", level) .. "]"
end

-- Smallest long-bracket level whose closing delimiter does not occur in text.
local function safe_level(text)
  local level = 1
  while text:find(long_close(level), 1, true) do
    level = level + 1
  end
  return level
end

function M.assemble(vm_bytes, bc_bytes, template_path, opts)
  opts = opts or {}
  if opts.shell_poly then
    return require("shell").assemble(vm_bytes, bc_bytes, template_path, opts)
  end
  local pre, mid, post = M.load_shell(template_path)
  local blob1 = pack.make_blob(vm_bytes)
  local blob2 = pack.make_blob(bc_bytes)

  local call = opts.pass_vm_source and "x(f,U)" or "x(f)"

  if opts.antidump then
    -- Anti-dump: clear decoded VM source, container and loader locals once the
    -- payload function has been constructed, before it is returned.
    local tail = "return x(f);end)()(...);"
    local ti = assert(post:find(tail, 1, true), "loader post: tail not found")
    local rname = opts.antidump_name
    if not rname then
      rname = "_r" .. string.format("%x", (opts.seed or os.time()) & 0xffffffffff)
    end
    local newtail = "local " .. rname .. "=" .. call .. ";U=nil;f=nil;I=nil;D=nil;x=nil;return "
      .. rname .. ";end)()(...);"
    post = post:sub(1, ti - 1) .. newtail .. post:sub(ti + #tail)
  elseif opts.pass_vm_source then
    local tail = "return x(f);end)()(...);"
    local ti = assert(post:find(tail, 1, true), "loader post: tail not found")
    post = post:sub(1, ti - 1) .. "return x(f,U);end)()(...);"
      .. post:sub(ti + #tail)
  end

  -- The canonical shell uses [=[ ... ]=]. When a blob happens to contain
  -- "]=]" (base85 can produce it), escalate that literal to [==[ ... ]==]
  -- and keep the shell code unchanged.
  local l1 = safe_level(blob1)
  local l2 = safe_level(blob2)
  pre  = pre:sub(1, -4) .. long_open(l1)
  mid  = long_close(l1) .. mid:sub(4)
  mid  = mid:sub(1, -4) .. long_open(l2)
  post = long_close(l2) .. post:sub(4)

  local out = pre .. blob1 .. mid .. blob2 .. post
  return out
end

return M
