-- Lua/Luau source squisher: removes comments and joins all Code into one line
-- while preserving string literals and token boundaries.  Output layout matches
-- real Luraph artifacts: line 1 watermark, line 2 blank, line 3 squished code.
-- Used as an optional artifact post-pass; canonical mode does not call it.

local M = {}

local WATERMARK_TEXT = "This file was protected using Luraph Obfuscator v14.7 [https://lura.ph/]"
local WATERMARK_LINE = "-- " .. WATERMARK_TEXT

local TWO_CHAR = {
  [".."] = true, ["=="] = true, ["~="] = true, ["<="] = true, [">="] = true,
  ["//"] = true, ["::"] = true, ["<<"] = true, [">>"] = true,
  ["+="] = true, ["-="] = true, ["*="] = true, ["/="] = true,
  ["%="] = true, ["^="] = true, ["->"] = true,
  ["&&"] = true, ["||"] = true,
}

local function long_open_at(s, i)
  if s:sub(i, i) ~= "[" then return nil end
  local j = i + 1
  while s:sub(j, j) == "=" do j = j + 1 end
  if s:sub(j, j) ~= "[" then return nil end
  return j - i - 1, j + 1
end

local function quote_content(content)
  local out = {'"'}
  local i = 1
  while i <= #content do
    local b = content:byte(i)
    if b == 13 and content:byte(i + 1) == 10 then
      out[#out + 1] = "\\n"
      i = i + 2
    elseif b == 10 then
      out[#out + 1] = "\\n"
      i = i + 1
    elseif b == 13 then
      out[#out + 1] = "\\r"
      i = i + 1
    elseif b == 34 then
      out[#out + 1] = '\\"'
      i = i + 1
    elseif b == 92 then
      out[#out + 1] = "\\\\"
      i = i + 1
    elseif b < 32 or b == 127 then
      out[#out + 1] = string.format("\\%03d", b)
      i = i + 1
    else
      out[#out + 1] = string.char(b)
      i = i + 1
    end
  end
  out[#out + 1] = '"'
  return table.concat(out)
end

local function scan_short(s, i)
  local q = s:sub(i, i)
  local j = i + 1
  while j <= #s do
    local c = s:sub(j, j)
    if c == "\\" then
      j = j + 2
    elseif c == q then
      return s:sub(i, j), j + 1
    else
      j = j + 1
    end
  end
  return s:sub(i), #s + 1
end

local function scan_number(s, i)
  local j = i
  local n = #s
  local c0, c1 = s:sub(i, i), s:sub(i + 1, i + 1)
  if c0 == "0" and (c1 == "x" or c1 == "X") then
    j = i + 2
    while j <= n and s:sub(j, j):match("[0-9A-Fa-f_]") do j = j + 1 end
    if s:sub(j, j) == "." and s:sub(j + 1, j + 1) ~= "." then
      j = j + 1
      while j <= n and s:sub(j, j):match("[0-9A-Fa-f_]") do j = j + 1 end
    end
    local p = s:sub(j, j)
    if p == "p" or p == "P" then
      j = j + 1
      if s:sub(j, j) == "+" or s:sub(j, j) == "-" then j = j + 1 end
      while j <= n and s:sub(j, j):match("[0-9_]") do j = j + 1 end
    end
  else
    if c0 == "." then j = i + 1 end
    while j <= n and s:sub(j, j):match("[0-9_]") do j = j + 1 end
    if s:sub(j, j) == "." and s:sub(j + 1, j + 1) ~= "." then
      j = j + 1
      while j <= n and s:sub(j, j):match("[0-9_]") do j = j + 1 end
    end
    local e = s:sub(j, j)
    if e == "e" or e == "E" then
      j = j + 1
      if s:sub(j, j) == "+" or s:sub(j, j) == "-" then j = j + 1 end
      while j <= n and s:sub(j, j):match("[0-9_]") do j = j + 1 end
    end
  end
  return s:sub(i, j - 1), j
end

local function needs_space(prev, prev_kind, tok)
  local l = prev:sub(-1)
  local f = tok:sub(1, 1)
  if l:match("[A-Za-z0-9_]") and f:match("[A-Za-z0-9_]") then return true end
  if prev_kind == "number" and f == "." then return true end
  if l == "-" and f == "-" then return true end
  if l == "." and f == "." then return true end
  if l == "[" and (f == "[" or f == "=") then return true end
  if TWO_CHAR[l .. f] then return true end
  return false
end

function M.minify(src)
  local out = {}
  local prev, prev_kind
  local i, n = 1, #src

  local function emit(tok, kind)
    if prev and needs_space(prev, prev_kind, tok) then
      out[#out + 1] = " "
    end
    out[#out + 1] = tok
    prev, prev_kind = tok, kind
  end

  while i <= n do
    local c = src:sub(i, i)
    if c:match("%s") then
      i = i + 1
    elseif c == "-" and src:sub(i + 1, i + 1) == "-" then
      local level, content_start = long_open_at(src, i + 2)
      if level then
        local close = "]" .. string.rep("=", level) .. "]"
        local _, e = src:find(close, content_start, true)
        i = e and (e + 1) or (n + 1)
      else
        local nl = src:find("\n", i + 2, true)
        local stop = nl or (n + 1)
        local text = src:sub(i + 2, stop - 1)
        if text:sub(-1) == "\r" then text = text:sub(1, -2) end
        if text == " " .. WATERMARK_TEXT then
          -- Line 1: original Luraph watermark; line 2: blank; line 3: code.
          emit(WATERMARK_LINE, "op")
          out[#out + 1] = "\n\n"
          prev, prev_kind = nil, nil
        end
        i = nl and (nl + 1) or (n + 1)
      end
    elseif c == '"' or c == "'" then
      local tok, ni = scan_short(src, i)
      emit(tok, "string")
      i = ni
    elseif c == "[" and long_open_at(src, i) then
      local level, content_start = long_open_at(src, i)
      local close = "]" .. string.rep("=", level) .. "]"
      local close_start, close_end = src:find(close, content_start, true)
      if not close_start then
        error("squish: unterminated long string")
      end
      local raw = src:sub(i, close_end)
      if raw:find("[\r\n]") then
        local content = src:sub(content_start, close_start - 1)
        if content:sub(1, 2) == "\r\n" then
          content = content:sub(3)
        elseif content:sub(1, 1) == "\n" or content:sub(1, 1) == "\r" then
          content = content:sub(2)
        end
        emit(quote_content(content), "string")
      else
        emit(raw, "string")
      end
      i = close_end + 1
    elseif c:match("[A-Za-z_]") then
      local j = i + 1
      while j <= n and src:sub(j, j):match("[A-Za-z0-9_]") do j = j + 1 end
      emit(src:sub(i, j - 1), "word")
      i = j
    elseif c:match("%d") or (c == "." and src:sub(i + 1, i + 1):match("%d")) then
      local tok, ni = scan_number(src, i)
      emit(tok, "number")
      i = ni
    else
      local three = src:sub(i, i + 2)
      local two = src:sub(i, i + 1)
      if three == "..." or three == "..=" then
        emit(three, "op")
        i = i + 3
      elseif TWO_CHAR[two] then
        emit(two, "op")
        i = i + 2
      else
        emit(c, "op")
        i = i + 1
      end
    end
  end

  return table.concat(out)
end

return M
