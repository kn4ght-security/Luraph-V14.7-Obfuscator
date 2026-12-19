-- Sample 06: varargs, floating-point values, binary strings, interpolation.
local function collect(...)
  local t = {...}
  return #t, t[1], t[60]
end
print("varargs:", collect(1, 2, 3, 4, 5, 6, 7, 8, 9, 10,
  11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30,
  31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50,
  51, 52, 53, 54, 55, 56, 57, 58, 59, 60))

print("floats:", 0.1, 1.5, -0.25, 1e-10, 1e10, 2^0.5)
print("ints:", 2^53, 2^62, -2^62, 9007199254740993)
print("special:", -0.0, 1 / (-0.0), math.huge, -math.huge, 0 / 0 ~= 0 / 0)

local bin = "\0\1\2\127\128\255abc"
print("bin:", #bin, string.byte(bin, 1), string.byte(bin, 4),
  string.byte(bin, 5), string.byte(bin, 6), bin:sub(7))

local long = string.rep("abcdefghijklmnopqrstuvwxyz0123456789", 18)
print("long:", #long, long:sub(1, 10), long:sub(-10))
print("interp:", `value={1 + 2}`, `x={2 * 3}`)
