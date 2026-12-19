-- Sample 02: loops, closures, upvalues, and generic iteration.
local sum = 0
for i = 1, 10 do
  if i % 2 == 0 then continue end
  sum += i
end
for i = 3, 1, -1 do sum += i end
local i = 0
repeat i += 1 until i >= 3
while i > 0 do i -= 1 end
print("loops:", sum, i)

local function outer(x)
  local n = x
  return function(y) n += y return n end
end
local counter = outer(10)
print("closure:", counter(5), counter(7))

local factories = {}
for j = 1, 3 do
  factories[j] = function() return j * j end
end
print("capture:", factories[1](), factories[2](), factories[3]())

local out = {}
for k, v in ipairs({"a", "b", "c"}) do out[#out + 1] = k .. v end
print("generic:", table.concat(out))
