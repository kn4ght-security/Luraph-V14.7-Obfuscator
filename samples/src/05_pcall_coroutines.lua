-- Sample 05: protected calls and coroutines.
local ok, err = pcall(function() error("boom") end)
print("pcall:", ok, tostring(err):match("boom") ~= nil)

local co = coroutine.create(function(x)
  local y = coroutine.yield(x + 1)
  return y * 2
end)
print("co1:", coroutine.resume(co, 5))
print("co2:", coroutine.resume(co, 10))
print("co3:", coroutine.status(co))
