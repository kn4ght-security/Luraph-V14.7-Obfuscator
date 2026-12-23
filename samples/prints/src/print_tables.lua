-- Print sample: tables, iteration, and mixed values.
local rows = {10, 20, 30, 40}
print("array:", #rows, rows[1], rows[4], table.concat(rows, "|"))
local config = {name = "replica", version = 14}
print("fields:", config.name, config["version"])
for index, value in ipairs({"x", "y", "z"}) do
  print("iter", index, value)
end
print("flags:", true, false, nil, 1.5)
