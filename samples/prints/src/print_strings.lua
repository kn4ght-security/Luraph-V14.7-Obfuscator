-- Print sample: string operations and escapes.
local s = "Luraph v14.7 replica"
print("upper:", s:upper())
print("slice:", s:sub(1, 6), "length:", #s)
print("repeat:", string.rep("ab", 4))
print("escape:", "tab\tend", "quote=\"ok\"")
local name, count = string.match("item-42", "(%a+)%-(%d+)")
print("match:", name, count)
local replaced, subs = string.gsub("a1b2c3", "%d", "#")
print("gsub:", replaced, subs)
