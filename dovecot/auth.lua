-- Only root auth workers can connect. Never expose keys to SMTP or a userdb lookup.
local users = { @users@ }
local unix = assert(package.loadlib("@unix@", "luaopen_socket_unix"))()

local function query(user, protocol, password)
    local sock = assert(unix.stream())
    sock:settimeout(5)
    assert(sock:connect("@socket@"))
    local hex = (password or ""):gsub(".", function(c) return string.format("%02x", c:byte()) end)
    assert(sock:send(user .. " " .. protocol .. " " .. hex .. "\n"))
    local response = assert(sock:receive("*l"))
    sock:close()
    local status, data = response:match("^(%w+) (.*)$")
    local fields = {}
    for name, value in data:gmatch("([^ =]+)=([^ ]+)") do fields[name] = value end
    return status, fields
end

function auth_password_verify(req, password)
    local auth = dovecot.auth
    if not users[req.user] then return auth.PASSDB_RESULT_USER_UNKNOWN, "" end
    -- The declarative verifier is accepted only until the initial seal.
    local verified = false
    for line in io.lines("/run/dovecot2/passwd") do
        local name, hash = line:match("^([^:]+):([^:]+):")
        if name == req.user then
            verified = req:password_verify(hash, password) == 1
            break
        end
    end
    local status, fields = query(req.user, (verified and "1" or "0") .. req.protocol, password)
    if status == "bad" then return auth.PASSDB_RESULT_PASSWORD_MISMATCH, "" end
    if status ~= "ok" then return auth.PASSDB_RESULT_INTERNAL_FAILURE, "Mailbox temporarily unavailable" end
    local extra = {}
    for name, value in pairs(fields) do extra["userdb_" .. name] = value end
    return auth.PASSDB_RESULT_OK, extra
end

-- The original declarative userdb still enumerates every account.
function auth_userdb_iterate()
    return {}
end

function auth_userdb_lookup(req)
    local auth = dovecot.auth
    if not users[req.user] then return auth.USERDB_RESULT_USER_UNKNOWN, "" end
    local status, fields = query(req.user, "lookup")
    if status ~= "ok" then return auth.USERDB_RESULT_INTERNAL_FAILURE, "Mailbox temporarily unavailable" end
    return auth.USERDB_RESULT_OK, fields
end
