-- Starter Vinnetou Lua Plugin
function on_request(req)
    vinnetou.set_header("X-Hello-Lua", "from-request-hook")
    vinnetou.log("Hello Lua intercepted " .. req.method .. " " .. req.path)
end

function on_response(req)
    vinnetou.set_header("X-Edge-Runtime", "Vinnetou-Lua")
end
