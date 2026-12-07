"""Small Roblox-shaped Lua 5.1 harness for tests that execute artifacts."""

from __future__ import annotations


def roblox_stub(
    *,
    username: str = "normal_player",
    display_name: str | None = None,
    user_id: int | None = 123,
    studio: bool = False,
    client: bool = True,
    server: bool = False,
    place_id: int = 123,
    game_id: int = 456,
    job_id: str = "job",
    extra: str = "",
    faithful: bool = False,
    executor: bool = False,
) -> str:
    if display_name is None:
        display_name = username
    uid = "nil" if user_id is None else str(user_id)
    return f"""
local function mk(cls, name)
  return {{ClassName=cls, Name=name or cls}}
end
typeof = function(v)
  if type(v) == "table" and v.ClassName then return "Instance" end
  return type(v)
end
local MT = {{
 __index = function(t, k) return nil end,
 __newindex = function(t, k, v) rawset(t, k, v) end,
 __namecall = function(t, ...) return nil end,
}}
local G = setmetatable(mk("DataModel", "game"), MT)
local W = setmetatable(mk("Workspace", "Workspace"), MT)
local PS = mk("Players", "Players")
local P = mk("Player", {username!r})
local RS = mk("RunService", "RunService")
P.DisplayName = {display_name!r}
P.UserId = {uid}
P.Parent = PS
PS.LocalPlayer = P
PS.Parent = G
PS.GetPlayers = function() return {{P}} end
W.Parent = G
G.Players = PS
G.Workspace = W
G.PlaceId = {place_id}
G.GameId = {game_id}
G.JobId = {job_id!r}
G.GetService = function(self, name)
  if name == "Players" then return PS end
  if name == "RunService" then return RS end
  if name == "HttpService" then return mk("HttpService", "HttpService") end
  return mk("Instance", name)
end
RS.IsClient = function() return {"true" if client else "false"} end
RS.IsServer = function() return {"true" if server else "false"} end
RS.IsStudio = function() return {"true" if studio else "false"} end
game = G
workspace = W
Instance = {{new=function(name) return mk("Instance", name or "Instance") end}}
Enum = {{KeyCode={{}}, UserInputType={{}}}}
{"".join(chr(10) + "  " + line for line in (
    "local realType_, realGM_ = type, getmetatable",
    "local inst_ = {[G]=true,[W]=true,[PS]=true,[P]=true,[RS]=true}",
    'type = function(v) if realType_(v)=="table" and inst_[v] then return "userdata" end return realType_(v) end',
    'getmetatable = function(v) if realType_(v)=="table" and inst_[v] then return "The metatable is locked" end return realGM_(v) end',
    'typeof = function(v) if realType_(v)=="table" and inst_[v] then return "Instance" end return realType_(v) end',
)) if faithful else ""}
{"".join(chr(10) + "  " + line for line in (
    "local realEnvX_ = getfenv()",
    "local hookedX_ = function() return 1 end",
    "debug.gethook = function() return hookedX_ end",
    "G.HttpGet = function() return \"\" end",
    "local proxyX_ = setmetatable({}, {__index = function(_, k_) return realEnvX_[k_] end})",
    "getfenv = function() return proxyX_ end",
    "getgenv = function() return proxyX_ end",
    "getrawmetatable = getmetatable",
    "hookfunction = function(f) return f end",
    "decompile = function() return \"\" end",
)) if executor else ""}
{extra}
"""
