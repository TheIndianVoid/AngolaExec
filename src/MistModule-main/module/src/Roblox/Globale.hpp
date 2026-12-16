#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <mutex>
#include <queue>
#include <string>
#include <unordered_set>
#include <vector>
#include <filesystem>

#include <../Common/Paths.hpp>

inline constexpr uintptr_t maxCaps = 0xFFFFFFFFFFFFFFFFull;

namespace globals
{
    inline uintptr_t lastDataModel;
    inline uintptr_t lastPlaceId;
    inline uintptr_t scriptContext;

    inline lua_State* thread;
    inline lua_State* roblox;

    inline std::filesystem::path WorkspacePath{ Paths::Workspace() };
    inline std::filesystem::path AutoExecPath{ Paths::AutoExec() };

    inline std::vector<std::string> executions;
    inline std::mutex executionsMutex;

    inline std::queue<std::function<void()>> yields;
    inline std::mutex yieldMutex;

    inline std::atomic<uint64_t> generation{ 0 };

    inline std::map<Closure*, Closure*> NewCClosureVector;
    inline std::map<Closure*, Closure*> HookedFunctions;
    inline std::map<Closure*, uint8_t> HookedMaxUpvalues;
    inline std::vector<Closure*> functionArray;

    inline std::queue<std::string> TeleportScriptsQueue;

    inline int stableCount;
    inline bool attached;

    inline int CoreGuiRef = LUA_NOREF;

    inline void RegisterGlobal(lua_State* luaState, const char* name, lua_CFunction fn)
    {
        lua_pushcfunction(luaState, fn, 0);
        Closure* funcclosure = clvalue(luaA_toobject(luaState, -1));
        globals::functionArray.push_back(funcclosure);
        lua_setglobal(luaState, name);
    }

    inline void RegisterField(lua_State* luaState, const char* name, lua_CFunction fn)
    {
        lua_pushcfunction(luaState, fn, 0);
        Closure* funcclosure = clvalue(luaA_toobject(luaState, -1));
        globals::functionArray.push_back(funcclosure);
        lua_setfield(luaState, -2, name);
    }
}