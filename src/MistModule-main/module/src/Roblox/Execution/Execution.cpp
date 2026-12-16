#include <include.hpp>

struct YieldState { uintptr_t State, TimeUsed, Useless; };
struct YieldingLuaThread { char Pad0[0x28]; lua_State* luaState; };

namespace Execution
{
    void Execute(lua_State* L, const std::string& source)
    {
        MIST_SCOPE();

        if (!L || source.empty())
        {
            MIST_WARN("nothing to execute (state=%p, %zu bytes)", L, source.size());
            return;
        }

        auto bytecode = Scheduler::Compile(source);
        if (bytecode.empty() || bytecode[0] == '\0')
        {
            MIST_ERROR("compile failed: %s",
                bytecode.empty() ? "empty bytecode" : bytecode.c_str() + 1);
            return;
        }

        lua_State* thread = lua_newthread(L);
        luaL_sandboxthread(thread);
        lua_pop(L, 1);
        TaskScheduler::SetThreadCapabilities(thread, 8, maxCaps);
        TaskScheduler::SetIdentity(thread, 8);

        if (luau_load(thread, obfuscate("AngolaExec").decrypt().c_str(),
            bytecode.c_str(), bytecode.length(), 0) != LUA_OK)
        {
            std::string err = luaL_checklstring(thread, -1, nullptr);
            lua_pop(thread, 1);
            MIST_ERROR("luau_load failed: %s", err.c_str());
            return;
        }

        if (auto* closure = clvalue(luaA_toobject(thread, -1)); closure && closure->l.p)
            TaskScheduler::SetProtoCapabilities(closure->l.p, const_cast<uintptr_t*>(&maxCaps));

        lua_getglobal(thread, obfuscate("task").decrypt().c_str());
        lua_getfield(thread, -1, obfuscate("defer").decrypt().c_str());
        if (lua_isfunction(thread, -1))
        {
            lua_remove(thread, -2);
            lua_insert(thread, -2);

            if (lua_pcall(thread, 1, 0, 0) != LUA_OK)
            {
                const char* err = lua_tostring(thread, -1);
                MIST_ERROR("task.defer failed: %s", err ? err : "unknown error");
                lua_pop(thread, 1);
            }
            else
            {
                MIST_DEBUG("script scheduled via task.defer");
            }
        }
        else
        {
            lua_pop(thread, 2);
            if (lua_pcall(thread, 0, 0, 0) != LUA_OK)
            {
                const char* err = lua_tostring(thread, -1);
                MIST_ERROR("direct execution failed: %s", err ? err : "unknown error");
                lua_pop(thread, 1);
            }
        }
    }
}