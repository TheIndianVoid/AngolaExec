#pragma once

#include <include.hpp>

namespace Metatable {
    int setreadonly(lua_State* L)
    {
        luaL_checktype(L, 1, LUA_TTABLE);
        bool readOnly = luaL_optboolean(L, 2, false);

        lua_setreadonly(L, 1, readOnly);
        return 0;
    }

    int isreadonly(lua_State* L)
    {
        luaL_checktype(L, 1, LUA_TTABLE);

        lua_pushboolean(L, lua_getreadonly(L, 1));
        return 1;
    }

    int getrawmetatable(lua_State* L)
    {
        luaL_checkany(L, 1);

        if (!lua_getmetatable(L, 1))
            lua_pushnil(L);

        return 1;
    }

    int setrawmetatable(lua_State* L)
    {
        luaL_checkany(L, 1);
        luaL_checktype(L, 2, LUA_TTABLE);
        lua_setmetatable(L, 1);
        lua_pushvalue(L, 1);
        return 1;
    }

    int getnamecallmethod(lua_State* L)
    {
        const char* namecall = lua_namecallatom(L, nullptr);

        if (!namecall)
        {
            lua_pushnil(L);
            return 1;
        }

        lua_pushstring(L, namecall);
        return 1;
    }

    int setnamecallmethod(lua_State* L)
    {
        luaL_checktype(L, 1, LUA_TSTRING);

        L->namecall = tsvalue(luaA_toobject(L, 1));

        return 0;
    }

    int isuntouched(lua_State* L)
    {
        luaL_checktype(L, 1, LUA_TTABLE);

        lua_rawcheckstack(L, 1);

        lua_pushboolean(L, static_cast<const LuaTable*>(lua_topointer(L, 1))->safeenv);
        return 1;
    }

    int setuntouched(lua_State* L)
    {
        luaL_checkany(L, 1);
        luaL_checktype(L, 2, LUA_TBOOLEAN);

        luaL_argexpected(L, lua_istable(L, 1) || lua_isthread(L, 1) || lua_isfunction(L, 1), 1, obfuscate("table, thread or function").decrypt().c_str());

        bool is_untouched = lua_toboolean(L, 2);

        if (lua_istable(L, 1)) {
            LuaTable* tbl = hvalue(index2addr(L, 1));
            tbl->safeenv = is_untouched;
        }
        else if (lua_isthread(L, 1)) {
            const lua_State* thread = lua_tothread(L, 1);
            luaL_argexpected(L, thread, 1, obfuscate("thread").decrypt().c_str());

            thread->gt->safeenv = is_untouched;
        }
        else if (lua_isfunction(L, 1)) {
            const Closure* closure = clvalue(index2addr(L, 1));

            closure->env->safeenv = is_untouched;
        }

        return 0;
    }

    int make_writeable(lua_State* L)
    {
        luaL_checktype(L, 1, LUA_TTABLE);

        lua_setreadonly(L, 1, false);

        return 0;
    }

    int make_readonly(lua_State* L)
    {
        luaL_checktype(L, 1, LUA_TTABLE);

        lua_setreadonly(L, 1, true);

        return 0;
    }

    int hookmetamethod(lua_State* L)
    {
        luaL_checkany(L, 1);
        luaL_checktype(L, 2, LUA_TSTRING);
        luaL_checktype(L, 3, LUA_TFUNCTION);

        const char* method = lua_tostring(L, 2);
        if (!method)
        {
            lua_pushnil(L);
            return 1;
        }

        if (!lua_getmetatable(L, 1))
        {
            lua_pushnil(L);
            return 1;
        }

        int mt = lua_gettop(L);

        lua_getfield(L, mt, method);
        if (!lua_isfunction(L, -1))
        {
            lua_pop(L, 2);
            luaL_argerror(L, 2, ("metamethod is not a function"));
            return 0;
        }

        int orig = lua_gettop(L);
        lua_getglobal(L, envobfuscate("hookfunction").decrypt().c_str());
        lua_pushvalue(L, orig);
        lua_pushvalue(L, 3);
        lua_call(L, 2, 1);

        return 1;
    };

    void Load(lua_State* L)
    {
        globals::RegisterGlobal(L, envobfuscate("setreadonly").decrypt().c_str(), setreadonly);
        globals::RegisterGlobal(L, envobfuscate("isreadonly").decrypt().c_str(), isreadonly);

        globals::RegisterGlobal(L, envobfuscate("makewriteable").decrypt().c_str(), make_writeable);
        globals::RegisterGlobal(L, envobfuscate("make_writeable").decrypt().c_str(), make_writeable);

        globals::RegisterGlobal(L, envobfuscate("makereadonly").decrypt().c_str(), make_readonly);
        globals::RegisterGlobal(L, envobfuscate("make_readonly").decrypt().c_str(), make_readonly);

        globals::RegisterGlobal(L, envobfuscate("setuntouched").decrypt().c_str(), setuntouched);
        globals::RegisterGlobal(L, envobfuscate("isuntouched").decrypt().c_str(), isuntouched);

        globals::RegisterGlobal(L, envobfuscate("getnamecallmethod").decrypt().c_str(), getnamecallmethod);
        globals::RegisterGlobal(L, envobfuscate("setnamecallmethod").decrypt().c_str(), setnamecallmethod);

        globals::RegisterGlobal(L, envobfuscate("getrawmetatable").decrypt().c_str(), getrawmetatable);
        globals::RegisterGlobal(L, envobfuscate("setrawmetatable").decrypt().c_str(), setrawmetatable);

        globals::RegisterGlobal(L, envobfuscate("hookmetamethod").decrypt().c_str(), hookmetamethod);
    }

}