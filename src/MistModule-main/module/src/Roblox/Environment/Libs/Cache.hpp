#pragma once

#include <include.hpp>

namespace Cache {

	inline void validate_instance(lua_State* L, int idx)
	{
		const char* type_name = luaL_typename(L, idx);
		if (!type_name || strcmp(type_name, obfuscate("Instance").decrypt().c_str()) != 0)
		{
			luaL_typeerror(L, idx, obfuscate("Instance").decrypt().c_str());
		}
	}

	inline int cache_invalidate(lua_State* L)
	{
		luaL_checktype(L, 1, LUA_TUSERDATA);
		validate_instance(L, 1);

		void* instance_ptr = *static_cast<void**>(lua_touserdata(L, 1));

		lua_pushlightuserdata(L, (void*)Roblox::PushInstanceVoid);
		lua_gettable(L, LUA_REGISTRYINDEX);

		lua_pushlightuserdata(L, instance_ptr);
		lua_pushnil(L);
		lua_settable(L, -3);

		lua_pop(L, 1);
		return 0;
	}

	inline int cache_replace(lua_State* L)
	{
		luaL_checktype(L, 1, LUA_TUSERDATA);
		luaL_checktype(L, 2, LUA_TUSERDATA);

		validate_instance(L, 1);
		validate_instance(L, 2);

		void* old_instance_ptr = *static_cast<void**>(lua_touserdata(L, 1));

		lua_pushlightuserdata(L, (void*)Roblox::PushInstanceVoid);
		lua_gettable(L, LUA_REGISTRYINDEX);

		lua_pushlightuserdata(L, old_instance_ptr);
		lua_pushvalue(L, 2);
		lua_settable(L, -3);

		lua_pop(L, 1);
		return 0;
	}

	inline int cache_iscached(lua_State* L)
	{
		luaL_checktype(L, 1, LUA_TUSERDATA);
		validate_instance(L, 1);

		void* instance_ptr = *static_cast<void**>(lua_touserdata(L, 1));

		lua_pushlightuserdata(L, (void*)Roblox::PushInstanceVoid);
		lua_gettable(L, LUA_REGISTRYINDEX);

		lua_pushlightuserdata(L, instance_ptr);
		lua_gettable(L, -2);

		bool cached = !lua_isnil(L, -1);
		lua_pop(L, 2);

		lua_pushboolean(L, cached);
		return 1;
	}

	inline int cloneref(lua_State* L)
	{
		luaL_checktype(L, 1, LUA_TUSERDATA);

		std::string ud_t = luaL_typename(L, 1);
		if (ud_t != obfuscate("Instance").decrypt().c_str())
			luaL_typeerror(L, 1, obfuscate("Instance").decrypt().c_str());

		const auto instance = *static_cast<void**>(lua_touserdata(L, 1));

		lua_pushlightuserdata(L, reinterpret_cast<void*>(Roblox::PushInstanceVoid));

		lua_rawget(L, LUA_REGISTRYINDEX);

		lua_pushlightuserdata(L, instance);
		lua_rawget(L, -2);

		lua_pushlightuserdata(L, instance);
		lua_pushnil(L);
		lua_rawset(L, -4);

		Roblox::PushInstanceVoid(L, lua_touserdata(L, 1));
		lua_pushlightuserdata(L, instance);
		lua_pushvalue(L, -3);
		lua_rawset(L, -5);
		return 1;
	}

	inline int compareinstances(lua_State* L)
	{
		luaL_checktype(L, 1, LUA_TUSERDATA);
		luaL_checktype(L, 2, LUA_TUSERDATA);

		std::string firstInstance = luaL_typename(L, 1);
		if (firstInstance != obfuscate("Instance").decrypt().c_str()) {
			luaL_typeerror(L, 1, obfuscate("Instance").decrypt().c_str());
		}

		std::string secondInstance = luaL_typename(L, 2);
		if (secondInstance != obfuscate("Instance").decrypt().c_str()) {
			luaL_typeerror(L, 2, obfuscate("Instance").decrypt().c_str());
		}

		lua_pushboolean(L, *static_cast<void**>(lua_touserdata(L, 1)) == *static_cast<void**>(lua_touserdata(L, 2)));
		return 1;
	}

	inline void Load(lua_State* L)
	{
		lua_newtable(L);
		globals::RegisterField(L, envobfuscate("invalidate").decrypt().c_str(), cache_invalidate);
		globals::RegisterField(L, envobfuscate("iscached").decrypt().c_str(), cache_iscached);
		globals::RegisterField(L, envobfuscate("replace").decrypt().c_str(), cache_replace);
		lua_setfield(L, LUA_GLOBALSINDEX, envobfuscate("cache").decrypt().c_str());

		globals::RegisterGlobal(L, envobfuscate("cloneref").decrypt().c_str(), cloneref);
		globals::RegisterGlobal(L, envobfuscate("clonereference").decrypt().c_str(), cloneref);

		globals::RegisterGlobal(L, envobfuscate("compareinstances").decrypt().c_str(), compareinstances);
	}
}