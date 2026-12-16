#pragma once
#include <Include.hpp>


struct Proto;

namespace TaskScheduler
{
	uintptr_t GetDataModel();
	uintptr_t GetScriptContext(uintptr_t dataModel);

	lua_State* GetLuaStateForInstance(uintptr_t instance);
	lua_State* GetLuaState(uintptr_t scriptContext, uintptr_t identity, uintptr_t script);

	void SetProtoCapabilities(Proto* proto, uintptr_t* capabilities);
	void SetThreadCapabilities(lua_State* luaState, int level, uintptr_t capabilities);

	bool IsOurThread(lua_State* L);
	void SetIdentity(lua_State* l, int lvl);

	std::string DecompressBytecode(const std::string& bytecode);
	std::string RequestBytecode(uintptr_t scriptPointer, bool returnCompressed);
	
	float GetFpsCap();
	void SetFpsCap(float NewFpsCap);
}