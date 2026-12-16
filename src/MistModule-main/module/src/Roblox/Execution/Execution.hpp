#pragma once

#include <include.hpp>

namespace Execution
{
	void Execute(lua_State* luastate, const std::string& src);
}