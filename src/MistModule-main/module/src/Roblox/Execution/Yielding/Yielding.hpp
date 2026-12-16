#pragma once
#include <include.hpp>

using Yielded = std::function<int(lua_State*)>;

namespace Yielding
{
    void RunYield();
    int YieldExecution(lua_State* luaState, const std::function<Yielded()>& yieldingClosure);
}