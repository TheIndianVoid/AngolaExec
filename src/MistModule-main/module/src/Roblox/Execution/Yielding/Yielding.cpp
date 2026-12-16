#include <include.hpp>

struct YieldState {
    int32_t Result;
    int32_t Unk[4];
};

struct YieldingLuaThread {
    int _Refs;
    char Pad0[0x24];
    lua_State* luaState;
    int32_t thread_ref;
    int32_t objectId;
};

void Yielding::RunYield() {
    while (true) {
        std::function<void()> request;
        {
            std::lock_guard<std::mutex> lock(globals::yieldMutex);
            if (globals::yields.empty())
                return;
            request = std::move(globals::yields.front());
            globals::yields.pop();
        }
        request();
    }
}

int Yielding::YieldExecution(lua_State* luaState, const std::function<Yielded()>& yieldingClosure) {
    const uint64_t generation = globals::generation.load();
    uintptr_t scriptContext = (luaState && luaState->userdata && luaState->userdata->scriptContext)
        ? reinterpret_cast<uintptr_t>(luaState->userdata->scriptContext)
        : globals::scriptContext;
    if (!scriptContext)
        luaL_error(luaState, "cannot yield without active ScriptContext");

    lua_pushthread(luaState);
    const int yieldedRef = lua_ref(luaState, -1);
    lua_pop(luaState, 1);

    std::thread([=]()
        {
            Yielded resume = yieldingClosure();
            if (generation != globals::generation.load())
                return;

            std::lock_guard<std::mutex> lock(globals::yieldMutex);
            globals::yields.emplace([=]() -> void
                {
                    if (generation != globals::generation.load() || !luaState || !globals::scriptContext)
                        return;

                    if (lua_status(luaState) != LUA_YIELD) {
                        lua_unref(luaState, yieldedRef);
                        return;
                    }

                    YieldingLuaThread yieldingObj{};
                    yieldingObj.luaState = luaState;
                    yieldingObj.thread_ref = yieldedRef;
                    YieldingLuaThread* yieldingThread = &yieldingObj;

                    YieldState yieldState{};
                    int results = 0;
                    __try
                    {
                        results = resume(luaState);
                    }
                    __except (EXCEPTION_EXECUTE_HANDLER)
                    {
                        lua_pushstring(luaState, "yielding: resume callback raised a native exception");
                        results = 1;
                    }

                    if (generation == globals::generation.load() && lua_status(luaState) == LUA_YIELD) {
                        __try
                        {
                            Roblox::ScriptContextResume(
                                scriptContext + Offsets::ExtraSpace::ScriptContextToResume,
                                &yieldState, &yieldingThread, results, false, NULL
                            );
                        }
                        __except (EXCEPTION_EXECUTE_HANDLER)
                        {
                        }
                    }

                    if (generation == globals::generation.load())
                        lua_unref(luaState, yieldedRef);
                });
        }).detach();

    return lua_yield(luaState, 0);
}