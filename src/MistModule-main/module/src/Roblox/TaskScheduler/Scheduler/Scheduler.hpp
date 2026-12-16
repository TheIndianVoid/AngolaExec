#pragma once
#include "../TaskScheduler.hpp"

namespace Scheduler
{
    namespace detail
    {
        inline int ScriptsHandler(lua_State* luaState)
        {
            static bool firstTick = false;
            if (!firstTick)
            {
                firstTick = true;
                MIST_INFO("ScriptsHandler: first RenderStepped tick (L=%p)", luaState);
            }

            lua_State* bound = static_cast<lua_State*>(lua_touserdata(luaState, lua_upvalueindex(1)));
            if (!bound || bound != globals::thread)
                return 0;

            std::string script;
            {
                std::lock_guard<std::mutex> lock(globals::executionsMutex);
                if (!globals::executions.empty())
                {
                    script = globals::executions.front();
                    globals::executions.erase(globals::executions.begin());
                }
            }

            if (!script.empty())
                Execution::Execute(bound, script);

            Yielding::RunYield();
            return 0;
        }

        class BytecodeEncoder : public Luau::BytecodeEncoder
        {
            inline void encode(uint32_t* data, size_t count) override
            {
                for (auto i = 0; i < count;)
                {
                    uint8_t opcode = LUAU_INSN_OP(data[i]);
                    const auto table = reinterpret_cast<BYTE*>(Offsets::OpcodeLookupTable);
                    uint8_t finalOpcode = opcode * 227;
                    finalOpcode = table[finalOpcode];

                    data[i] = finalOpcode | (data[i] & ~0xFF);
                    i += Luau::getOpLength(static_cast<LuauOpcode>(opcode));
                }
            }
        };

        inline lua_CFunction g_OriginalRequire = nullptr;

        inline int ScopedRequireDispatch(lua_State* L)
        {
            const bool fromExecutor = TaskScheduler::IsOurThread(L) || (L && L->userdata && L->userdata->identity >= 8);
            BOOLEAN* bypass = nullptr;
            BOOLEAN prev = FALSE;
            if (fromExecutor && globals::scriptContext)
            {
                bypass = reinterpret_cast<BOOLEAN*>(globals::scriptContext + Offsets::ExtraSpace::RequireBypass);
                prev = *bypass;
                *bypass = TRUE;
            }
            const int res = g_OriginalRequire ? g_OriginalRequire(L) : 0;
            if (bypass)
                *bypass = prev;
            return res;
        }

        inline void InstallScopedRequire(lua_State* L)
        {
            if (!L || !L->gt)
                return;
            const int top = lua_gettop(L);
            lua_getglobal(L, "require");
            if (lua_isfunction(L, -1))
            {
                Closure* req = clvalue(luaA_toobject(L, -1));
                if (req && req->isC && req->c.f != ScopedRequireDispatch)
                {
                    g_OriginalRequire = req->c.f;
                    req->c.f = ScopedRequireDispatch;
                }
            }
            lua_settop(L, top);
        }
    }

    inline void Execute(std::string script)
    {
        MIST_DEBUG("queued %zu byte script", script.size());
        std::lock_guard<std::mutex> lock(globals::executionsMutex);
        globals::executions.push_back(std::move(script));
    }

    inline std::string Compile(std::string src)
    {
        detail::BytecodeEncoder encoder;
        static const char* mutableGlobals[] = {
            "Game", "Workspace", "game", "plugin", "script",
            "shared", "workspace", "_G", "_ENV", nullptr
        };

        Luau::CompileOptions opt;
        opt.debugLevel = 1;
        opt.optimizationLevel = 1;
        opt.mutableGlobals = mutableGlobals;
        opt.vectorLib = "Vector3";
        opt.vectorCtor = "new";
        opt.vectorType = "Vector3";

        auto bytecode = Luau::compile(src, opt, {}, &encoder);
        MIST_DEBUG("compiled %zu bytes of source into %zu bytes of bytecode",
            src.size(), bytecode.size());

        return bytecode;
    }

    inline bool SetupRenderStepped(lua_State* luaState)
    {
        MIST_SCOPE();

        if (!luaState)
        {
            MIST_ERROR("no lua state");
            return false;
        }

        struct StackGuard {
            lua_State* L;
            int top;
            ~StackGuard() { lua_settop(L, top); }
        } guard{ luaState, lua_gettop(luaState) };

        if (lua_getglobal(luaState, obfuscate("game").decrypt().c_str()) == LUA_TNIL)
        {
            MIST_ERROR("global 'game' is nil");
            return false;
        }
        MIST_DEBUG("game type=%d", lua_type(luaState, -1));

        lua_getfield(luaState, -1, obfuscate("GetService").decrypt().c_str());
        MIST_DEBUG("GetService type=%d", lua_type(luaState, -1));
        lua_pushvalue(luaState, -2);
        lua_pushstring(luaState, obfuscate("RunService").decrypt().c_str());

        if (lua_pcall(luaState, 2, 1, 0) != LUA_OK)
        {
            MIST_ERROR("GetService(RunService) failed: %s", lua_tostring(luaState, -1));
            return false;
        }
        MIST_DEBUG("RunService (via GetService) type=%d", lua_type(luaState, -1));

        if (lua_isnil(luaState, -1))
        {
            lua_pop(luaState, 1);
            lua_getfield(luaState, -1, obfuscate("RunService").decrypt().c_str());
            MIST_DEBUG("RunService (via game.RunService) type=%d", lua_type(luaState, -1));
            if (lua_isnil(luaState, -1))
            {
                MIST_ERROR("RunService is nil");
                return false;
            }
        }

        lua_getfield(luaState, -1, obfuscate("RenderStepped").decrypt().c_str());
        lua_getfield(luaState, -1, obfuscate("Connect").decrypt().c_str());
        lua_pushvalue(luaState, -2);
        lua_pushlightuserdata(luaState, luaState);
        lua_pushcclosure(
            luaState,
            detail::ScriptsHandler,
            obfuscate("AngolaExecRenderStepped").decrypt().c_str(),
            1
        );

        if (lua_pcall(luaState, 2, 0, 0) != LUA_OK)
        {
            MIST_ERROR("RenderStepped:Connect failed: %s", lua_tostring(luaState, -1));
            return false;
        }

        MIST_INFO("RenderStepped hook connected");
        return true;
    }

    __declspec(noinline) inline void RunAutoExec()
    {
        MIST_SCOPE();

        std::error_code ec;
        if (!std::filesystem::exists(globals::AutoExecPath, ec) || !std::filesystem::is_directory(globals::AutoExecPath, ec))
        {
            MIST_DEBUG("no autoexec directory");
            return;
        }

        int loaded = 0;
        for (auto& file_iter : std::filesystem::directory_iterator(globals::AutoExecPath, ec))
        {
            if (!file_iter.is_regular_file(ec))
                continue;

            auto ext = file_iter.path().extension().string();
            for (auto& c : ext) c = static_cast<char>(::tolower(c));
            if (ext != obfuscate(".lua").decrypt().c_str() &&
                ext != obfuscate(".luau").decrypt().c_str() &&
                ext != obfuscate(".txt").decrypt().c_str())
                continue;

            std::ifstream file(file_iter.path(), std::ios::in | std::ios::binary);
            if (!file.is_open())
            {
                MIST_WARN("autoexec file could not be opened: %s", file_iter.path().filename().string().c_str());
                continue;
            }

            const auto fileSize = std::filesystem::file_size(file_iter.path(), ec);
            if (ec || fileSize == 0)
                continue;

            std::string result(fileSize, '\0');
            file.read(result.data(), fileSize);

            MIST_INFO("autoexec queueing %s (%llu bytes)",
                file_iter.path().filename().string().c_str(),
                static_cast<unsigned long long>(fileSize));

            ++loaded;
            Execute(result);
        }

        MIST_INFO("autoexec queued %d script(s)", loaded);
    }

    __declspec(noinline) inline void RunDrawLib()
    {
        std::filesystem::path drawPath = Paths::Bin() / "drawlib.lua";
        std::error_code ec;
        if (std::filesystem::exists(drawPath, ec))
        {
            std::ifstream file(drawPath, std::ios::in | std::ios::binary);
            if (file.is_open())
            {
                auto sz = std::filesystem::file_size(drawPath, ec);
                if (!ec && sz > 0)
                {
                    std::string src(sz, '\0');
                    file.read(src.data(), sz);
                    MIST_INFO("loading local drawlib (%llu bytes)", (unsigned long long)sz);
                    Execute(src);
                    return;
                }
            }
        }
        MIST_WARN("drawlib.lua not found at %s — Drawing API unavailable",
            drawPath.string().c_str());
    }

    __declspec(noinline) inline bool LoadImpl(uintptr_t dataModel)
    {
        MIST_SCOPE();

        if (!dataModel)
        {
            MIST_ERROR("null datamodel");
            return false;
        }

        uintptr_t scriptContext = TaskScheduler::GetScriptContext(dataModel);
        if (!scriptContext)
        {
            MIST_ERROR("could not resolve scriptcontext from datamodel 0x%llX",
                static_cast<unsigned long long>(dataModel));
            return false;
        }
        MIST_DEBUG("scriptcontext 0x%llX", static_cast<unsigned long long>(scriptContext));
        globals::scriptContext = scriptContext;

        lua_State* roblox = TaskScheduler::GetLuaStateForInstance(scriptContext);
        if (!roblox)
        {
            MIST_ERROR("could not resolve lua state from scriptcontext 0x%llX",
                static_cast<unsigned long long>(scriptContext));
            return false;
        }
        MIST_DEBUG("roblox lua state %p (raw global@0x28=0x%llX)", roblox,
            *reinterpret_cast<const unsigned long long*>(reinterpret_cast<uintptr_t>(roblox) + 0x28));

        globals::roblox = roblox;
        globals::generation.fetch_add(1);

        lua_State* thread = lua_newthread(roblox);
        if (!thread)
        {
            MIST_ERROR("lua_newthread returned null");
            return false;
        }

        globals::thread = thread;
        TaskScheduler::SetThreadCapabilities(globals::thread, 8, maxCaps);
        TaskScheduler::SetIdentity(globals::thread, 8);

        MIST_DEBUG("loading environment on thread %p", thread);
        Environment::Load(globals::thread);
        detail::InstallScopedRequire(globals::thread);

        bool success = SetupRenderStepped(globals::thread);
        if (success)
        {
            RunAutoExec();
            RunDrawLib();
        }

        if (!globals::TeleportScriptsQueue.empty())
            MIST_INFO("replaying %zu queued teleport scripts", globals::TeleportScriptsQueue.size());

        while (!globals::TeleportScriptsQueue.empty()) {
            auto script = globals::TeleportScriptsQueue.front();
            Execute(script);
            globals::TeleportScriptsQueue.pop();
        }
        return success;
    }

    inline bool Load(uintptr_t dataModel)
    {
        bool success = false;
        __try
        {
            success = LoadImpl(dataModel);
        }
        __except (MIST_CRASH_FILTER())
        {
            MIST_ERROR("crash while attaching to datamodel 0x%llX",
                static_cast<unsigned long long>(dataModel));
            return false;
        }
        return success;
    }
}