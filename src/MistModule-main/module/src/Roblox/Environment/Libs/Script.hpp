#pragma once
#include <include.hpp>
#include <ltable.h>
#include <lmem.h>
#include <Environment/Libs/Decompiler.hpp>

namespace Script {
    namespace detail
    {
        struct CoreAnchors
        {
            uintptr_t GuiPtr = 0;
            uintptr_t PackagesPtr = 0;
        };

        inline void CaptureCoreAnchors(lua_State* L, CoreAnchors& anchors)
        {
            const int top = lua_gettop(L);
            auto capture = [&](const char* name, uintptr_t& ptrSlot)
            {
                lua_settop(L, top);
                lua_getglobal(L, envobfuscate("game").decrypt().c_str());
                lua_getfield(L, -1, envobfuscate("GetService").decrypt().c_str());
                lua_pushvalue(L, -2);
                lua_pushstring(L, name);
                if (lua_pcall(L, 2, 1, 0) == LUA_OK && lua_isuserdata(L, -1))
                {
                    if (lua_objlen(L, -1) >= sizeof(uintptr_t))
                        ptrSlot = *reinterpret_cast<const uintptr_t*>(lua_touserdata(L, -1));
                }
                lua_settop(L, top);
            };
            capture("CoreGui", anchors.GuiPtr);
            capture("CorePackages", anchors.PackagesPtr);
        }

        inline bool ScriptUnderCorePtr(uintptr_t instAddr, const CoreAnchors& anchors) noexcept
        {
            if (!instAddr || (!anchors.GuiPtr && !anchors.PackagesPtr))
                return false;

            __try
            {
                uintptr_t cur = instAddr;
                for (int depth = 0; depth < 64 && cur >= 0x10000 && cur <= 0x7FFFFFFFFFFFULL; ++depth)
                {
                    if (cur == anchors.GuiPtr || cur == anchors.PackagesPtr)
                        return true;
                    cur = *reinterpret_cast<const uintptr_t*>(cur + Offsets::Instance::Parent);
                }
            }
            __except (EXCEPTION_EXECUTE_HANDLER)
            {
            }
            return false;
        }

        inline bool ThreadEnvironmentNamesScript(lua_State* L, lua_State* thread, std::uintptr_t script)
        {
            if (!thread || !thread->gt || thread->gt->tt != LUA_TTABLE)
                return false;

            const int top = lua_gettop(L);
            luaC_threadbarrier(L);
            luaC_threadbarrier(thread);
            lua_pushvalue(thread, LUA_GLOBALSINDEX);
            lua_xmove(thread, L, 1);

            bool match = false;
            if (lua_rawgetfield(L, -1, envobfuscate("script").decrypt().c_str()) == LUA_TUSERDATA)
            {
                const void* payload = lua_touserdata(L, -1);
                match = payload && *reinterpret_cast<const std::uintptr_t*>(payload) == script;
            }
            lua_settop(L, top);
            return match;
        }

        inline lua_State* FindScriptThread(lua_State* L, std::uintptr_t script)
        {
            if (!L || !L->global || !script)
                return nullptr;

            lua_State* fallback = nullptr;
            for (lua_Page* cur = L->global->allgcopages; cur;)
            {
                lua_Page* next = luaM_getnextpage(cur);
                char* start = nullptr;
                char* end = nullptr;
                int busy = 0;
                int block = 0;
                luaM_getpagewalkinfo(cur, &start, &end, &busy, &block);

                for (char* pos = start; pos != end; pos += block)
                {
                    auto gco = reinterpret_cast<GCObject*>(pos);
                    if (!gco || isdead(L->global, gco) || gco->gch.tt != LUA_TTHREAD)
                        continue;

                    auto thread = reinterpret_cast<lua_State*>(pos);
                    if (!thread->userdata || thread->userdata->script.expired())
                        continue;

                    if (reinterpret_cast<std::uintptr_t>(thread->userdata->script.lock().get()) != script)
                        continue;

                    if (thread->global->mainthread != L->global->mainthread)
                        continue;

                    if (ThreadEnvironmentNamesScript(L, thread, script))
                        return thread;

                    if (!fallback)
                        fallback = thread;
                }
                cur = next;
            }
            return fallback;
        }

        inline bool IsModuleScriptLoaded(uintptr_t scriptAddr) noexcept
        {
            if (!scriptAddr)
                return false;

            __try
            {
                constexpr uintptr_t kVmSlotRecord = 0x138;
                constexpr uintptr_t kVmSlotMap = 0x160;
                constexpr uintptr_t kStateOffset = 0x0;
                constexpr uintptr_t kVmOffset = 0x10;
                constexpr uint8_t   kLoadedState = 3;
                constexpr uintptr_t kMapListHead = 0x8;
                constexpr uintptr_t kMapCount = 0x10;
                constexpr uintptr_t kNodeNext = 0x0;
                constexpr uintptr_t kNodeRecord = 0x18;

                const uintptr_t inlineRecord = scriptAddr + kVmSlotRecord;
                const uint8_t inlineState = *reinterpret_cast<const uint8_t*>(inlineRecord + kStateOffset);
                const uintptr_t inlineVm = *reinterpret_cast<const uintptr_t*>(inlineRecord + kVmOffset);
                if (inlineState == kLoadedState && inlineVm != 0)
                    return true;

                const uintptr_t mapBase = scriptAddr + kVmSlotMap;
                const uintptr_t count = *reinterpret_cast<const uintptr_t*>(mapBase + kMapCount);
                if (count > 0 && count < 4096)
                {
                    uintptr_t node = *reinterpret_cast<const uintptr_t*>(mapBase + kMapListHead);
                    for (uintptr_t i = 0; i < count && node; ++i)
                    {
                        const uintptr_t rec = node + kNodeRecord;
                        const uint8_t state = *reinterpret_cast<const uint8_t*>(rec + kStateOffset);
                        const uintptr_t vm = *reinterpret_cast<const uintptr_t*>(rec + kVmOffset);
                        if (state == kLoadedState && vm != 0)
                            return true;
                        node = *reinterpret_cast<const uintptr_t*>(node + kNodeNext);
                    }
                }
            }
            __except (EXCEPTION_EXECUTE_HANDLER)
            {
            }
            return false;
        }
    }

    int getrenv(lua_State* L)
    {
        lua_check(L, 0);
        lua_State* RobloxState = globals::roblox ? globals::roblox : L->global->mainthread;

        lua_rawcheckstack(L, 3);
        luaC_threadbarrier(L);
        luaC_threadbarrier(RobloxState);

        L->top->value.p = RobloxState->gt;
        L->top->tt = LUA_TTABLE;
        L->top++;

        const uint8_t wasReadonly = RobloxState->gt->readonly;
        RobloxState->gt->readonly = 0;

        lua_getfield(L, -1, envobfuscate("_G").decrypt().c_str());
        const bool hasG = !lua_isnil(L, -1);
        lua_pop(L, 1);
        if (!hasG)
        {
            lua_rawgeti(L, LUA_REGISTRYINDEX, 2);
            lua_setfield(L, -2, envobfuscate("_G").decrypt().c_str());
        }

        lua_getfield(L, -1, envobfuscate("shared").decrypt().c_str());
        const bool hasShared = !lua_isnil(L, -1);
        lua_pop(L, 1);
        if (!hasShared)
        {
            lua_rawgeti(L, LUA_REGISTRYINDEX, 4);
            lua_setfield(L, -2, envobfuscate("shared").decrypt().c_str());
        }

        RobloxState->gt->readonly = wasReadonly;
        return 1;
    }

    int getsenv(lua_State* L) {
        luaL_checktype(L, 1, LUA_TUSERDATA);

        auto script = *reinterpret_cast<std::uintptr_t*>(lua_touserdata(L, 1));
        if (!script) {
            lua_pushnil(L);
            return 1;
        }

        lua_getfield(L, 1, envobfuscate("ClassName").decrypt().c_str());
        std::string className = lua_isstring(L, -1) ? lua_tostring(L, -1) : "";
        lua_pop(L, 1);

        if (className != obfuscate("LocalScript").decrypt().c_str() && className != obfuscate("Script").decrypt().c_str()) {
            lua_pushnil(L);
            return 1;
        }

        lua_State* thread = detail::FindScriptThread(L, script);
        if (!thread) {
            lua_pushnil(L);
            return 1;
        }

        luaC_threadbarrier(L);
        luaC_threadbarrier(thread);

        lua_pushvalue(thread, LUA_GLOBALSINDEX);
        lua_xmove(thread, L, 1);
        return 1;
    }

    int getscriptbytecode(lua_State* L)
    {
        luaL_checktype(L, 1, LUA_TUSERDATA);

        std::string typeName = luaL_typename(L, 1);
        if (typeName != obfuscate("Instance").decrypt().c_str()) {
            luaL_typeerror(L, 1, obfuscate("Instance").decrypt().c_str());
        }

        uintptr_t Script = *reinterpret_cast<uintptr_t*>(lua_touserdata(L, 1));
        if (!Script) {
            luaL_error(L, obfuscate("Invalid Script").decrypt().c_str());
            return 1;
        }

        lua_getfield(L, 1, envobfuscate("ClassName").decrypt().c_str());
        std::string className = lua_tolstring(L, -1, nullptr);
        lua_pop(L, 1);

        luaL_argexpected(L, className == obfuscate("LocalScript").decrypt().c_str() || className == obfuscate("ModuleScript").decrypt().c_str() || className == obfuscate("Script").decrypt().c_str(), 1, obfuscate("LocalScript, ModuleScript or Script").decrypt().c_str());

        if (className == obfuscate("Script").decrypt().c_str()) {
            bool isClientRunContext = false;
            lua_getfield(L, 1, envobfuscate("RunContext").decrypt().c_str());
            if (!lua_isnil(L, -1)) {
                lua_getfield(L, -1, envobfuscate("Name").decrypt().c_str());
                if (lua_isstring(L, -1) && std::strcmp(lua_tostring(L, -1), "Client") == 0)
                    isClientRunContext = true;
                lua_pop(L, 1);
            }
            lua_pop(L, 1);
            if (!isClientRunContext) {
                lua_pushnil(L);
                return 1;
            }
        }

        std::string bytecode = TaskScheduler::RequestBytecode(Script, false);
        if (bytecode.empty()) {
            lua_pushnil(L);
            return 1;
        }

        bytecode[0] = 6;

        lua_pushlstring(L, bytecode.data(), bytecode.size());
        return 1;
    }

    int getthreadidentity(lua_State* L) {
        if (L->userdata)
            lua_pushinteger(L, L->userdata->identity);
        else
            lua_pushinteger(L, 0);
        return 1;
    }

    int setthreadidentity(lua_State* L) {
        luaL_checktype(L, 1, LUA_TNUMBER);
        int NewIdentity = lua_tointeger(L, 1);
        TaskScheduler::SetIdentity(L, NewIdentity);
        return 0;
    }

    int getloadedmodules(lua_State* L)
    {
        const bool includeCore = lua_gettop(L) >= 1 && lua_toboolean(L, 1);
        detail::CoreAnchors anchors;
        detail::CaptureCoreAnchors(L, anchors);

        lua_settop(L, 0);
        lua_newtable(L);

        std::unordered_set<uintptr_t> seenScripts;
        seenScripts.reserve(512);

        lua_pushvalue(L, LUA_REGISTRYINDEX);
        lua_pushlightuserdata(L, reinterpret_cast<void*>(Roblox::PushInstancePtr));
        lua_rawget(L, -2);
        lua_remove(L, -2);

        lua_pushnil(L);
        int idx = 0;

        while (lua_next(L, 2)) {
            lua_getfield(L, -1, envobfuscate("ClassName").decrypt().c_str());
            const auto className = lua_tostring(L, -1);
            lua_pop(L, 1);

            if (className == nullptr || strcmp(className, obfuscate("ModuleScript").decrypt().c_str()) != 0) {
                lua_pop(L, 1);
                continue;
            }

            auto rawInstance = reinterpret_cast<uintptr_t*>(lua_touserdata(L, -1));
            if (!rawInstance || !*rawInstance || !detail::IsModuleScriptLoaded(*rawInstance) ||
                (!includeCore && detail::ScriptUnderCorePtr(*rawInstance, anchors))) [[unlikely]] {
                lua_pop(L, 1);
                continue;
            }

            if (seenScripts.insert(*rawInstance).second) {
                lua_pushvalue(L, -1);
                lua_rawseti(L, 1, ++idx);
            }

            lua_pop(L, 1);
        }

        lua_pop(L, 1);

        struct GcoModCtx {
            lua_State* L;
            int* idx;
            bool includeCore;
            detail::CoreAnchors anchors;
            std::unordered_set<uintptr_t>* seenScripts;
            std::unordered_set<LuaTable*> seenEnvs;
        } gcoCtx{ L, &idx, includeCore, anchors, &seenScripts, {} };
        gcoCtx.seenEnvs.reserve(512);

        const auto oldThreshold = L->global->GCthreshold;
        L->global->GCthreshold = SIZE_MAX;
        luaM_visitgco(L, &gcoCtx, [](void* raw, lua_Page*, GCObject* gco) -> bool {
            auto* c = static_cast<GcoModCtx*>(raw);
            lua_State* cL = c->L;
            if (isdead(cL->global, gco) || gco->gch.tt != LUA_TFUNCTION)
                return false;

            Closure* cl = gco2cl(gco);
            if (cl->isC || !cl->env || !c->seenEnvs.insert(cl->env).second)
                return false;

            lua_rawcheckstack(cL, 4);
            luaC_threadbarrier(cL);
            sethvalue(cL, cL->top, cl->env);
            incr_top(cL);

            lua_getfield(cL, -1, envobfuscate("script").decrypt().c_str());
            if (lua_isuserdata(cL, -1) && lua_objlen(cL, -1) >= sizeof(uintptr_t)) {
                uintptr_t scriptAddr = *reinterpret_cast<const uintptr_t*>(lua_touserdata(cL, -1));
                if (scriptAddr && !c->seenScripts->count(scriptAddr)) {
                    lua_getfield(cL, -1, envobfuscate("ClassName").decrypt().c_str());
                    const char* cls = lua_isstring(cL, -1) ? lua_tostring(cL, -1) : nullptr;
                    bool isMod = cls && strcmp(cls, obfuscate("ModuleScript").decrypt().c_str()) == 0;
                    lua_pop(cL, 1);

                    if (isMod && (c->includeCore || !detail::ScriptUnderCorePtr(scriptAddr, c->anchors))) {
                        c->seenScripts->insert(scriptAddr);
                        lua_rawseti(cL, 1, ++(*c->idx));
                        lua_pop(cL, 1);
                        return false;
                    }
                }
            }
            lua_pop(cL, 2);
            return false;
        });
        L->global->GCthreshold = oldThreshold;

        return 1;
    }

    int getscripts(lua_State* L)
    {
        const bool includeCore = lua_gettop(L) >= 1 && lua_toboolean(L, 1);
        detail::CoreAnchors anchors;
        detail::CaptureCoreAnchors(L, anchors);

        lua_settop(L, 0);
        lua_newtable(L);

        lua_pushvalue(L, LUA_REGISTRYINDEX);
        lua_pushlightuserdata(L, reinterpret_cast<void*>(Roblox::PushInstancePtr));
        lua_rawget(L, -2);
        lua_remove(L, -2);

        lua_pushnil(L);
        auto idx = 0;
        while (lua_next(L, 2)) {
            lua_getfield(L, -1, envobfuscate("ClassName").decrypt().c_str());
            const auto className = lua_tostring(L, -1);
            lua_pop(L, 1);

            bool add = false;

            if (className == nullptr) {
                add = false;
            }
            else if (strcmp(className, obfuscate("LocalScript").decrypt().c_str()) == 0 ||
                strcmp(className, obfuscate("ModuleScript").decrypt().c_str()) == 0 ||
                strcmp(className, obfuscate("AuroraScript").decrypt().c_str()) == 0 ||
                (includeCore && strcmp(className, obfuscate("CoreScript").decrypt().c_str()) == 0)) {
                add = true;
            }
            else if (strcmp(className, obfuscate("Script").decrypt().c_str()) == 0) {
                lua_getfield(L, -1, envobfuscate("RunContext").decrypt().c_str());
                if (!lua_isnil(L, -1)) {
                    lua_getfield(L, -1, envobfuscate("Value").decrypt().c_str());
                    add = lua_tointeger(L, -1) == 2;
                    lua_pop(L, 1);
                }
                lua_pop(L, 1);
            }

            if (add && !includeCore) {
                auto rawInstance = reinterpret_cast<uintptr_t*>(lua_touserdata(L, -1));
                if (!rawInstance || detail::ScriptUnderCorePtr(*rawInstance, anchors))
                    add = false;
            }

            if (add) {
                lua_rawseti(L, 1, ++idx);
            }
            else {
                lua_pop(L, 1);
            }
        }

        lua_pop(L, 1);
        return 1;
    }

    struct GCParameters {
        bool bTrackTables : 1 = true;
        bool bTrackBuffers : 1 = true;
        bool bTrackFunctions : 1 = true;
        bool bTrackStrings : 1 = true;
        bool bTrackThreads : 1 = true;
        bool bTrackUserdata : 1 = true;
        bool bUseWeakTable : 1 = true;
    };

    int getgc(lua_State* L)
    {
        lua_check(L, 1);
        auto garbageCollectorParameters = GCParameters{};

        switch (lua_type(L, 1)) {
        case lua_Type::LUA_TTABLE: {
            lua_getfield(L, 1, envobfuscate("Types").decrypt().c_str());
            if (lua_type(L, -1) == lua_Type::LUA_TTABLE) {
                garbageCollectorParameters.bTrackTables = false;
                garbageCollectorParameters.bTrackBuffers = false;
                garbageCollectorParameters.bTrackFunctions = false;
                garbageCollectorParameters.bTrackStrings = false;
                garbageCollectorParameters.bTrackThreads = false;
                garbageCollectorParameters.bTrackUserdata = false;
                lua_pushnil(L);
                while (lua_next(L, -2)) {
                    if (lua_type(L, -1) == lua_Type::LUA_TSTRING) {
                        const auto szType = lua_tostring(L, -1);
                        if (strcmp(szType, obfuscate("table").decrypt().c_str()) == 0)
                            garbageCollectorParameters.bTrackTables = true;
                        else if (strcmp(szType, obfuscate("buffer").decrypt().c_str()) == 0)
                            garbageCollectorParameters.bTrackBuffers = true;
                        else if (strcmp(szType, obfuscate("function").decrypt().c_str()) == 0)
                            garbageCollectorParameters.bTrackFunctions = true;
                        else if (strcmp(szType, obfuscate("string").decrypt().c_str()) == 0)
                            garbageCollectorParameters.bTrackStrings = true;
                        else if (strcmp(szType, obfuscate("thread").decrypt().c_str()) == 0)
                            garbageCollectorParameters.bTrackThreads = true;
                        else if (strcmp(szType, obfuscate("userdata").decrypt().c_str()) == 0)
                            garbageCollectorParameters.bTrackUserdata = true;
                    }
                    lua_pop(L, 1);
                }
                lua_pop(L, 1);
            }
            else {
                garbageCollectorParameters.bTrackTables = true;
                garbageCollectorParameters.bTrackBuffers = true;
                garbageCollectorParameters.bTrackFunctions = true;
                garbageCollectorParameters.bTrackStrings = true;
                garbageCollectorParameters.bTrackThreads = true;
                garbageCollectorParameters.bTrackUserdata = true;
            }
            lua_getfield(L, 1, envobfuscate("UseWeakTable").decrypt().c_str());
            garbageCollectorParameters.bUseWeakTable = luaL_optboolean(L, -1, true) == 1;
            lua_pop(L, 1);
            break;
        }
        case lua_Type::LUA_TBOOLEAN:
        default: {
            garbageCollectorParameters.bTrackTables = luaL_optboolean(L, 1, false) == 1;
            garbageCollectorParameters.bTrackBuffers = true;
            garbageCollectorParameters.bTrackFunctions = true;
            garbageCollectorParameters.bTrackStrings = true;
            garbageCollectorParameters.bTrackThreads = true;
            garbageCollectorParameters.bTrackUserdata = true;
            garbageCollectorParameters.bUseWeakTable = true;
            break;
        }
        }
        lua_settop(L, 0);

        lua_newtable(L);

        if (garbageCollectorParameters.bUseWeakTable) {
            lua_newtable(L);
            lua_pushstring(L, obfuscate("kvs").decrypt().c_str());
            lua_setfield(L, -2, envobfuscate("__mode").decrypt().c_str());
            lua_setmetatable(L, -2);
        }

        struct GCtx {
            lua_State* pL;
            GCParameters gcParameters;
            int dwItemsFound;
        };

        const auto oldThreshold = L->global->GCthreshold;
        L->global->GCthreshold = static_cast<std::size_t>(-1);
        GCtx gcCtx{ L, garbageCollectorParameters, 0 };
        luaM_visitgco(L, &gcCtx, [](void* ctx, lua_Page* pPage, GCObject* pGcObj) -> bool {
            const auto pCtx = static_cast<GCtx*>(ctx);
            if (isdead(pCtx->pL->global, pGcObj)) [[unlikely]]
                return false;

            if (pGcObj->gch.tt >= LUA_TPROTO) [[unlikely]]
                return false;

            auto shouldIncludeToTable = ((pCtx->gcParameters.bTrackTables && pGcObj->gch.tt == LUA_TTABLE) ||
                (pCtx->gcParameters.bTrackBuffers && pGcObj->gch.tt == LUA_TBUFFER) ||
                (pCtx->gcParameters.bTrackFunctions && pGcObj->gch.tt == LUA_TFUNCTION) ||
                (pCtx->gcParameters.bTrackStrings && pGcObj->gch.tt == LUA_TSTRING) ||
                (pCtx->gcParameters.bTrackThreads && pGcObj->gch.tt == LUA_TTHREAD) ||
                (pCtx->gcParameters.bTrackUserdata && pGcObj->gch.tt == LUA_TUSERDATA));

            if (shouldIncludeToTable) {
                lua_rawcheckstack(pCtx->pL, 2);
                pCtx->pL->top->value.p = pGcObj;
                pCtx->pL->top->tt = pGcObj->gch.tt;
                pCtx->pL->top++;

                lua_rawseti(pCtx->pL, -2, ++pCtx->dwItemsFound);
            }

            return false;
            });
        L->global->GCthreshold = oldThreshold;

        return 1;
    }

    int getcallingscript(lua_State* L)
    {
        for (CallInfo* Frame = L->ci; Frame >= L->base_ci; --Frame)
        {
            if (!ttisfunction(Frame->func))
                continue;

            Closure* Function = clvalue(Frame->func);
            if (!Function || !Function->env)
                continue;

            lua_rawcheckstack(L, 2);
            luaC_threadbarrier(L);
            sethvalue(L, L->top, Function->env);
            incr_top(L);
            lua_getfield(L, -1, envobfuscate("script").decrypt().c_str());
            lua_remove(L, -2);

            if (!lua_isnil(L, -1))
                return 1;

            lua_pop(L, 1);
        }

        lua_pushnil(L);
        return 1;
    }

    int getrunningscripts(lua_State* L)
    {
        const bool includeCore = lua_gettop(L) >= 1 && lua_toboolean(L, 1);
        detail::CoreAnchors anchors;
        detail::CaptureCoreAnchors(L, anchors);

        lua_settop(L, 0);
        lua_newtable(L); // primary: LocalScript / ModuleScript (idx 1)
        lua_newtable(L); // secondary: Script / CoreScript (idx 2)
        struct Context {
            lua_State* L;
            int primaryFound;
            int secondaryFound;
            bool includeCore;
            detail::CoreAnchors anchors;
            std::vector<uintptr_t> scripts;
        } gcCtx{ L, 0, 0, includeCore, anchors };
        const auto oldThreshold = L->global->GCthreshold;
        L->global->GCthreshold = SIZE_MAX;
        luaM_visitgco(L, &gcCtx, [](void* context, lua_Page* page, GCObject* gco) -> bool {
            auto* ctx = static_cast<Context*>(context);
            if (isdead(ctx->L->global, gco)) return false;
            if (gco->gch.tt == LUA_TTHREAD) {
                lua_State* th = gco2th(gco);

                if (th->userdata && !th->userdata->script.expired()) {
                    auto scriptRef = th->userdata->script.lock();
                    uintptr_t scriptPtr = reinterpret_cast<uintptr_t>(scriptRef.get());
                    if (!scriptPtr) return false;
                    if (!ctx->includeCore && detail::ScriptUnderCorePtr(scriptPtr, ctx->anchors))
                        return false;

                    bool found = false;
                    for (const auto& s : ctx->scripts) {
                        if (s == scriptPtr) {
                            found = true;
                            break;
                        }
                    }
                    if (!found) {
                        lua_rawcheckstack(ctx->L, 4);
                        Roblox::PushInstanceWeakPtr(ctx->L, th->userdata->script);
                        if (lua_type(ctx->L, -1) == LUA_TUSERDATA) {
                            lua_getfield(ctx->L, -1, envobfuscate("ClassName").decrypt().c_str());
                            const char* className = lua_tostring(ctx->L, -1);
                            lua_pop(ctx->L, 1);
                            const bool isCore = className && strcmp(className, obfuscate("CoreScript").decrypt().c_str()) == 0;
                            if (className && (ctx->includeCore || !isCore)) {
                                ctx->scripts.push_back(scriptPtr);
                                const bool isPrimary =
                                    strcmp(className, obfuscate("LocalScript").decrypt().c_str()) == 0 ||
                                    strcmp(className, obfuscate("ModuleScript").decrypt().c_str()) == 0;
                                if (isPrimary)
                                    lua_rawseti(ctx->L, 1, ++ctx->primaryFound);
                                else
                                    lua_rawseti(ctx->L, 2, ++ctx->secondaryFound);
                            }
                            else {
                                lua_pop(ctx->L, 1);
                            }
                        }
                        else {
                            lua_pop(ctx->L, 1);
                        }
                    }
                }
            }
            return false; // continue
            });
        L->global->GCthreshold = oldThreshold;

        for (int i = 1; i <= gcCtx.secondaryFound; ++i) {
            lua_rawgeti(L, 2, i);
            lua_rawseti(L, 1, ++gcCtx.primaryFound);
        }
        lua_pop(L, 1); // pop secondary, leave primary on top

        return 1;
    }

    int decompile(lua_State* L)
    {
        if (lua_gettop(L) < 1)
            luaL_error(L, "missing argument #1 to 'decompile'");

        if (lua_isfunction(L, 1))
        {
            Closure* cl = clvalue(luaA_toobject(L, 1));
            if (!cl || cl->isC || !cl->l.p)
            {
                lua_pushstring(L, "-- [[ C closure ]]");
                return 1;
            }
            const std::string output = Decompiler::Decompile(cl->l.p, "closure");
            lua_pushlstring(L, output.data(), output.size());
            return 1;
        }

        luaL_checktype(L, 1, LUA_TUSERDATA);
        if (std::strcmp(luaL_typename(L, 1), "Instance") != 0)
            luaL_typeerror(L, 1, "Instance");

        const uintptr_t scriptPtr = *reinterpret_cast<uintptr_t*>(lua_touserdata(L, 1));
        if (!scriptPtr)
        {
            lua_pushstring(L, "-- Failed to decompile: invalid script instance");
            return 1;
        }

        lua_getfield(L, 1, envobfuscate("ClassName").decrypt().c_str());
        const char* clsStr = lua_tostring(L, -1);
        const std::string className = clsStr ? clsStr : "";
        lua_pop(L, 1);

        luaL_argexpected(L,
            className == envobfuscate("LocalScript").decrypt().c_str() ||
            className == envobfuscate("ModuleScript").decrypt().c_str() ||
            className == envobfuscate("Script").decrypt().c_str(),
            1, "LocalScript, ModuleScript or Script");

        if (className == "Script")
        {
            bool isClientRunContext = false;
            lua_getfield(L, 1, envobfuscate("RunContext").decrypt().c_str());
            if (!lua_isnil(L, -1))
            {
                lua_getfield(L, -1, envobfuscate("Name").decrypt().c_str());
                if (lua_isstring(L, -1) && std::strcmp(lua_tostring(L, -1), "Client") == 0)
                    isClientRunContext = true;
                lua_pop(L, 1);
            }
            lua_pop(L, 1);
            if (!isClientRunContext)
            {
                lua_pushstring(L, "-- Script cannot run on client");
                return 1;
            }
        }

        std::string scriptName = className;
        lua_getfield(L, 1, envobfuscate("Name").decrypt().c_str());
        if (lua_isstring(L, -1))
            scriptName = lua_tostring(L, -1);
        lua_pop(L, 1);

        const std::string decoded = TaskScheduler::RequestBytecode(scriptPtr, false);
        if (decoded.empty())
        {
            lua_pushstring(L, "-- Failed to retrieve script bytecode");
            return 1;
        }

        struct alignas(16) BytecodeSpan { const char* data; size_t size; };
        const uint64_t magic = *reinterpret_cast<const uint64_t*>(rebase(0x6A8E320));
        std::string payload;
        payload.resize(sizeof(magic) + decoded.size());
        std::memcpy(payload.data(), &magic, sizeof(magic));
        std::memcpy(payload.data() + sizeof(magic), decoded.data(), decoded.size());
        BytecodeSpan span{ payload.data(), payload.size() };

        lua_State* scratch = lua_newthread(L);
        if (!scratch)
        {
            lua_pushstring(L, "-- Failed to allocate decompiler thread");
            return 1;
        }
        const int threadRef = lua_ref(L, -1);
        lua_pop(L, 1);

        luaL_sandboxthread(scratch);
        TaskScheduler::SetIdentity(scratch, 8);

        const int res = Roblox::LuaVMLoad(scratch, &span, "Decompiler", 0);
        if (res != LUA_OK || !lua_isLfunction(scratch, -1))
        {
            lua_settop(scratch, 0);
            lua_unref(L, threadRef);
            lua_pushstring(L, "-- Failed to load script bytecode");
            return 1;
        }

        Closure* cl = clvalue(luaA_toobject(scratch, -1));
        std::string output = (cl && !cl->isC && cl->l.p)
            ? Decompiler::Decompile(cl->l.p, scriptName)
            : "-- Failed to extract root proto";

        lua_settop(scratch, 0);
        lua_unref(L, threadRef);

        lua_pushlstring(L, output.data(), output.size());
        return 1;
    }

    int getscriptfromthread(lua_State* L)
    {
        luaL_checktype(L, 1, LUA_TTHREAD);

        lua_State* thread = lua_tothread(L, 1);
        if (!thread) {
            lua_pushnil(L);
            return 1;
        }

        if (!thread->userdata->script.expired()) {
            Roblox::PushInstanceWeakPtr(L, thread->userdata->script);
        }
        else {
            lua_pushnil(L);
        }

        return 1;
    }

    namespace FilterGarbageCollection
    {
        namespace FilterGCUtils {

            static bool lua_equal_tuff(lua_State* L, int a, int b) {
                int ta = lua_type(L, a);
                int tb = lua_type(L, b);

                if (ta != tb)
                    return false;

                if (ta == LUA_TNUMBER) {
                    lua_Number na = lua_tonumber(L, a);
                    lua_Number nb = lua_tonumber(L, b);

                    if (std::isnan(na) && std::isnan(nb))
                        return true;

                    return na == nb;
                }

                return lua_equal(L, a, b);
            }

            bool tableHasKeys(lua_State* L, int tableIndex, int keysIndex) {
                if (!lua_istable(L, keysIndex)) return true;

                lua_pushnil(L);
                while (lua_next(L, keysIndex) != 0) {
                    lua_pushvalue(L, -1);
                    lua_rawget(L, tableIndex);
                    bool hasKey = !lua_isnil(L, -1);
                    lua_pop(L, 2);

                    if (!hasKey) {
                        lua_pop(L, 1);
                        return false;
                    }
                }
                return true;
            }

            bool tableHasValues(lua_State* L, int tableIndex, int valuesIndex) {
                if (!lua_istable(L, valuesIndex)) return true;

                lua_newtable(L);
                int tempTableIndex = lua_gettop(L);
                int valueCount = 0;

                lua_pushnil(L);
                while (lua_next(L, tableIndex) != 0) {
                    lua_rawseti(L, tempTableIndex, ++valueCount);
                }

                lua_pushnil(L);
                while (lua_next(L, valuesIndex) != 0) {
                    bool found = false;
                    for (int i = 1; i <= valueCount; i++) {
                        lua_rawgeti(L, tempTableIndex, i);
                        bool equal = lua_equal_tuff(L, -1, -2);
                        lua_pop(L, 1);
                        if (equal) {
                            found = true;
                            break;
                        }
                    }
                    lua_pop(L, 1);
                    if (!found) {
                        lua_pop(L, 2);
                        return false;
                    }
                }

                lua_pop(L, 1);
                return true;
            }

            bool tableHasKeyValuePairs(lua_State* L, int tableIndex, int pairsIndex) {
                if (!lua_istable(L, pairsIndex)) return true;

                lua_pushnil(L);
                while (lua_next(L, pairsIndex) != 0) {
                    lua_pushvalue(L, -2);
                    lua_rawget(L, tableIndex);
                    bool equal = lua_equal_tuff(L, -1, -2);
                    lua_pop(L, 2);

                    if (!equal) {
                        lua_pop(L, 1);
                        return false;
                    }
                }
                return true;
            }

            bool tableHasMetatable(lua_State* L, int tableIndex, int expectedMT) {
                if (lua_isnil(L, expectedMT)) return true;

                if (!lua_getmetatable(L, tableIndex)) {
                    return false;
                }

                bool equal = lua_equal_tuff(L, -1, expectedMT);
                lua_pop(L, 1);
                return equal;
            }

            std::string getFunctionName(lua_State* L, int funcIndex) {

                lua_getglobal(L, envobfuscate("debug").decrypt().c_str());
                if (!lua_isnil(L, -1)) {
                    lua_getfield(L, -1, envobfuscate("info").decrypt().c_str());
                    if (!lua_isnil(L, -1)) {
                        lua_pushvalue(L, funcIndex);
                        lua_pushstring(L, obfuscate("n").decrypt().c_str());
                        if (lua_pcall(L, 2, 1, 0) == 0) {
                            if (!lua_isnil(L, -1)) {
                                const char* name = lua_tostring(L, -1);
                                if (name) {
                                    std::string result(name);
                                    lua_pop(L, 2);
                                    return result;
                                }
                            }
                            lua_pop(L, 1);
                        }
                    }
                    else {
                        lua_pop(L, 1);
                    }
                }
                lua_pop(L, 1);

                lua_pushvalue(L, funcIndex);
                const char* str = lua_tostring(L, -1);
                std::string result = str ? std::string(str) : "";
                lua_pop(L, 1);
                return result;
            }

            bool functionHasConstants(lua_State* L, int funcIndex, int constantsIndex) {
                if (!lua_istable(L, constantsIndex)) return true;

                if (lua_iscfunction(L, funcIndex)) return false;

                lua_getglobal(L, envobfuscate("debug").decrypt().c_str());
                if (lua_isnil(L, -1)) {
                    lua_pop(L, 1);
                    return false;
                }

                lua_getfield(L, -1, envobfuscate("getconstants").decrypt().c_str());
                if (lua_isnil(L, -1)) {
                    lua_pop(L, 2);
                    return false;
                }

                lua_pushvalue(L, funcIndex);
                if (lua_pcall(L, 1, 1, 0) != 0) {
                    lua_pop(L, 2);
                    return false;
                }

                int actualConstants = lua_gettop(L);

                lua_pushnil(L);
                while (lua_next(L, constantsIndex) != 0) {
                    bool found = false;

                    lua_pushnil(L);
                    while (lua_next(L, actualConstants) != 0) {
                        if (lua_equal_tuff(L, -1, -3)) {
                            found = true;
                            lua_pop(L, 2);
                            break;
                        }
                        lua_pop(L, 1);
                    }

                    lua_pop(L, 1);
                    if (!found) {
                        lua_pop(L, 3);
                        return false;
                    }
                }

                lua_pop(L, 2);
                return true;
            }

            bool functionHasUpvalues(lua_State* L, int funcIndex, int upvaluesIndex) {
                if (!lua_istable(L, upvaluesIndex)) return true;

                lua_getglobal(L, envobfuscate("debug").decrypt().c_str());
                if (lua_isnil(L, -1)) {
                    lua_pop(L, 1);
                    return false;
                }

                lua_getfield(L, -1, envobfuscate("getupvalues").decrypt().c_str());
                if (lua_isnil(L, -1)) {
                    lua_pop(L, 2);
                    return false;
                }

                lua_pushvalue(L, funcIndex);
                if (lua_pcall(L, 1, 1, 0) != 0) {
                    lua_pop(L, 2);
                    return false;
                }

                int actualUpvalues = lua_gettop(L);

                lua_pushnil(L);
                while (lua_next(L, upvaluesIndex) != 0) {
                    bool found = false;

                    lua_pushnil(L);
                    while (lua_next(L, actualUpvalues) != 0) {
                        if (lua_equal_tuff(L, -1, -3)) {
                            found = true;
                            lua_pop(L, 2);
                            break;
                        }
                        lua_pop(L, 1);
                    }

                    lua_pop(L, 1);
                    if (!found) {
                        lua_pop(L, 3);
                        return false;
                    }
                }

                lua_pop(L, 2);
                return true;
            }
        }

        int filtergc(lua_State* L)
        {
            luaL_checkany(L, 1);
            int filterOptions = 2;
            bool returnOne = lua_toboolean(L, 3);

            if (lua_isfunction(L, 1)) {
                lua_newtable(L);
                int matchesIndex = lua_gettop(L);
                int matchCount = 0;

                lua_getglobal(L, envobfuscate("getgc").decrypt().c_str());
                if (lua_isnil(L, -1)) {
                    lua_pop(L, 1);
                    luaL_error(L, obfuscate("getgc function not available").decrypt().c_str());
                }

                lua_pushboolean(L, true);
                lua_call(L, 1, 1);

                int gcTable = lua_gettop(L);

                lua_pushnil(L);
                while (lua_next(L, gcTable) != 0) {

                    lua_pushvalue(L, 1);
                    lua_pushvalue(L, -2);

                    if (lua_pcall(L, 1, 1, 0) == 0) {
                        if (lua_toboolean(L, -1)) {
                            lua_pop(L, 1);
                            lua_pushvalue(L, -1);
                            lua_rawseti(L, matchesIndex, ++matchCount);
                        }
                        else {
                            lua_pop(L, 1);
                        }
                    }
                    else {
                        lua_pop(L, 1);
                    }

                    lua_pop(L, 1);
                }

                lua_pop(L, 1);
                return 1;
            }

            const char* filterType = luaL_checkstring(L, 1);

            lua_newtable(L);
            int matchesIndex = lua_gettop(L);
            int matchCount = 0;

            if (strcmp(filterType, obfuscate("table").decrypt().c_str()) == 0) {

                lua_getglobal(L, envobfuscate("getgc").decrypt().c_str());
                lua_pushboolean(L, true);
                lua_call(L, 1, 1);
                int gcTable = lua_gettop(L);

                lua_pushnil(L);
                while (lua_next(L, gcTable) != 0) {
                    if (lua_istable(L, -1)) {
                        bool passed = true;
                        int currentTable = lua_gettop(L);

                        if (passed && lua_istable(L, filterOptions)) {
                            lua_getfield(L, filterOptions, envobfuscate("Keys").decrypt().c_str());
                            if (!lua_isnil(L, -1)) {
                                passed = FilterGCUtils::tableHasKeys(L, currentTable, lua_gettop(L));
                            }
                            lua_pop(L, 1);
                        }

                        if (passed && lua_istable(L, filterOptions)) {
                            lua_getfield(L, filterOptions, envobfuscate("Values").decrypt().c_str());
                            if (!lua_isnil(L, -1)) {
                                passed = FilterGCUtils::tableHasValues(L, currentTable, lua_gettop(L));
                            }
                            lua_pop(L, 1);
                        }

                        if (passed && lua_istable(L, filterOptions)) {
                            lua_getfield(L, filterOptions, envobfuscate("KeyValuePairs").decrypt().c_str());
                            if (!lua_isnil(L, -1)) {
                                passed = FilterGCUtils::tableHasKeyValuePairs(L, currentTable, lua_gettop(L));
                            }
                            lua_pop(L, 1);
                        }

                        if (passed && lua_istable(L, filterOptions)) {
                            lua_getfield(L, filterOptions, envobfuscate("Metatable").decrypt().c_str());
                            if (!lua_isnil(L, -1)) {
                                passed = FilterGCUtils::tableHasMetatable(L, currentTable, lua_gettop(L));
                            }
                            lua_pop(L, 1);
                        }

                        if (passed) {
                            if (returnOne) {
                                return 1;
                            }
                            lua_pushvalue(L, currentTable);
                            lua_rawseti(L, matchesIndex, ++matchCount);
                        }
                    }
                    lua_pop(L, 1);
                }

                lua_pop(L, 1);
            }
            else if (strcmp(filterType, obfuscate("function").decrypt().c_str()) == 0) {

                bool ignoreExecutor = true;
                if (lua_istable(L, filterOptions)) {
                    lua_getfield(L, filterOptions, envobfuscate("IgnoreExecutor").decrypt().c_str());
                    if (!lua_isnil(L, -1)) {
                        ignoreExecutor = lua_toboolean(L, -1);
                    }
                    lua_pop(L, 1);
                }

                lua_getglobal(L, envobfuscate("getgc").decrypt().c_str());
                lua_pushboolean(L, false);
                lua_call(L, 1, 1);
                int gcTable = lua_gettop(L);

                lua_pushnil(L);
                while (lua_next(L, gcTable) != 0) {
                    if (lua_isfunction(L, -1)) {
                        bool passed = true;
                        int currentFunc = lua_gettop(L);
                        bool isCClosure = lua_iscfunction(L, currentFunc);

                        if (passed && lua_istable(L, filterOptions)) {
                            lua_getfield(L, filterOptions, envobfuscate("Name").decrypt().c_str());
                            if (!lua_isnil(L, -1)) {
                                std::string requiredName = lua_tostring(L, -1);
                                std::string funcName = FilterGCUtils::getFunctionName(L, currentFunc);
                                passed = (funcName.find(requiredName) != std::string::npos);
                            }
                            lua_pop(L, 1);
                        }

                        if (passed && ignoreExecutor) {
                            auto Closure = clvalue(luaA_toobject(L, currentFunc));
                            bool isExecutorClosure = false;

                            if (lua_isLfunction(L, currentFunc)) {
                                isExecutorClosure = EnvUtils::IsOurProto(Closure->l.p);
                            }
                            else {
                                for (int i = 0; i < globals::functionArray.size(); i++) {
                                    if (globals::functionArray[i] == Closure) {
                                        isExecutorClosure = true;
                                        break;
                                    }
                                }
                            }

                            if (isExecutorClosure) {
                                passed = false;
                            }
                        }

                        if (isCClosure && lua_istable(L, filterOptions)) {
                            lua_getfield(L, filterOptions, envobfuscate("Hash").decrypt().c_str());
                            bool hasHash = !lua_isnil(L, -1);
                            lua_pop(L, 1);

                            lua_getfield(L, filterOptions, envobfuscate("Constants").decrypt().c_str());
                            bool hasConstants = !lua_isnil(L, -1);
                            lua_pop(L, 1);

                            lua_getfield(L, filterOptions, envobfuscate("Upvalues").decrypt().c_str());
                            bool hasUpvalues = !lua_isnil(L, -1);
                            lua_pop(L, 1);

                            if (hasHash || hasConstants || hasUpvalues) {
                                passed = false;
                            }
                        }

                        if (passed && !isCClosure && lua_istable(L, filterOptions))
                        {
                            lua_getfield(L, filterOptions, envobfuscate("Hash").decrypt().c_str());
                            if (!lua_isnil(L, -1))
                            {
                                const char* requiredHash = lua_tostring(L, -1);

                                luaL_checktype(L, currentFunc, LUA_TFUNCTION);
                                Closure* closure = clvalue(luaA_toobject(L, currentFunc));

                                if (closure->isC)
                                {
                                    passed = false;
                                }
                                else
                                {
                                    Proto* proto = closure->l.p;

                                    const std::vector<uint8_t> protoBytes = EnvUtils::getProtoBytes(proto);

                                    const std::string hash =
                                        EnvUtils::sha384(std::string(
                                            reinterpret_cast<const char*>(protoBytes.data()),
                                            protoBytes.size()
                                        ));

                                    passed = (hash == requiredHash);
                                }
                            }
                            lua_pop(L, 1);
                        }


                        if (passed && !isCClosure && lua_istable(L, filterOptions)) {
                            lua_getfield(L, filterOptions, envobfuscate("Constants").decrypt().c_str());
                            if (!lua_isnil(L, -1)) {
                                passed = FilterGCUtils::functionHasConstants(L, currentFunc, lua_gettop(L));
                            }
                            lua_pop(L, 1);
                        }

                        if (passed && !isCClosure && lua_istable(L, filterOptions)) {
                            lua_getfield(L, filterOptions, envobfuscate("Upvalues").decrypt().c_str());
                            if (!lua_isnil(L, -1)) {
                                passed = FilterGCUtils::functionHasUpvalues(L, currentFunc, lua_gettop(L));
                            }
                            lua_pop(L, 1);
                        }

                        if (passed) {
                            if (returnOne) {
                                return 1;
                            }
                            lua_pushvalue(L, currentFunc);
                            lua_rawseti(L, matchesIndex, ++matchCount);
                        }
                    }
                    lua_pop(L, 1);
                }

                lua_pop(L, 1);
            }
            else {
                luaL_error(L, obfuscate("Expected type 'function' or 'table', got '%s'").decrypt().c_str(), filterType);
            }

            if (returnOne) {
                lua_pushnil(L);
                return 1;
            }

            return 1;
        }
    }

    void Load(lua_State* L)
    {
        globals::RegisterGlobal(L, envobfuscate("getrenv").decrypt().c_str(), getrenv);
        globals::RegisterGlobal(L, envobfuscate("getrobloxenv").decrypt().c_str(), getrenv);

        globals::RegisterGlobal(L, envobfuscate("getsenv").decrypt().c_str(), getsenv);
        globals::RegisterGlobal(L, envobfuscate("getscriptenv").decrypt().c_str(), getsenv);

        globals::RegisterGlobal(L, envobfuscate("setidentity").decrypt().c_str(), setthreadidentity);
        globals::RegisterGlobal(L, envobfuscate("setthreadidentity").decrypt().c_str(), setthreadidentity);
        globals::RegisterGlobal(L, envobfuscate("setthreadcontext").decrypt().c_str(), setthreadidentity);

        globals::RegisterGlobal(L, envobfuscate("getidentity").decrypt().c_str(), getthreadidentity);
        globals::RegisterGlobal(L, envobfuscate("getthreadidentity").decrypt().c_str(), getthreadidentity);
        globals::RegisterGlobal(L, envobfuscate("getthreadcontext").decrypt().c_str(), getthreadidentity);

        globals::RegisterGlobal(L, envobfuscate("getscriptbytecode").decrypt().c_str(), getscriptbytecode);
        globals::RegisterGlobal(L, envobfuscate("dumpstring").decrypt().c_str(), getscriptbytecode);

        globals::RegisterGlobal(L, envobfuscate("getloadedmodules").decrypt().c_str(), getloadedmodules);

        globals::RegisterGlobal(L, envobfuscate("getrunningscripts").decrypt().c_str(), getrunningscripts);

        globals::RegisterGlobal(L, envobfuscate("getscripts").decrypt().c_str(), getscripts);

        globals::RegisterGlobal(L, envobfuscate("getcallingscript").decrypt().c_str(), getcallingscript);

        globals::RegisterGlobal(L, envobfuscate("decompile").decrypt().c_str(), decompile);

        globals::RegisterGlobal(L, envobfuscate("getscriptfromthread").decrypt().c_str(), getscriptfromthread);

        globals::RegisterGlobal(L, envobfuscate("getgc").decrypt().c_str(), getgc);
        globals::RegisterGlobal(L, envobfuscate("get_gc").decrypt().c_str(), getgc);
        globals::RegisterGlobal(L, envobfuscate("get_gc_collection").decrypt().c_str(), getgc);
        globals::RegisterGlobal(L, envobfuscate("get_gc_objects").decrypt().c_str(), getgc);
        globals::RegisterGlobal(L, envobfuscate("get_garbage_collection").decrypt().c_str(), getgc);

        globals::RegisterGlobal(L, envobfuscate("filtergc").decrypt().c_str(), FilterGarbageCollection::filtergc);
    }
}