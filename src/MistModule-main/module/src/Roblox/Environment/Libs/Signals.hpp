#pragma once

#include <include.hpp>

#include <cmath>
#include <cstdio>
#include <cstring>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace Signals
{
    template <typename T> __forceinline bool IsPtrValid(T value)
    {
        const void* ptr = reinterpret_cast<const void*>(value);
        MEMORY_BASIC_INFORMATION buffer{};
        const SIZE_T read = VirtualQuery(ptr, &buffer, sizeof(buffer));
        if (read == 0 || read != sizeof(buffer))
            return false;
        if (buffer.RegionSize < sizeof(T))
            return false;
        if ((buffer.State & MEM_FREE) == MEM_FREE)
            return false;
        const DWORD valid_prot = PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READ |
                                 PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
        if ((buffer.Protect & valid_prot) != 0)
            return true;
        if ((buffer.Protect & (PAGE_GUARD | PAGE_NOACCESS)) != 0)
            return false;
        return true;
    }

    inline bool IsPointerValid(const void* ptr, size_t size = 1)
    {
        if (!ptr)
            return false;
        MEMORY_BASIC_INFORMATION buffer{};
        const SIZE_T read = VirtualQuery(ptr, &buffer, sizeof(buffer));
        if (read != sizeof(buffer))
            return false;
        if (buffer.State != MEM_COMMIT)
            return false;
        if ((buffer.Protect & (PAGE_GUARD | PAGE_NOACCESS)) != 0)
            return false;
        const DWORD valid_prot = PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READ |
                                 PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
        if ((buffer.Protect & valid_prot) == 0)
            return false;
        const uintptr_t region_start = reinterpret_cast<uintptr_t>(buffer.BaseAddress);
        const uintptr_t region_end = region_start + buffer.RegionSize;
        const uintptr_t ptr_value = reinterpret_cast<uintptr_t>(ptr);
        return ptr_value >= region_start && ptr_value + size <= region_end;
    }

    inline bool IsPointerValid(uintptr_t address, size_t size = 1)
    {
        return IsPointerValid(reinterpret_cast<const void*>(address), size);
    }

    inline bool signal_safe_read(const void* address, void* output, size_t size)
    {
        if (!address || !output || !size)
            return false;
        MEMORY_BASIC_INFORMATION info{};
        if (!VirtualQuery(address, &info, sizeof(info)) || info.State != MEM_COMMIT ||
            (info.Protect & (PAGE_NOACCESS | PAGE_GUARD)))
            return false;
        const uintptr_t start = reinterpret_cast<uintptr_t>(address);
        const uintptr_t end = reinterpret_cast<uintptr_t>(info.BaseAddress) + info.RegionSize;
        if (start + size < start || start + size > end)
            return false;
        __try
        {
            memcpy(output, address, size);
            return true;
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            return false;
        }
    }

    inline bool signal_safe_write(void* address, const void* value, size_t size)
    {
        MEMORY_BASIC_INFORMATION info{};
        if (!address || !value || !VirtualQuery(address, &info, sizeof(info)) || info.State != MEM_COMMIT ||
            (info.Protect & (PAGE_NOACCESS | PAGE_GUARD)))
            return false;
        __try
        {
            memcpy(address, value, size);
            return true;
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            return false;
        }
    }

    struct connection_struct
    {
        std::uintptr_t connection;
        std::uintptr_t oldEnabled;
        bool IsValid;
        bool ForeignState;
    };

    struct CachedConnectionTable
    {
        int ref;
        uint64_t generation;
    };

    struct DisabledSlotState
    {
        std::uintptr_t weakObj;
        lua_State* thread;
        std::int32_t origFuncId;
        std::int32_t noopFuncId;
    };

    struct TrackedConnection
    {
        int FunctionRef = LUA_NOREF;
        int ThreadRef = LUA_NOREF;
        uint64_t Generation = 0;
        uintptr_t Internal = 0;
    };

    struct SignalHeadLocation
    {
        int baseKind = -1;
        uintptr_t offset = 0;
        int attempts = 0;
        bool valid = false;
    };

    inline std::unordered_map<uintptr_t, std::vector<TrackedConnection>> TrackedConnectionsBySignal;
    inline std::unordered_map<uintptr_t, TrackedConnection> TrackedConnectionsByConn;
    inline std::unordered_map<std::uintptr_t, CachedConnectionTable> g_connection_cache;
    inline std::unordered_set<std::uintptr_t> g_fired_connections;
    inline std::unordered_map<std::uintptr_t, DisabledSlotState> g_disabled_slot_funcs;
    inline std::unordered_set<std::uintptr_t> g_disconnected_connections;
    inline uint64_t g_disconnected_generation = 0;
    inline std::unordered_map<std::uintptr_t, int> g_slot_function_ref_cache;
    inline std::unordered_set<std::uintptr_t> g_slot_sweep_failed;
    inline SignalHeadLocation g_signalHead;

    inline std::uintptr_t read_weak_object_field(std::uintptr_t slot_wrapper)
    {
        if (!slot_wrapper || !IsPtrValid(slot_wrapper))
            return 0;

        for (const uintptr_t candidate :
             {Offsets::slot_wrapper::weak_object_ref, Offsets::slot_wrapper::weak_object_ref_fallback,
              Offsets::slot_wrapper::weak_object_ref_legacy})
        {
            std::uintptr_t ptr = 0;
            if (signal_safe_read(reinterpret_cast<void*>(slot_wrapper + candidate), &ptr, sizeof(ptr)))
            {
                if (ptr && IsPtrValid(ptr))
                    return ptr;
            }
        }
        return 0;
    }

    inline bool connection_is_disconnected(std::uintptr_t connection)
    {
        const uint64_t generation = globals::generation.load();
        if (generation != g_disconnected_generation)
        {
            g_disconnected_connections.clear();
            g_disabled_slot_funcs.clear();
            g_disconnected_generation = generation;
            return false;
        }
        return connection ? (g_disconnected_connections.count(connection) > 0) : false;
    }

    inline std::uintptr_t get_weak_object_via_chain(std::uintptr_t signalPtr)
    {
        std::uintptr_t val0 = 0;
        if (!signal_safe_read(reinterpret_cast<void*>(signalPtr + 0x68), &val0, sizeof(val0)))
            return 0;
        if (!val0 || !IsPtrValid(val0))
            return 0;

        std::uintptr_t val1 = 0;
        if (!signal_safe_read(reinterpret_cast<void*>(val0 + 8), &val1, sizeof(val1)))
            return 0;
        if (!val1 || !IsPtrValid(val1))
            return 0;

        return read_weak_object_field(val1);
    }

    inline std::uintptr_t get_weak_object_ptr(std::uintptr_t signalPtr)
    {
        std::uintptr_t slot_wrapper = 0;
        if (!signal_safe_read(reinterpret_cast<void*>(signalPtr + Offsets::connection::slot_wrapper), &slot_wrapper,
                              sizeof(slot_wrapper)))
            return 0;
        if (!slot_wrapper)
            return 0;

        std::uintptr_t slot_wrapper_self = 0;
        signal_safe_read(reinterpret_cast<void*>(signalPtr + Offsets::connection::slot_wrapper_self),
                         &slot_wrapper_self, sizeof(slot_wrapper_self));

        const bool is_self =
            slot_wrapper_self && IsPtrValid(slot_wrapper_self) && (slot_wrapper == (slot_wrapper_self + 0x18));

        if (!is_self)
            return get_weak_object_via_chain(signalPtr);

        if (const auto direct = read_weak_object_field(slot_wrapper))
            return direct;

        return get_weak_object_via_chain(signalPtr);
    }

    inline lua_State* get_connection_thread(std::uintptr_t weak_obj)
    {
        lua_State* thread = nullptr;
        if (!signal_safe_read(reinterpret_cast<void*>(weak_obj + Offsets::slot_wrapper::thread), &thread,
                              sizeof(thread)))
            return nullptr;
        if (!thread || !IsPtrValid(reinterpret_cast<uintptr_t>(thread)))
            return nullptr;

        uint8_t tt = 0;
        if (!signal_safe_read(&thread->tt, &tt, sizeof(tt)) || tt != LUA_TTHREAD)
            return nullptr;

        return thread;
    }

    inline Closure* get_connection_function(std::uintptr_t weak_obj)
    {
        lua_State* thread = get_connection_thread(weak_obj);
        if (!thread)
            return nullptr;

        auto try_get_closure = [&](int ref) -> Closure*
        {
            if (ref <= 0)
                return nullptr;
            lua_getref(thread, ref);
            if (lua_isfunction(thread, -1))
            {
                auto cl = clvalue(luaA_toobject(thread, -1));
                lua_pop(thread, 1);
                return cl;
            }
            lua_pop(thread, 1);
            return nullptr;
        };

        std::int32_t function_id = 0;
        for (const auto& kv : g_disabled_slot_funcs)
        {
            if (kv.second.weakObj == weak_obj && kv.second.origFuncId > 0)
            {
                function_id = kv.second.origFuncId;
                break;
            }
        }
        if (function_id <= 0)
        {
            signal_safe_read(reinterpret_cast<void*>(weak_obj + Offsets::slot_wrapper::function_id), &function_id,
                             sizeof(function_id));
        }
        if (function_id > 0)
        {
            if (auto cl = try_get_closure(function_id))
            {
                g_slot_function_ref_cache[weak_obj] = function_id;
                return cl;
            }
        }

        if (g_slot_sweep_failed.count(weak_obj))
            return nullptr;

        g_slot_sweep_failed.insert(weak_obj);
        return nullptr;
    }

    inline connection_struct* get_con_from_table(lua_State* L, int idx)
    {
        lua_rawgetfield(L, idx, "Object");
        if (!lua_islightuserdata(L, -1))
        {
            lua_pop(L, 1);
            return nullptr;
        }
        auto* con = reinterpret_cast<connection_struct*>(lua_tolightuserdata(L, -1));
        lua_pop(L, 1);
        return con;
    }

    inline bool connection_once_state(uintptr_t connection, bool retire = false)
    {
        uintptr_t slot = 0;
        uint8_t once = 0, fired = 0;
        if (!signal_safe_read(reinterpret_cast<void*>(connection + Offsets::connection::slot_wrapper), &slot,
                              sizeof(slot)) ||
            !slot ||
            !signal_safe_read(reinterpret_cast<void*>(slot + Offsets::signal_slot::is_once), &once, sizeof(once)) ||
            once != 1)
            return false;
        if (retire)
        {
            fired = 1;
            signal_safe_write(reinterpret_cast<void*>(slot + Offsets::signal_slot::once_fired), &fired, sizeof(fired));
        }
        else
        {
            signal_safe_read(reinterpret_cast<void*>(slot + Offsets::signal_slot::once_fired), &fired, sizeof(fired));
        }
        return fired == 1;
    }

    inline bool con_enabled(connection_struct* con)
    {
        if (!con || !con->connection || !con->IsValid)
            return false;
        if (connection_is_disconnected(con->connection))
            return false;
        if (connection_once_state(con->connection, false))
            return false;
        if (g_disabled_slot_funcs.count(con->connection) > 0)
            return false;
        std::uintptr_t val = 0;
        signal_safe_read(reinterpret_cast<void*>(con->connection + Offsets::connection::enabled), &val, sizeof(val));
        return val > 0;
    }

    inline void set_enabled(connection_struct* con, uintptr_t value)
    {
        if (!con || !con->connection)
            return;
        signal_safe_write(reinterpret_cast<void*>(con->connection + Offsets::connection::enabled), &value,
                          sizeof(value));
    }

    inline int conn_noop(lua_State* L)
    {
        return 0;
    }

    inline void spawn_signal_callback(lua_State* L, int callbackIndex, int argumentStart, int argumentCount)
    {
        callbackIndex = lua_absindex(L, callbackIndex);
        lua_getglobal(L, "task");
        lua_getfield(L, -1, "spawn");
        lua_remove(L, -2);
        lua_pushvalue(L, callbackIndex);
        for (int i = 0; i < argumentCount; ++i)
            lua_pushvalue(L, argumentStart + i);
        lua_call(L, argumentCount + 1, 0);
    }

    inline int conn_fire(lua_State* L)
    {
        luaL_checktype(L, 1, LUA_TTABLE);
        auto* con = get_con_from_table(L, 1);
        if (!con || !con->connection || !con->IsValid)
            return 0;

        const auto weak_ref = get_weak_object_ptr(con->connection);
        Closure* function = nullptr;
        if (weak_ref)
        {
            lua_State* thread = get_connection_thread(weak_ref);
            const bool foreign = thread ? (thread->global->mainthread != L->global->mainthread) : false;
            if (foreign)
                return 0;
            function = get_connection_function(weak_ref);
        }

        if (function && function->tt == LUA_TFUNCTION)
        {
            const int argc = lua_gettop(L) - 1;
            if (connection_once_state(con->connection, true))
            {
                set_enabled(con, 0);
                con->IsValid = false;
            }
            setclvalue(L, L->top, function);
            incr_top(L);
            spawn_signal_callback(L, -1, 2, argc);
            g_fired_connections.insert(con->connection);
            return 0;
        }

        int ref = LUA_NOREF;
        lua_rawgetfield(L, 1, "_TFR");
        if (lua_isnumber(L, -1))
            ref = static_cast<int>(lua_tonumber(L, -1));
        lua_pop(L, 1);

        if (ref == LUA_NOREF && con && con->connection)
        {
            auto found = TrackedConnectionsByConn.find(con->connection);
            if (found != TrackedConnectionsByConn.end())
                ref = found->second.FunctionRef;
        }

        if (ref != LUA_NOREF)
        {
            lua_remove(L, 1);
            const int argc = lua_gettop(L);
            lua_getref(L, ref);
            if (lua_isfunction(L, -1))
            {
                lua_State* co = lua_newthread(L);
                lua_pushvalue(L, -2);
                lua_xmove(L, co, 1);
                lua_pop(L, 1);
                for (int i = 1; i <= argc; ++i)
                {
                    lua_pushvalue(L, i);
                    lua_xmove(L, co, 1);
                }
                lua_resume(co, L, argc);
                lua_settop(L, 0);
                g_fired_connections.insert(con->connection);
                return 0;
            }
            lua_pop(L, 1);
        }
        return 0;
    }

    inline int conn_defer(lua_State* L)
    {
        luaL_checktype(L, 1, LUA_TTABLE);
        auto* con = get_con_from_table(L, 1);
        if (!con || !con->connection)
            return 0;

        const auto weak_ref = get_weak_object_ptr(con->connection);
        if (!weak_ref)
            return 0;

        const auto function = get_connection_function(weak_ref);
        if (!function || function->tt != LUA_TFUNCTION)
            return 0;

        lua_remove(L, 1);
        const int argc = lua_gettop(L);

        lua_getglobal(L, "task");
        lua_getfield(L, -1, "defer");
        lua_remove(L, -2);

        setclvalue(L, L->top, function);
        incr_top(L);

        for (int i = 1; i <= argc; ++i)
            lua_pushvalue(L, i);

        lua_call(L, argc + 1, 0);
        return 0;
    }

    inline int conn_disable(lua_State* L)
    {
        luaL_checktype(L, 1, LUA_TTABLE);
        auto* con = get_con_from_table(L, 1);
        if (!con || !con->connection)
            return 0;

        connection_is_disconnected(0);
        if (g_disabled_slot_funcs.count(con->connection) > 0)
            return 0;

        const auto weak_obj = get_weak_object_ptr(con->connection);
        lua_State* thread = weak_obj ? get_connection_thread(weak_obj) : nullptr;
        if (weak_obj && thread)
        {
            std::int32_t origFuncId = 0;
            if (signal_safe_read(reinterpret_cast<void*>(weak_obj + Offsets::slot_wrapper::function_id), &origFuncId,
                                 sizeof(origFuncId)) &&
                origFuncId > 0)
            {
                lua_pushcfunction(thread, conn_noop, "Connection.DisabledNoop");
                const std::int32_t noopFuncId = lua_ref(thread, -1);
                lua_pop(thread, 1);
                if (noopFuncId > 0 &&
                    signal_safe_write(reinterpret_cast<void*>(weak_obj + Offsets::slot_wrapper::function_id),
                                      &noopFuncId, sizeof(noopFuncId)))
                {
                    g_disabled_slot_funcs[con->connection] = {weak_obj, thread, origFuncId, noopFuncId};
                    return 0;
                }
                if (noopFuncId > 0)
                    lua_unref(thread, noopFuncId);
            }
        }

        set_enabled(con, 0);
        return 0;
    }

    inline void restore_disabled_slot(std::uintptr_t connection)
    {
        auto it = g_disabled_slot_funcs.find(connection);
        if (it == g_disabled_slot_funcs.end())
            return;

        const DisabledSlotState state = it->second;
        g_disabled_slot_funcs.erase(it);

        if (state.weakObj && IsPtrValid(state.weakObj) && state.origFuncId > 0)
        {
            signal_safe_write(reinterpret_cast<void*>(state.weakObj + Offsets::slot_wrapper::function_id),
                              &state.origFuncId, sizeof(state.origFuncId));
        }
        if (state.thread && IsPtrValid(reinterpret_cast<std::uintptr_t>(state.thread)) && state.noopFuncId > 0)
        {
            lua_unref(state.thread, state.noopFuncId);
        }
    }

    inline int conn_disconnect(lua_State* L)
    {
        luaL_checktype(L, 1, LUA_TTABLE);
        auto* con = get_con_from_table(L, 1);
        if (!con || !con->connection)
            return 0;
        connection_is_disconnected(0);
        restore_disabled_slot(con->connection);
        set_enabled(con, 0);
        con->IsValid = false;

        g_disconnected_connections.insert(con->connection);
        const auto cached = g_connection_cache.find(con->connection);
        if (cached != g_connection_cache.end())
        {
            if (cached->second.generation == globals::generation.load() && cached->second.ref > 0)
                lua_unref(L, cached->second.ref);
            g_connection_cache.erase(cached);
        }
        return 0;
    }

    inline int conn_enable(lua_State* L)
    {
        luaL_checktype(L, 1, LUA_TTABLE);
        auto* con = get_con_from_table(L, 1);
        if (!con || !con->connection)
            return 0;

        connection_is_disconnected(0);
        if (g_disabled_slot_funcs.count(con->connection) > 0)
        {
            restore_disabled_slot(con->connection);
            return 0;
        }

        set_enabled(con, con->oldEnabled ? con->oldEnabled : 1);
        return 0;
    }

    inline lua_State* get_wait_thread(std::uintptr_t signalPtr)
    {
        uintptr_t slot_wrapper_self = 0;
        signal_safe_read(reinterpret_cast<void*>(signalPtr + Offsets::connection::slot_wrapper_self),
                         &slot_wrapper_self, sizeof(slot_wrapper_self));
        if (!slot_wrapper_self || !IsPtrValid(slot_wrapper_self))
            return nullptr;

        uintptr_t container = 0;
        if (!signal_safe_read(reinterpret_cast<void*>(slot_wrapper_self + 0x50), &container, sizeof(container)))
            return nullptr;
        if (!container || !IsPtrValid(container))
            return nullptr;

        lua_State* thread = nullptr;
        if (!signal_safe_read(reinterpret_cast<void*>(container + 0x28), &thread, sizeof(thread)))
            return nullptr;
        if (!thread || !IsPtrValid(reinterpret_cast<uintptr_t>(thread)))
            return nullptr;

        uint8_t tt = 0;
        if (!signal_safe_read(&thread->tt, &tt, sizeof(tt)) || tt != LUA_TTHREAD)
            return nullptr;

        global_State* g = nullptr;
        if (!signal_safe_read(&thread->global, &g, sizeof(g)) || !g)
            return nullptr;

        return thread;
    }

    inline int connection_index(lua_State* L)
    {
        luaL_checktype(L, 1, LUA_TTABLE);
        luaL_checktype(L, 2, LUA_TSTRING);

        const char* key = lua_tostring(L, 2);
        auto* con = get_con_from_table(L, 1);

        if (con && con->connection && !con->IsValid)
        {
            if (strcmp(key, "Enabled") == 0 || strcmp(key, "LuaConnection") == 0)
            {
                lua_pushboolean(L, false);
                return 1;
            }
            if (strcmp(key, "ForeignState") == 0)
            {
                lua_pushboolean(L, con->ForeignState);
                return 1;
            }
            if (strcmp(key, "Function") == 0 || strcmp(key, "Thread") == 0)
            {
                lua_pushnil(L);
                return 1;
            }
            lua_pushcfunction(L, conn_noop, "conn_noop");
            return 1;
        }

        if (!con || !con->connection)
        {
            if (strcmp(key, "Enabled") == 0 || strcmp(key, "ForeignState") == 0 || strcmp(key, "LuaConnection") == 0)
            {
                lua_pushboolean(L, false);
                return 1;
            }
            if (strcmp(key, "Function") == 0 || strcmp(key, "Thread") == 0)
            {
                lua_pushnil(L);
                return 1;
            }
            lua_pushcfunction(L, conn_noop, "conn_noop");
            return 1;
        }

        if (strcmp(key, "Enabled") == 0)
        {
            lua_pushboolean(L, con_enabled(con));
            return 1;
        }
        if (strcmp(key, "Disable") == 0)
        {
            lua_pushcfunction(L, conn_disable, "Connection.Disable");
            return 1;
        }
        if (strcmp(key, "Disconnect") == 0)
        {
            lua_pushcfunction(L, conn_disconnect, "Connection.Disconnect");
            return 1;
        }
        if (strcmp(key, "Enable") == 0)
        {
            lua_pushcfunction(L, conn_enable, "Connection.Enable");
            return 1;
        }
        if (strcmp(key, "Fire") == 0)
        {
            lua_pushcfunction(L, conn_fire, "Connection.Fire");
            return 1;
        }
        if (strcmp(key, "Defer") == 0)
        {
            lua_pushcfunction(L, conn_defer, "Connection.Defer");
            return 1;
        }

        const auto weak_ref = get_weak_object_ptr(con->connection);
        lua_State* nativeThread = weak_ref ? get_connection_thread(weak_ref) : nullptr;

        Closure* nativeFunction = nullptr;
        bool nativeFunctionResolved = false;
        auto native_function = [&]() -> Closure*
        {
            if (!nativeFunctionResolved)
            {
                nativeFunctionResolved = true;
                if (weak_ref)
                    nativeFunction = get_connection_function(weak_ref);
            }
            return nativeFunction;
        };

        int trackedFuncRef = LUA_NOREF;
        int trackedThreadRef = LUA_NOREF;
        lua_rawgetfield(L, 1, "_TFR");
        if (lua_isnumber(L, -1))
            trackedFuncRef = static_cast<int>(lua_tonumber(L, -1));
        lua_pop(L, 1);
        lua_rawgetfield(L, 1, "_TTR");
        if (lua_isnumber(L, -1))
            trackedThreadRef = static_cast<int>(lua_tonumber(L, -1));
        lua_pop(L, 1);

        if (trackedFuncRef == LUA_NOREF && con && con->connection)
        {
            auto found = TrackedConnectionsByConn.find(con->connection);
            if (found != TrackedConnectionsByConn.end())
            {
                trackedFuncRef = found->second.FunctionRef;
                trackedThreadRef = found->second.ThreadRef;
            }
        }

        if (nativeThread)
        {
            global_State* nativeGlobal = nullptr;
            global_State* currentGlobal = nullptr;
            signal_safe_read(&nativeThread->global, &nativeGlobal, sizeof(nativeGlobal));
            signal_safe_read(&L->global, &currentGlobal, sizeof(currentGlobal));
            con->ForeignState = (nativeGlobal && currentGlobal && nativeGlobal != currentGlobal);
        }
        else
        {
            con->ForeignState = false;
        }

        auto is_lua_connection = [&]() -> bool
        {
            Closure* fn = native_function();
            if (fn && fn->tt == LUA_TFUNCTION)
                return !fn->isC && !con->ForeignState;

            if (get_wait_thread(con->connection))
                return true;

            if (trackedFuncRef != LUA_NOREF)
            {
                lua_getref(L, trackedFuncRef);
                const bool tracked = lua_type(L, -1) == LUA_TFUNCTION;
                lua_pop(L, 1);
                if (tracked)
                    return true;
            }
            return false;
        };

        if (strcmp(key, "ForeignState") == 0)
        {
            lua_pushboolean(L, con->ForeignState);
        }
        else if (strcmp(key, "LuaConnection") == 0)
        {
            lua_pushboolean(L, is_lua_connection());
        }
        else if (strcmp(key, "Function") == 0)
        {
            if (con->ForeignState)
            {
                lua_pushnil(L);
                return 1;
            }
            Closure* fn = native_function();
            if (fn && fn->tt == LUA_TFUNCTION)
            {
                setclvalue(L, L->top, fn);
                incr_top(L);
            }
            else if (trackedFuncRef != LUA_NOREF)
            {
                lua_getref(L, trackedFuncRef);
            }
            else
            {
                lua_pushnil(L);
            }
        }
        else if (strcmp(key, "Thread") == 0)
        {
            lua_State* thread = nativeThread;
            if (!thread || thread->tt != LUA_TTHREAD)
                thread = get_wait_thread(con->connection);

            if (thread && thread->tt == LUA_TTHREAD)
            {
                global_State* nativeGlobal = nullptr;
                global_State* currentGlobal = nullptr;
                signal_safe_read(&thread->global, &nativeGlobal, sizeof(nativeGlobal));
                signal_safe_read(&L->global, &currentGlobal, sizeof(currentGlobal));
                if (nativeGlobal == currentGlobal)
                {
                    setthvalue(L, L->top, thread);
                    incr_top(L);
                }
                else
                {
                    lua_pushnil(L);
                }
            }
            else if (trackedThreadRef != LUA_NOREF)
            {
                lua_getref(L, trackedThreadRef);
                if (!lua_isthread(L, -1))
                {
                    lua_pop(L, 1);
                    lua_pushnil(L);
                }
            }
            else
            {
                lua_pushnil(L);
            }
        }
        else
        {
            lua_pushnil(L);
        }

        return 1;
    }

    inline int connection_newindex(lua_State* L)
    {
        return 0;
    }

    inline int push_connection_mt(lua_State* L, uintptr_t signalPtr)
    {
        auto* conn = static_cast<connection_struct*>(lua_newuserdata(L, sizeof(connection_struct)));
        lua_ref(L, -1);
        lua_pop(L, 1);

        conn->connection = signalPtr;

        std::uintptr_t enabled_val = 0;
        signal_safe_read(reinterpret_cast<void*>(signalPtr + Offsets::connection::enabled), &enabled_val,
                         sizeof(enabled_val));
        conn->oldEnabled = enabled_val;
        conn->IsValid = true;
        conn->ForeignState = false;

        lua_newtable(L);
        lua_pushlightuserdata(L, conn);
        lua_setfield(L, -2, "Object");

        lua_getfield(L, LUA_REGISTRYINDEX, "connection_signal_object");
        lua_setmetatable(L, -2);

        return 1;
    }

    inline int push_connection_mt_safe(lua_State* L, uintptr_t signalPtr)
    {
        int (*const body)(lua_State*, uintptr_t) = push_connection_mt;
        __try
        {
            return body(L, signalPtr);
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            return 0;
        }
    }

    inline uintptr_t GetSignalIdentity(lua_State* L, int index)
    {
        const uintptr_t userdata = reinterpret_cast<uintptr_t>(lua_touserdata(L, index));
        uintptr_t dummy = 0;
        if (!userdata || !signal_safe_read(reinterpret_cast<void*>(userdata), &dummy, sizeof(dummy)))
            return 0;

        uintptr_t signal = 0;
        signal_safe_read(reinterpret_cast<void*>(userdata + 16), &signal, sizeof(signal));
        if (!signal)
            signal_safe_read(reinterpret_cast<void*>(userdata), &signal, sizeof(signal));
        return signal;
    }

    inline void PushTrackedConnections(lua_State* L, int signalIndex)
    {
        const uintptr_t identity = GetSignalIdentity(L, signalIndex);
        const uint64_t generation = globals::generation.load();
        lua_newtable(L);
        int outputIndex = 1;

        const auto found = TrackedConnectionsBySignal.find(identity);
        if (found == TrackedConnectionsBySignal.end())
            return;

        for (const TrackedConnection& connection : found->second)
        {
            if (connection.Generation != generation || connection.FunctionRef == LUA_NOREF)
                continue;
            if (connection.Internal && connection_is_disconnected(connection.Internal))
                continue;

            if (!push_connection_mt_safe(L, connection.Internal))
                continue;

            lua_pushnumber(L, connection.FunctionRef);
            lua_rawsetfield(L, -2, "_TFR");
            lua_pushnumber(L, connection.ThreadRef);
            lua_rawsetfield(L, -2, "_TTR");

            lua_rawseti(L, -2, outputIndex++);
        }
    }

    struct WalkResult
    {
        uintptr_t connections[256];
        int count;
    };

    inline WalkResult walk_connections_safe(uintptr_t sentinelBase)
    {
        WalkResult result = {};
        result.count = 0;
        uintptr_t regionBase = 0;
        uintptr_t regionEnd = 0;
        __try
        {
            uintptr_t cur = *reinterpret_cast<uintptr_t*>(sentinelBase + Offsets::connection::next);
            while (cur && cur != sentinelBase && result.count < 256)
            {
                if (cur < regionBase || cur + Offsets::connection::next + sizeof(uintptr_t) > regionEnd)
                {
                    MEMORY_BASIC_INFORMATION info{};
                    if (!VirtualQuery(reinterpret_cast<void*>(cur), &info, sizeof(info)) || info.State != MEM_COMMIT ||
                        (info.Protect & (PAGE_NOACCESS | PAGE_GUARD)))
                        break;
                    regionBase = reinterpret_cast<uintptr_t>(info.BaseAddress);
                    regionEnd = regionBase + info.RegionSize;
                    if (cur + Offsets::connection::next + sizeof(uintptr_t) > regionEnd)
                        break;
                }
                result.connections[result.count++] = cur;
                cur = *reinterpret_cast<uintptr_t*>(cur + Offsets::connection::next);
            }
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
        }
        return result;
    }

    inline uintptr_t resolve_signal_base(uintptr_t ud, int kind)
    {
        uintptr_t a = 0, b = 0;
        switch (kind)
        {
        case 0:
            signal_safe_read(reinterpret_cast<void*>(ud), &a, sizeof(a));
            return a;
        case 1:
            signal_safe_read(reinterpret_cast<void*>(ud + 0x10), &a, sizeof(a));
            return a;
        case 2:
            signal_safe_read(reinterpret_cast<void*>(ud + 0x18), &a, sizeof(a));
            return a;
        case 3:
            signal_safe_read(reinterpret_cast<void*>(ud + 0x08), &a, sizeof(a));
            return a;
        case 4:
            signal_safe_read(reinterpret_cast<void*>(ud + 0x10), &a, sizeof(a));
            if (a)
                signal_safe_read(reinterpret_cast<void*>(a), &b, sizeof(b));
            return b;
        case 5:
            signal_safe_read(reinterpret_cast<void*>(ud), &a, sizeof(a));
            if (a)
                signal_safe_read(reinterpret_cast<void*>(a + 0x08), &b, sizeof(b));
            return b;
        case 6:
            signal_safe_read(reinterpret_cast<void*>(ud), &a, sizeof(a));
            if (a)
                signal_safe_read(reinterpret_cast<void*>(a + 0x10), &b, sizeof(b));
            return b;
        case 7:
            signal_safe_read(reinterpret_cast<void*>(ud + 0x10), &a, sizeof(a));
            if (a)
                signal_safe_read(reinterpret_cast<void*>(a + 0x08), &b, sizeof(b));
            return b;
        case 8:
            signal_safe_read(reinterpret_cast<void*>(ud + 0x10), &a, sizeof(a));
            if (a)
                signal_safe_read(reinterpret_cast<void*>(a + 0x10), &b, sizeof(b));
            return b;
        }
        return 0;
    }

    inline WalkResult walk_connections_fast(uintptr_t head)
    {
        WalkResult result = {};
        result.count = 0;
        uintptr_t regionBase = 0;
        uintptr_t regionEnd = 0;
        __try
        {
            uintptr_t cur = head;
            while (cur && result.count < 256)
            {
                if (cur < regionBase || cur + Offsets::connection::next + sizeof(uintptr_t) > regionEnd)
                {
                    MEMORY_BASIC_INFORMATION mbi{};
                    if (!VirtualQuery(reinterpret_cast<void*>(cur), &mbi, sizeof(mbi)) || mbi.State != MEM_COMMIT ||
                        (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)))
                        break;
                    regionBase = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
                    regionEnd = regionBase + mbi.RegionSize;
                    if (cur + Offsets::connection::next + sizeof(uintptr_t) > regionEnd)
                        break;
                }
                result.connections[result.count++] = cur;
                cur = *reinterpret_cast<uintptr_t*>(cur + Offsets::connection::next);
            }
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
        }
        return result;
    }

    constexpr int kSignalBaseKinds = 9;
    constexpr int kMaxCalibrationAttempts = 4;

    struct HeadCandidate
    {
        int kind;
        uintptr_t offset;
    };

    inline int collect_head_candidates(uintptr_t ud, uintptr_t sentinelBase, HeadCandidate* out, int maxOut)
    {
        int count = 0;
        for (int kind = 0; kind < kSignalBaseKinds && count < maxOut; kind++)
        {
            const uintptr_t base = resolve_signal_base(ud, kind);
            if (!base)
                continue;
            for (uintptr_t off = 0; off < 0x200 && count < maxOut; off += sizeof(uintptr_t))
            {
                uintptr_t value = 0;
                if (!signal_safe_read(reinterpret_cast<void*>(base + off), &value, sizeof(value)))
                    break;
                if (value == sentinelBase)
                    out[count++] = {kind, off};
            }
        }
        return count;
    }

    inline void finalize_head_calibration(uintptr_t ud, const HeadCandidate* candidates, int candidateCount,
                                          uintptr_t prevHead, int walkedCount)
    {
        int verified = 0;
        int verifiedKind = -1;
        uintptr_t verifiedOffset = 0;
        for (int i = 0; i < candidateCount; i++)
        {
            const uintptr_t base = resolve_signal_base(ud, candidates[i].kind);
            if (!base)
                continue;
            uintptr_t slot = 0;
            if (!signal_safe_read(reinterpret_cast<void*>(base + candidates[i].offset), &slot, sizeof(slot)))
                continue;
            if (slot != prevHead)
                continue;
            if (walk_connections_fast(slot).count != walkedCount)
                continue;
            verified++;
            verifiedKind = candidates[i].kind;
            verifiedOffset = candidates[i].offset;
        }
        if (verified == 1)
        {
            g_signalHead.baseKind = verifiedKind;
            g_signalHead.offset = verifiedOffset;
            g_signalHead.valid = true;
        }
    }

    struct SehWalkOutput
    {
        WalkResult walked;
        bool ok;
    };

    __declspec(noinline) inline SehWalkOutput seh_walk_fast(lua_State* L)
    {
        SehWalkOutput out{};
        out.ok = false;
        __try
        {
            if (g_signalHead.valid)
            {
                const uintptr_t ud = reinterpret_cast<uintptr_t>(lua_touserdata(L, 1));
                const uintptr_t base = resolve_signal_base(ud, g_signalHead.baseKind);
                uintptr_t head = 0;
                if (base && signal_safe_read(reinterpret_cast<void*>(base + g_signalHead.offset), &head, sizeof(head)) &&
                    (!head || IsPtrValid(head)))
                {
                    out.walked = walk_connections_fast(head);
                    out.ok = true;
                }
            }
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            out.ok = false;
        }
        return out;
    }

    __declspec(noinline) inline SehWalkOutput seh_walk_safe(lua_State* L, uintptr_t sentinelUD)
    {
        SehWalkOutput out{};
        out.ok = false;
        __try
        {
            std::uintptr_t sentinelBase = 0;
            signal_safe_read(reinterpret_cast<const void*>(sentinelUD), &sentinelBase, sizeof(sentinelBase));
            if (sentinelBase && IsPtrValid(sentinelBase))
            {
                out.walked = walk_connections_safe(sentinelBase);
                out.ok = true;
            }
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            out.ok = false;
        }
        return out;
    }

    inline int getconnectionsV2(lua_State* L)
    {
        luaL_checktype(L, 1, LUA_TUSERDATA);
        const char* typeName = luaL_typename(L, 1);
        if (strcmp(typeName, "RBXScriptSignal") != 0)
            luaL_typeerror(L, 1, "RBXScriptSignal");

        g_slot_sweep_failed.clear();
        const uint64_t generation = globals::generation.load();

        SehWalkOutput walkResult = seh_walk_fast(L);
        if (!walkResult.ok)
        {
            lua_getfield(L, 1, "Connect");
            lua_pushvalue(L, 1);
            lua_pushcfunction(L, conn_noop, "getconn_stub");

            if (lua_pcall(L, 2, 1, 0) != 0)
            {
                lua_pop(L, 1);
                lua_newtable(L);
                return 1;
            }

            const auto sentinelUD = lua_touserdata(L, -1);
            if (!sentinelUD)
            {
                lua_pop(L, 1);
                PushTrackedConnections(L, 1);
                return 1;
            }

            SehWalkOutput safeResult = seh_walk_safe(L, reinterpret_cast<uintptr_t>(sentinelUD));
            if (!safeResult.ok)
            {
                lua_getfield(L, -1, "Disconnect");
                lua_insert(L, -2);
                lua_pcall(L, 1, 0, 0);
                PushTrackedConnections(L, 1);
                return 1;
            }
            walkResult = safeResult;

            const bool canCalibrate = !g_signalHead.valid && g_signalHead.attempts < kMaxCalibrationAttempts;
            uintptr_t prevHead = 0;
            HeadCandidate candidates[16]{};
            int candidateCount = 0;

            std::uintptr_t sentinelBase = 0;
            signal_safe_read(sentinelUD, &sentinelBase, sizeof(sentinelBase));

            if (canCalibrate && sentinelBase)
            {
                g_signalHead.attempts++;
                signal_safe_read(reinterpret_cast<void*>(sentinelBase + Offsets::connection::next), &prevHead,
                                 sizeof(prevHead));
                candidateCount = collect_head_candidates(reinterpret_cast<uintptr_t>(lua_touserdata(L, 1)),
                                                         sentinelBase, candidates, 16);
            }

            lua_getfield(L, -1, "Disconnect");
            lua_insert(L, -2);
            lua_pcall(L, 1, 0, 0);

            if (canCalibrate && candidateCount > 0)
            {
                finalize_head_calibration(reinterpret_cast<uintptr_t>(lua_touserdata(L, 1)), candidates, candidateCount,
                                          prevHead, walkResult.walked.count);
            }
        }

        lua_createtable(L, walkResult.walked.count, 0);
        int count = 1;

        for (int i = 0; i < walkResult.walked.count; i++)
        {
            const uintptr_t signal = walkResult.walked.connections[i];
            if (connection_once_state(signal))
                continue;
            if (connection_is_disconnected(signal))
                continue;

            bool pushed = false;
            const auto cached = g_connection_cache.find(signal);
            if (cached != g_connection_cache.end())
            {
                if (cached->second.generation == generation && cached->second.ref > 0)
                {
                    lua_getref(L, cached->second.ref);
                    if (lua_istable(L, -1))
                    {
                        pushed = true;
                    }
                    else
                    {
                        lua_pop(L, 1);
                        lua_unref(L, cached->second.ref);
                        g_connection_cache.erase(cached);
                    }
                }
                else
                {
                    g_connection_cache.erase(cached);
                }
            }

            if (!pushed)
            {
                if (!push_connection_mt_safe(L, signal))
                    continue;
                const int ref = lua_ref(L, -1);
                g_connection_cache[signal] = {ref, generation};
            }

            const auto tracked = TrackedConnectionsByConn.find(signal);
            if (tracked != TrackedConnectionsByConn.end() && tracked->second.Generation == generation)
            {
                lua_pushnumber(L, tracked->second.FunctionRef);
                lua_rawsetfield(L, -2, "_TFR");
                lua_pushnumber(L, tracked->second.ThreadRef);
                lua_rawsetfield(L, -2, "_TTR");
            }

            lua_rawseti(L, -2, count++);
        }

        if (count == 1)
        {
            lua_pop(L, 1);
            PushTrackedConnections(L, 1);
        }

        return 1;
    }

    inline int getconnections(lua_State* L)
    {
        luaL_checktype(L, 1, LUA_TUSERDATA);
        if (strcmp(luaL_typename(L, 1), "RBXScriptSignal") != 0)
            luaL_typeerror(L, 1, "RBXScriptSignal");

        g_slot_sweep_failed.clear();
        const uint64_t generation = globals::generation.load();

        lua_getfield(L, 1, "Connect");
        if (!lua_isfunction(L, -1))
        {
            lua_pop(L, 1);
            luaL_error(L, "Signal does not have 'Connect' method");
        }

        lua_pushvalue(L, 1);
        lua_pushcfunction(L, conn_noop, "getconnections_sentinel");
        if (lua_pcall(L, 2, 1, 0) != LUA_OK)
        {
            const char* err = lua_tostring(L, -1);
            luaL_error(L, "%s", err ? err : "Connect failed");
        }

        void* ud = lua_touserdata(L, -1);
        if (!ud)
        {
            lua_pop(L, 1);
            luaL_error(L, "Connect did not return a valid connection object");
        }

        uintptr_t sentinel = 0;
        if (lua_type(L, -1) == LUA_TLIGHTUSERDATA)
            sentinel = reinterpret_cast<uintptr_t>(ud);
        else
            signal_safe_read(ud, &sentinel, sizeof(sentinel));

        if (!sentinel)
        {
            lua_getfield(L, -1, "Disconnect");
            if (lua_isfunction(L, -1))
            {
                lua_pushvalue(L, -2);
                lua_pcall(L, 1, 0, 0);
            }
            else
            {
                lua_pop(L, 2);
            }
            lua_newtable(L);
            return 1;
        }

        const WalkResult walked = walk_connections_safe(sentinel);

        lua_getfield(L, -1, "Disconnect");
        if (lua_isfunction(L, -1))
        {
            lua_insert(L, -2);
            if (lua_pcall(L, 1, 0, 0) != LUA_OK)
                lua_pop(L, 1);
        }
        else
        {
            lua_pop(L, 2);
        }

        lua_createtable(L, walked.count, 0);
        int index = 1;
        for (int i = 0; i < walked.count; ++i)
        {
            const uintptr_t node = walked.connections[i];
            if (!node)
                continue;

            bool pushed = false;
            auto cached = g_connection_cache.find(node);
            if (cached != g_connection_cache.end())
            {
                if (cached->second.generation == generation && cached->second.ref > 0)
                {
                    lua_getref(L, cached->second.ref);
                    if (lua_istable(L, -1))
                    {
                        pushed = true;
                    }
                    else
                    {
                        lua_pop(L, 1);
                        lua_unref(L, cached->second.ref);
                        g_connection_cache.erase(cached);
                    }
                }
                else
                {
                    g_connection_cache.erase(cached);
                }
            }

            if (!pushed)
            {
                if (!push_connection_mt_safe(L, node))
                    continue;
                const int ref = lua_ref(L, -1);
                g_connection_cache[node] = {ref, generation};
            }

            lua_rawseti(L, -2, index++);
        }

        return 1;
    }

    inline int getconnection(lua_State* L)
    {
        luaL_checktype(L, 1, LUA_TUSERDATA);
        const int index = luaL_checkinteger(L, 2);
        if (index < 1)
        {
            lua_pushnil(L);
            return 1;
        }

        getconnectionsV2(L);
        lua_rawgeti(L, -1, index);
        lua_remove(L, -2);
        return 1;
    }

    struct CrossStateCopy
    {
        std::unordered_map<const void*, int> tableRefs;
        std::vector<int> refs;
    };

    inline bool copy_signal_value(lua_State* from, int index, lua_State* to, CrossStateCopy& copy, int depth = 0)
    {
        index = lua_absindex(from, index);

        switch (lua_type(from, index))
        {
        case LUA_TNIL:
            lua_pushnil(to);
            return true;
        case LUA_TBOOLEAN:
            lua_pushboolean(to, lua_toboolean(from, index));
            return true;
        case LUA_TNUMBER:
            lua_pushnumber(to, lua_tonumber(from, index));
            return true;
        case LUA_TINTEGER:
            lua_pushinteger(to, lua_tointeger(from, index));
            return true;
        case LUA_TVECTOR:
        {
            const float* value = lua_tovector(from, index);
#if LUA_VECTOR_SIZE == 4
            lua_pushvector(to, value[0], value[1], value[2], value[3]);
#else
            lua_pushvector(to, value[0], value[1], value[2]);
#endif
            return true;
        }
        case LUA_TSTRING:
        {
            size_t length = 0;
            const char* value = lua_tolstring(from, index, &length);
            lua_pushlstring(to, value, length);
            return true;
        }
        case LUA_TBUFFER:
        {
            size_t length = 0;
            const void* value = lua_tobuffer(from, index, &length);
            void* result = lua_newbuffer(to, length);
            if (length)
                memcpy(result, value, length);
            return true;
        }
        case LUA_TUSERDATA:
            if (strcmp(luaL_typename(from, index), "Instance") == 0)
            {
                Roblox::PushInstance(to, lua_touserdata(from, index));
                return !lua_isnil(to, -1);
            }
            lua_pushnil(to);
            return false;
        case LUA_TTABLE:
        {
            if (depth >= 32)
            {
                lua_pushnil(to);
                return false;
            }

            const void* identity = lua_topointer(from, index);
            const auto existing = copy.tableRefs.find(identity);
            if (existing != copy.tableRefs.end())
            {
                lua_getref(to, existing->second);
                return true;
            }

            lua_newtable(to);
            const int destination = lua_gettop(to);
            const int ref = lua_ref(to, destination);
            copy.tableRefs.emplace(identity, ref);
            copy.refs.push_back(ref);

            lua_pushnil(from);
            while (lua_next(from, index) != 0)
            {
                const int valueIndex = lua_gettop(from);
                const int keyIndex = valueIndex - 1;
                copy_signal_value(from, keyIndex, to, copy, depth + 1);
                copy_signal_value(from, valueIndex, to, copy, depth + 1);
                lua_settable(to, destination);
                lua_pop(from, 1);
            }
            return true;
        }
        default:
            lua_pushnil(to);
            return false;
        }
    }

    inline void release_cross_state_refs(lua_State* state, CrossStateCopy& copy)
    {
        for (const int ref : copy.refs)
            lua_unref(state, ref);
    }

    inline bool is_foreign_state(lua_State* source, lua_State* target)
    {
        if (!source || !target)
            return false;

        global_State* sourceGlobal = nullptr;
        global_State* targetGlobal = nullptr;
        return signal_safe_read(&source->global, &sourceGlobal, sizeof(sourceGlobal)) &&
               signal_safe_read(&target->global, &targetGlobal, sizeof(targetGlobal)) && sourceGlobal && targetGlobal &&
               sourceGlobal != targetGlobal;
    }

    inline bool fire_foreign_function(lua_State* source, lua_State* owner, Closure* function, int firstArg, int argCount)
    {
        if (!owner || !function || function->tt != LUA_TFUNCTION)
            return false;

        const int ownerTop = lua_gettop(owner);
        lua_State* callback = lua_newthread(owner);
        if (!callback)
            return false;

        setclvalue(callback, callback->top, function);
        incr_top(callback);

        CrossStateCopy copy;
        for (int i = 0; i < argCount; ++i)
            copy_signal_value(source, firstArg + i, callback, copy);

        const int status = lua_resume(callback, owner, argCount);
        if (status != LUA_OK && status != LUA_YIELD)
        {
            const char* err = lua_tostring(callback, -1);
            char msg[512];
            std::snprintf(msg, sizeof(msg), "Foreign signal callback error: %s", err ? err : "unknown error");
            Roblox::Print(type::error, msg);
        }

        release_cross_state_refs(callback, copy);
        lua_settop(owner, ownerTop);
        return status == LUA_OK || status == LUA_YIELD;
    }

    inline bool resume_foreign_wait(lua_State* source, lua_State* waiting, int firstArg, int argCount)
    {
        if (!waiting || lua_status(waiting) != LUA_YIELD)
            return false;

        CrossStateCopy copy;
        for (int i = 0; i < argCount; ++i)
            copy_signal_value(source, firstArg + i, waiting, copy);

        lua_State* parent = waiting->global ? waiting->global->mainthread : nullptr;
        const int status = lua_resume(waiting, parent, argCount);
        if (status != LUA_OK && status != LUA_YIELD)
        {
            const char* err = lua_tostring(waiting, -1);
            char msg[512];
            std::snprintf(msg, sizeof(msg), "Foreign signal wait error: %s", err ? err : "unknown error");
            Roblox::Print(type::error, msg);
        }

        release_cross_state_refs(waiting, copy);
        return status == LUA_OK || status == LUA_YIELD;
    }

    inline int firesignal(lua_State* L)
    {
        luaL_checktype(L, 1, LUA_TUSERDATA);
        if (strcmp(luaL_typename(L, 1), "RBXScriptSignal") != 0)
            luaL_typeerror(L, 1, "RBXScriptSignal");

        const int argCount = lua_gettop(L);

        getconnectionsV2(L);
        const int conns_idx = lua_gettop(L);

        if (!lua_istable(L, conns_idx))
        {
            lua_pop(L, 1);
            return 0;
        }

        lua_pushnil(L);
        while (lua_next(L, conns_idx))
        {
            auto* con = lua_istable(L, -1) ? get_con_from_table(L, -1) : nullptr;
            if (con && con->connection)
            {
                lua_State* waiting = get_wait_thread(con->connection);
                if (waiting && waiting != L && lua_status(waiting) == LUA_YIELD)
                {
                    set_enabled(con, 0);
                    con->IsValid = false;

                    bool resumed = false;
                    if (is_foreign_state(L, waiting))
                    {
                        resumed = resume_foreign_wait(L, waiting, 2, argCount - 1);
                    }
                    else
                    {
                        setthvalue(L, L->top, waiting);
                        incr_top(L);
                        spawn_signal_callback(L, -1, 2, argCount - 1);
                        lua_pop(L, 1);
                        resumed = true;
                    }

                    if (resumed)
                        g_fired_connections.insert(con->connection);

                    lua_pop(L, 1);
                    continue;
                }

                const uintptr_t weakRef = get_weak_object_ptr(con->connection);
                lua_State* owner = weakRef ? get_connection_thread(weakRef) : nullptr;
                Closure* function = weakRef ? get_connection_function(weakRef) : nullptr;

                if (owner && function && is_foreign_state(L, owner))
                {
                    if (fire_foreign_function(L, owner, function, 2, argCount - 1))
                        g_fired_connections.insert(con->connection);

                    lua_pop(L, 1);
                    continue;
                }
            }

            lua_getfield(L, -1, "Function");
            const bool hasFunction = !lua_isnil(L, -1) && lua_isfunction(L, -1);
            lua_pop(L, 1);

            if (hasFunction)
            {
                lua_getfield(L, -1, "Fire");
                if (lua_isfunction(L, -1))
                {
                    lua_pushvalue(L, -2);
                    for (int i = 2; i <= argCount; i++)
                        lua_pushvalue(L, i);
                    lua_pcall(L, argCount, 0, 0);
                }
                else
                {
                    lua_pop(L, 1);
                }
            }
            else
            {
                lua_getfield(L, -1, "Thread");
                if (lua_isthread(L, -1))
                {
                    lua_State* co = lua_tothread(L, -1);
                    if (co && co != L && lua_status(co) == LUA_YIELD)
                    {
                        for (int i = 2; i <= argCount; i++)
                        {
                            lua_pushvalue(L, i);
                            lua_xmove(L, co, 1);
                        }
                        lua_resume(co, L, argCount - 1);
                    }
                }
                lua_pop(L, 1);
            }
            lua_pop(L, 1);
        }

        lua_pop(L, 1);
        return 0;
    }

    inline bool read_engine_string(uintptr_t stringObject, char* out, size_t outSize)
    {
        if (!stringObject || !IsPointerValid(stringObject, 0x20))
            return false;

        size_t length = 0;
        size_t capacity = 0;
        if (!signal_safe_read(reinterpret_cast<void*>(stringObject + 0x10), &length, sizeof(length)) ||
            !signal_safe_read(reinterpret_cast<void*>(stringObject + 0x18), &capacity, sizeof(capacity)))
            return false;

        if (length == 0 || length >= outSize || capacity < length)
            return false;

        uintptr_t data = stringObject;
        if (capacity >= 16)
        {
            if (!signal_safe_read(reinterpret_cast<void*>(stringObject), &data, sizeof(data)) || !data ||
                !IsPointerValid(data, length))
                return false;
        }

        if (!signal_safe_read(reinterpret_cast<void*>(data), out, length))
            return false;
        out[length] = '\0';
        return out[0] != '\0';
    }

    inline bool read_instance_class_name(uintptr_t instance, char* out, size_t outSize)
    {
        uintptr_t classDescriptor = 0;
        if (!signal_safe_read(reinterpret_cast<void*>(instance + Offsets::Instance::ClassDescriptor), &classDescriptor,
                              sizeof(classDescriptor)) ||
            !classDescriptor || !IsPointerValid(classDescriptor))
            return false;

        uintptr_t nameString = 0;
        signal_safe_read(reinterpret_cast<void*>(classDescriptor + Offsets::Instance::ClassName), &nameString,
                         sizeof(nameString));

        return read_engine_string(nameString, out, outSize) ||
               read_engine_string(classDescriptor + Offsets::Instance::ClassName, out, outSize);
    }

    inline bool IsReplicableClass(const char* className)
    {
        if (!className)
            return false;

        static const char* kClasses[] = {"RemoteEvent",
                                         "UnreliableRemoteEvent",
                                         "RemoteFunction",
                                         "UnvalidatedRemoteEvent",
                                         "Tool",
                                         "ClickDetector",
                                         "ProximityPrompt",
                                         "Player",
                                         "Humanoid",
                                         "Frame",
                                         "TextButton",
                                         "ImageButton",
                                         "TextBox",
                                         "ScrollingFrame",
                                         "ArcHandles",
                                         "Handles",
                                         nullptr};

        for (int i = 0; kClasses[i]; ++i)
        {
            if (strcmp(className, kClasses[i]) == 0)
                return true;
        }
        return false;
    }

    inline int cansignalreplicate(lua_State* L)
    {
        if (!lua_isuserdata(L, 1) || strcmp(luaL_typename(L, 1), "RBXScriptSignal") != 0)
        {
            lua_pushboolean(L, false);
            return 1;
        }

        __try
        {
            const uintptr_t userdata = reinterpret_cast<uintptr_t>(lua_touserdata(L, 1));
            uintptr_t eventInstance = 0;
            if (!signal_safe_read(reinterpret_cast<void*>(userdata), &eventInstance, sizeof(eventInstance)) ||
                !eventInstance || !IsPointerValid(eventInstance))
            {
                lua_pushboolean(L, false);
                return 1;
            }

            uintptr_t owningInstance = 0;
            if (!signal_safe_read(reinterpret_cast<void*>(eventInstance + Offsets::RemoteEvent::OwningInstance),
                                  &owningInstance, sizeof(owningInstance)) ||
                !owningInstance || !IsPointerValid(owningInstance))
            {
                lua_pushboolean(L, false);
                return 1;
            }

            char className[128] = {};
            if (!read_instance_class_name(owningInstance, className, sizeof(className)))
            {
                lua_pushboolean(L, false);
                return 1;
            }

            lua_pushboolean(L, IsReplicableClass(className) ? 1 : 0);
            return 1;
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            lua_pushboolean(L, false);
            return 1;
        }
    }

    inline int replicatesignal(lua_State* luaState)
    {
        luaL_checktype(luaState, 1, LUA_TUSERDATA);
        if (strcmp(luaL_typename(luaState, 1), "RBXScriptSignal") != 0)
            luaL_typeerror(luaState, 1, "RBXScriptSignal");

        {
            const uintptr_t probeEvent = *static_cast<uintptr_t*>(lua_touserdata(luaState, 1));
            uintptr_t probeOwner = 0;
            char probeClass[128] = {};
            if (!probeEvent || !IsPointerValid(probeEvent) ||
                !signal_safe_read(reinterpret_cast<void*>(probeEvent + Offsets::RemoteEvent::OwningInstance),
                                  &probeOwner, sizeof(probeOwner)) ||
                !probeOwner || !IsPointerValid(probeOwner) ||
                !read_instance_class_name(probeOwner, probeClass, sizeof(probeClass)))
                luaL_error(luaState, "signal cannot be replicated");

            if (!IsReplicableClass(probeClass))
                luaL_error(luaState, "signal cannot be replicated");
        }

        const uintptr_t eventInstance = *static_cast<uintptr_t*>(lua_touserdata(luaState, 1));
        const uintptr_t descriptor = *reinterpret_cast<uintptr_t*>(eventInstance);
        const uintptr_t signature =
            *reinterpret_cast<uintptr_t*>(descriptor + Offsets::RemoteEvent::SignatureFromDescriptor);
        uintptr_t signatureEnd = 0;
        signal_safe_read(
            reinterpret_cast<void*>(descriptor + Offsets::RemoteEvent::SignatureFromDescriptor + 0x8),
            &signatureEnd, sizeof(signatureEnd));

        std::vector<const RBX::rbx_type_t*> parameterTypes;
        if (signature && signatureEnd > signature)
        {
            for (uintptr_t current = signature + Offsets::RemoteEvent::SignatureTypesStart;
                 current < signatureEnd && parameterTypes.size() < 64;
                 current += Offsets::RemoteEvent::SignatureTypeStride)
            {
                if (!IsPointerValid(reinterpret_cast<const void*>(current)))
                    break;

                const uintptr_t typePtr = *reinterpret_cast<uintptr_t*>(current);
                if (!typePtr || !IsPointerValid(reinterpret_cast<const void*>(typePtr)))
                    break;

                parameterTypes.push_back(reinterpret_cast<const RBX::rbx_type_t*>(typePtr));
            }
        }

        const int providedArgs = lua_gettop(luaState) - 1;
        if (providedArgs < static_cast<int>(parameterTypes.size()))
            luaL_error(luaState, "missing argument #%d to 'replicatesignal'", providedArgs + 1);

        if (lua_gettop(luaState) > static_cast<int>(parameterTypes.size() + 1))
            lua_settop(luaState, static_cast<int>(parameterTypes.size() + 1));

        std::vector<RBX::variant_t> argumentValues;
        argumentValues.reserve(parameterTypes.size());

        int currentArg = 2;
        for (const auto* engineType : parameterTypes)
        {
            RBX::variant_t value{};
            Roblox::CastArgs(luaState, currentArg, &value, true, 0);

            if (!value._type || value._type->TypeID != engineType->TypeID)
            {
                switch (engineType->TypeID)
                {
                case 2:
                    if (!lua_isnumber(luaState, currentArg))
                        luaL_typeerror(luaState, currentArg, "number");
                    value._type = engineType;
                    *reinterpret_cast<int32_t*>(const_cast<char*>(value.value.data)) =
                        static_cast<int32_t>(lua_tonumber(luaState, currentArg));
                    break;
                case 3:
                    if (!lua_isnumber(luaState, currentArg))
                        luaL_typeerror(luaState, currentArg, "number");
                    value._type = engineType;
                    *reinterpret_cast<int64_t*>(const_cast<char*>(value.value.data)) =
                        std::llround(lua_tonumber(luaState, currentArg));
                    break;
                case 4:
                    if (!lua_isnumber(luaState, currentArg))
                        luaL_typeerror(luaState, currentArg, "number");
                    value._type = engineType;
                    *reinterpret_cast<float*>(const_cast<char*>(value.value.data)) =
                        static_cast<float>(lua_tonumber(luaState, currentArg));
                    break;
                default:
                    luaL_argerror(luaState, currentArg, "invalid argument type");
                    break;
                }
            }

            argumentValues.push_back(value);
            ++currentArg;
        }

        RBX::remoteevent_invocation_targetoptions_t options{};
        options.target = nullptr;
        options.isExcludeTarget = RBX::event_target_inclusion::only_target;

        const uintptr_t owningInstance = *reinterpret_cast<uintptr_t*>(eventInstance + Offsets::RemoteEvent::OwningInstance);
        const uintptr_t owningVTable = *reinterpret_cast<uintptr_t*>(owningInstance);

        const auto raiseEventInvocation =
            *reinterpret_cast<void (**)(uintptr_t*, uintptr_t*, std::vector<RBX::variant_t>*,
                                        RBX::remoteevent_invocation_targetoptions_t*)>(owningVTable + 0x18);

        raiseEventInvocation(reinterpret_cast<uintptr_t*>(owningInstance), reinterpret_cast<uintptr_t*>(descriptor),
                             &argumentValues, &options);
        return 0;
    }

    inline void ResetLibraryState()
    {
        TrackedConnectionsBySignal.clear();
        TrackedConnectionsByConn.clear();
        g_connection_cache.clear();
        g_fired_connections.clear();
        g_disabled_slot_funcs.clear();
        g_disconnected_connections.clear();
        g_slot_function_ref_cache.clear();
        g_slot_sweep_failed.clear();
        g_signalHead = {};
    }

    inline void Load(lua_State* L)
    {
        if (!L)
            return;

        luaL_newmetatable(L, "connection_signal_object");
        lua_pushcfunction(L, connection_index, "connection_index");
        lua_setfield(L, -2, "__index");
        lua_pushcfunction(L, connection_newindex, "connection_newindex");
        lua_setfield(L, -2, "__newindex");
        lua_pushstring(L, "Connection");
        lua_setfield(L, -2, "__type");
        lua_pop(L, 1);

        globals::RegisterGlobal(L, envobfuscate("getconnections").decrypt().c_str(), getconnectionsV2);
        globals::RegisterGlobal(L, envobfuscate("get_signal_cons").decrypt().c_str(), getconnections);
        globals::RegisterGlobal(L, envobfuscate("getconnection").decrypt().c_str(), getconnection);
        globals::RegisterGlobal(L, envobfuscate("firesignal").decrypt().c_str(), firesignal);
        globals::RegisterGlobal(L, envobfuscate("replicatesignal").decrypt().c_str(), replicatesignal);
        globals::RegisterGlobal(L, envobfuscate("cansignalreplicate").decrypt().c_str(), cansignalreplicate);
    }
}
