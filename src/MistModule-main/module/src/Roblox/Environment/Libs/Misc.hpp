#pragma once
#include <include.hpp>
#include <src/Dependencies/lz4/lz4.h>

namespace Misc
{
    inline int getgenv(lua_State* luaState)
    {
        if (globals::thread == luaState)
        {
            lua_pushvalue(luaState, LUA_GLOBALSINDEX);
            return 1;
        }

        lua_rawcheckstack(luaState, 1);
        luaC_threadbarrier(luaState);
        luaC_threadbarrier(globals::thread);
        lua_pushvalue(globals::thread, LUA_GLOBALSINDEX);
        lua_xmove(globals::thread, luaState, 1);

        return 1;
    }

    inline int identifyexecutor(lua_State* luaState)
    {
        lua_pushstring(luaState, obfuscate("AngolaExec").decrypt().c_str());
        lua_pushstring(luaState, obfuscate("1.0.0").decrypt().c_str());
        return 2;
    }

    inline int getexecutorname(lua_State* luaState)
    {
        lua_pushstring(luaState, obfuscate("AngolaExec").decrypt().c_str());
        return 1;
    }

    inline int GetObjects(lua_State* luaState)
    {
        luaL_checktype(luaState, 1, LUA_TUSERDATA);
        luaL_checktype(luaState, 2, LUA_TSTRING);

        lua_getglobal(luaState, envobfuscate("game").decrypt().c_str());
        lua_getfield(luaState, -1, envobfuscate("GetService").decrypt().c_str());
        if (!lua_isfunction(luaState, -1))
        {
            lua_pop(luaState, 2);
            luaL_error(luaState, obfuscate("game:GetService is unavailable").decrypt().c_str());
            return 0;
        }
        lua_pushvalue(luaState, -2);
        lua_pushstring(luaState, obfuscate("InsertService").decrypt().c_str());
        if (lua_pcall(luaState, 2, 1, 0) != LUA_OK)
        {
            const char* err = lua_tostring(luaState, -1);
            char message[512];
            strncpy_s(message, err ? err : obfuscate("failed to get InsertService").decrypt().c_str(), _TRUNCATE);
            luaL_error(luaState, obfuscate("%s").decrypt().c_str(), message);
            return 0;
        }
        lua_remove(luaState, -2);

        lua_getfield(luaState, -1, envobfuscate("LoadLocalAsset").decrypt().c_str());
        if (!lua_isfunction(luaState, -1))
        {
            lua_pop(luaState, 2);
            luaL_error(luaState, obfuscate("InsertService:LoadLocalAsset is unavailable").decrypt().c_str());
            return 0;
        }

        lua_pushvalue(luaState, -2);
        lua_pushvalue(luaState, 2);
        if (lua_pcall(luaState, 2, 1, 0) != LUA_OK)
        {
            const char* err = lua_tostring(luaState, -1);
            char message[512];
            strncpy_s(message, err ? err : obfuscate("LoadLocalAsset failed").decrypt().c_str(), _TRUNCATE);
            luaL_error(luaState, obfuscate("%s").decrypt().c_str(), message);
            return 0;
        }

        if (lua_type(luaState, -1) == LUA_TSTRING)
            luaL_error(luaState, lua_tostring(luaState, -1));

        lua_createtable(luaState, 1, 0);
        lua_pushvalue(luaState, -2);
        lua_rawseti(luaState, -2, 1);

        lua_remove(luaState, -3);
        lua_remove(luaState, -2);

        return 1;
    }

    int lz4compress(lua_State* L)
    {
        luaL_checktype(L, 1, LUA_TSTRING);

        size_t len = 0;
        const char* raw = lua_tolstring(L, 1, &len);
        std::string lz4Compressed;

        lz4Compressed.resize(LZ4_compressBound(static_cast<int>(len)));

        int compressedSize = LZ4_compress_default(raw, lz4Compressed.data(), static_cast<int>(len), static_cast<int>(lz4Compressed.size()));

        if (compressedSize <= 0) {
            lua_pushnil(L);
            return 1;
        }

        lz4Compressed.resize(compressedSize);
        lua_pushlstring(L, lz4Compressed.data(), lz4Compressed.size());

        return 1;
    }

    int lz4decompress(lua_State* L)
    {
        luaL_checktype(L, 1, LUA_TSTRING);

        size_t len = 0;
        const char* raw = lua_tolstring(L, 1, &len);
        if (len == 0) {
            lua_pushlstring(L, "", 0);
            return 1;
        }
        std::string lz4Descompressed;

        lz4Descompressed.resize(len * 255);

        int decompressedSize = LZ4_decompress_safe(raw, lz4Descompressed.data(), static_cast<int>(len), static_cast<int>(lz4Descompressed.size()));

        if (decompressedSize <= 0) {
            lua_pushnil(L);
            return 1;
        }

        lz4Descompressed.resize(decompressedSize);
        lua_pushlstring(L, lz4Descompressed.data(), lz4Descompressed.size());

        return 1;
    }

    int setclipboard(lua_State* L)
    {
        luaL_checktype(L, 1, LUA_TSTRING);

        size_t len = 0;
        const char* raw = lua_tolstring(L, 1, &len);
        if (!raw) {
            return 0;
        }

        if (!OpenClipboard(nullptr)) {
            return 0;
        }

        EmptyClipboard();

        const int wideLen = len > 0
            ? MultiByteToWideChar(CP_UTF8, 0, raw, static_cast<int>(len), nullptr, 0)
            : 0;

        if (wideLen > 0 || len == 0) {
            const SIZE_T bytes = static_cast<SIZE_T>(wideLen + 1) * sizeof(wchar_t);
            const HGLOBAL global_alloc = GlobalAlloc(GMEM_MOVEABLE, bytes);
            if (global_alloc == nullptr) {
                CloseClipboard();
                return 0;
            }

            auto* global_lock = static_cast<wchar_t*>(GlobalLock(global_alloc));
            if (global_lock == nullptr) {
                CloseClipboard();
                GlobalFree(global_alloc);
                return 0;
            }

            if (wideLen > 0) {
                MultiByteToWideChar(CP_UTF8, 0, raw, static_cast<int>(len), global_lock, wideLen);
            }
            global_lock[wideLen] = L'\0';

            GlobalUnlock(global_alloc);
            if (SetClipboardData(CF_UNICODETEXT, global_alloc) == nullptr) {
                GlobalFree(global_alloc);
            }
            CloseClipboard();
            return 0;
        }

        const HGLOBAL global_alloc = GlobalAlloc(GMEM_MOVEABLE, len + 1);
        if (global_alloc == nullptr) {
            CloseClipboard();
            return 0;
        }

        const auto global_lock = GlobalLock(global_alloc);
        if (global_lock == nullptr) {
            CloseClipboard();
            GlobalFree(global_alloc);
            return 0;
        }

        memcpy(global_lock, raw, len);
        static_cast<char*>(global_lock)[len] = '\0';

        GlobalUnlock(global_alloc);
        if (SetClipboardData(CF_TEXT, global_alloc) == nullptr) {
            GlobalFree(global_alloc);
        }

        CloseClipboard();
        return 0;
    }

    int queue_on_teleport(lua_State* L)
    {
        if (!lua_isstring(L, 1)) {
            luaL_argerror(L, 1, obfuscate("expected an string").decrypt().c_str());
            return 1;
        }

        size_t len;
        const char* script = luaL_checklstring(L, 1, &len);
        if (!script) {
            luaL_argerror(L, 1, obfuscate("invalid script string").decrypt().c_str());
            return 1;
        }

        std::string scriptStr(script, len);

        globals::TeleportScriptsQueue.push(scriptStr);

        return 0;
    }

    int clear_teleport_queue(lua_State* L)
    {
        globals::TeleportScriptsQueue.pop();

        return 0;
    }

    int setfpscap(lua_State* L)
    {
        luaL_checktype(L, 1, LUA_TNUMBER);

        float fps = lua_tonumber(L, 1);

        if (fps <= 0) {
            fps = 9999;
        }

        TaskScheduler::SetFpsCap(fps);

        return 0;
    }

    int getfpscap(lua_State* L)
    {
        float fpscap = TaskScheduler::GetFpsCap();

        lua_pushnumber(L, fpscap);
        return 1;
    }

    int messagebox(lua_State* L)
    {
        const auto Text = luaL_checkstring(L, 1);
        const auto Caption = luaL_checkstring(L, 2);
        const auto Type = luaL_checkinteger(L, 3);

        const int MessageBoxReturn = MessageBoxA(nullptr, Text, Caption, Type);

        lua_pushinteger(L, MessageBoxReturn);
        return 1;
    }

    inline void Load(lua_State* luaState)
    {
        globals::RegisterGlobal(luaState, envobfuscate("getgenv").decrypt().c_str(), getgenv);
        globals::RegisterGlobal(luaState, envobfuscate("identifyexecutor").decrypt().c_str(), identifyexecutor);
        globals::RegisterGlobal(luaState, envobfuscate("getexecutorname").decrypt().c_str(), getexecutorname);

        globals::RegisterGlobal(luaState, envobfuscate("lz4compress").decrypt().c_str(), lz4compress);
        globals::RegisterGlobal(luaState, envobfuscate("lz4decompress").decrypt().c_str(), lz4decompress);

        lua_getglobal(luaState, envobfuscate("crypt").decrypt().c_str());

        if (lua_istable(luaState, -1)) {
            globals::RegisterField(luaState, envobfuscate("lz4compress").decrypt().c_str(), lz4compress);
            globals::RegisterField(luaState, envobfuscate("lz4decompress").decrypt().c_str(), lz4decompress);
        }
        lua_pop(luaState, 1);

        globals::RegisterGlobal(luaState, envobfuscate("setclipboard").decrypt().c_str(), setclipboard);
        globals::RegisterGlobal(luaState, envobfuscate("toclipboard").decrypt().c_str(), setclipboard);
        globals::RegisterGlobal(luaState, envobfuscate("setrbxclipboard").decrypt().c_str(), setclipboard);

        globals::RegisterGlobal(luaState, envobfuscate("setfps").decrypt().c_str(), setfpscap);
        globals::RegisterGlobal(luaState, envobfuscate("set_fps").decrypt().c_str(), setfpscap);
        globals::RegisterGlobal(luaState, envobfuscate("setfpscap").decrypt().c_str(), setfpscap);
        globals::RegisterGlobal(luaState, envobfuscate("set_fps_cap").decrypt().c_str(), setfpscap);

        globals::RegisterGlobal(luaState, envobfuscate("getfps").decrypt().c_str(), getfpscap);
        globals::RegisterGlobal(luaState, envobfuscate("get_fps").decrypt().c_str(), getfpscap);
        globals::RegisterGlobal(luaState, envobfuscate("getfpscap").decrypt().c_str(), getfpscap);
        globals::RegisterGlobal(luaState, envobfuscate("get_fps_cap").decrypt().c_str(), getfpscap);

        globals::RegisterGlobal(luaState, envobfuscate("messagebox").decrypt().c_str(), messagebox);

        globals::RegisterGlobal(luaState, envobfuscate("queue_on_teleport").decrypt().c_str(), queue_on_teleport);
        globals::RegisterGlobal(luaState, envobfuscate("queueonteleport").decrypt().c_str(), queue_on_teleport);

        globals::RegisterGlobal(luaState, envobfuscate("clear_teleport_queue").decrypt().c_str(), clear_teleport_queue);
        globals::RegisterGlobal(luaState, envobfuscate("clearteleportqueue").decrypt().c_str(), clear_teleport_queue);
        globals::RegisterGlobal(luaState, envobfuscate("clear_queue_on_teleport").decrypt().c_str(), clear_teleport_queue);
        globals::RegisterGlobal(luaState, envobfuscate("clearqueueonteleport").decrypt().c_str(), clear_teleport_queue);
    }
}