#pragma once

#include <include.hpp>
#include <TlHelp32.h>

namespace Input {
    auto get_proc_id(const wchar_t* name) -> int {
        PROCESSENTRY32W entry;  // Note the W suffix for wide
        entry.dwSize = sizeof(PROCESSENTRY32W);

        HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, NULL);

        if (Process32FirstW(snapshot, &entry) == TRUE)  // Wide version
        {
            do
            {
                if (_wcsicmp(entry.szExeFile, name) == 0)
                {
                    CloseHandle(snapshot);
                    return entry.th32ProcessID;
                }
            } while (Process32NextW(snapshot, &entry) == TRUE);
        }

        CloseHandle(snapshot);
        return 0;
    }

    __forceinline auto roblox_active() -> bool {
        const std::wstring processName = std::wstring(std::string(obfuscate("RobloxPlayerBeta.exe").decrypt().view()).begin(), std::string(obfuscate("RobloxPlayerBeta.exe").decrypt().view()).end());
        int proc_id = get_proc_id(processName.c_str());
        HWND foreground = GetForegroundWindow();

        DWORD fproc_id;
        GetWindowThreadProcessId(foreground, &fproc_id);

        return (fproc_id == proc_id);
    }

    int isrbxactive(lua_State* L)
    {
        HWND window;
        window = FindWindowA(NULL, obfuscate("Roblox").decrypt().c_str());
        lua_pushboolean(L, GetForegroundWindow() == window);
        return 1;
    }

    __forceinline auto keypress(lua_State* L) -> int
    {
        luaL_checktype(L, 1, LUA_TNUMBER);
        UINT key = lua_tointeger(L, 1);

        if (roblox_active())
            keybd_event(0, (BYTE)MapVirtualKeyA(key, MAPVK_VK_TO_VSC), KEYEVENTF_SCANCODE, 0);

        return 0;
    }

    std::int32_t keytap(lua_State* L)
    {
        luaL_checktype(L, 1, LUA_TNUMBER);
        UINT key = lua_tointeger(L, 1);

        if (!roblox_active())
            return 0;

        keybd_event(0, MapVirtualKeyA(key, MAPVK_VK_TO_VSC), KEYEVENTF_SCANCODE, 0);
        keybd_event(0, MapVirtualKeyA(key, MAPVK_VK_TO_VSC), KEYEVENTF_SCANCODE | KEYEVENTF_KEYUP, 0);

        return 0;
    };

    __forceinline auto keyrelease(lua_State* L) -> int
    {
        luaL_checktype(L, 1, LUA_TNUMBER);
        UINT key = lua_tointeger(L, 1);

        if (roblox_active())
            keybd_event(0, (BYTE)MapVirtualKeyA(key, MAPVK_VK_TO_VSC), KEYEVENTF_SCANCODE | KEYEVENTF_KEYUP, 0);

        return 0;
    }

    __forceinline auto mouse1click(lua_State* L) -> int
    {
        if (roblox_active())
            mouse_event(MOUSEEVENTF_LEFTDOWN | MOUSEEVENTF_LEFTUP, 0, 0, 0, 0);

        return 0;
    }

    __forceinline auto mouse1press(lua_State* L) -> int
    {
        if (roblox_active())
            mouse_event(MOUSEEVENTF_LEFTDOWN, 0, 0, 0, 0);

        return 0;
    }

    __forceinline auto mouse1release(lua_State* L) -> int
    {
        if (roblox_active())
            mouse_event(MOUSEEVENTF_LEFTUP, 0, 0, 0, 0);

        return 0;
    }

    __forceinline auto mouse2click(lua_State* L) -> int
    {
        if (roblox_active())
            mouse_event(MOUSEEVENTF_RIGHTDOWN | MOUSEEVENTF_RIGHTUP, 0, 0, 0, 0);

        return 0;
    }

    __forceinline auto mouse2press(lua_State* L)
    {
        if (roblox_active())
            mouse_event(MOUSEEVENTF_RIGHTDOWN, 0, 0, 0, 0);

        return 0;
    }

    __forceinline auto mouse2release(lua_State* L) -> int
    {
        if (roblox_active())
            mouse_event(MOUSEEVENTF_RIGHTUP, 0, 0, 0, 0);

        return 0;
    }

    __forceinline auto mousemoveabs(lua_State* L) -> int
    {
        luaL_checktype(L, 1, LUA_TNUMBER);
        luaL_checktype(L, 2, LUA_TNUMBER);

        int x = lua_tointeger(L, 1);
        int y = lua_tointeger(L, 2);

        if (!roblox_active())
            return 0;

        int width = GetSystemMetrics(SM_CXSCREEN) - 1;
        int height = GetSystemMetrics(SM_CYSCREEN) - 1;

        RECT CRect;
        GetClientRect(GetForegroundWindow(), &CRect);

        POINT Point{ CRect.left, CRect.top };
        ClientToScreen(GetForegroundWindow(), &Point);

        x = (x + Point.x) * (65535 / width);
        y = (y + Point.y) * (65535 / height);

        mouse_event(MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_MOVE, x, y, 0, 0);
        return 0;
    }

    __forceinline auto mousemoverel(lua_State* L) -> int
    {
        luaL_checktype(L, 1, LUA_TNUMBER);
        luaL_checktype(L, 2, LUA_TNUMBER);

        int x = lua_tointeger(L, 1);
        int y = lua_tointeger(L, 2);

        if (roblox_active())
            mouse_event(MOUSEEVENTF_MOVE, x, y, 0, 0);

        return 0;
    }

    __forceinline auto mousescroll(lua_State* L) -> int
    {
        luaL_checktype(L, 1, LUA_TNUMBER);

        int amt = lua_tointeger(L, 1);

        if (roblox_active())
            mouse_event(MOUSEEVENTF_WHEEL, 0, 0, amt, 0);

        return 0;
    }

    void Load(lua_State* L)
    {
        globals::RegisterGlobal(L, envobfuscate("isrbxactive").decrypt().c_str(), isrbxactive);
        globals::RegisterGlobal(L, envobfuscate("isgameactive").decrypt().c_str(), isrbxactive);
        globals::RegisterGlobal(L, envobfuscate("iswindowactive").decrypt().c_str(), isrbxactive);

        globals::RegisterGlobal(L, envobfuscate("keypress").decrypt().c_str(), keypress);
        globals::RegisterGlobal(L, envobfuscate("keytap").decrypt().c_str(), keytap);
        globals::RegisterGlobal(L, envobfuscate("keyclick").decrypt().c_str(), keytap);
        globals::RegisterGlobal(L, envobfuscate("keyrelease").decrypt().c_str(), keyrelease);

        globals::RegisterGlobal(L, envobfuscate("mouse1click").decrypt().c_str(), mouse1click);
        globals::RegisterGlobal(L, envobfuscate("mouse1press").decrypt().c_str(), mouse1press);
        globals::RegisterGlobal(L, envobfuscate("mouse1release").decrypt().c_str(), mouse1release);

        globals::RegisterGlobal(L, envobfuscate("mouse2click").decrypt().c_str(), mouse2click);
        globals::RegisterGlobal(L, envobfuscate("mouse2press").decrypt().c_str(), mouse2press);
        globals::RegisterGlobal(L, envobfuscate("mouse2release").decrypt().c_str(), mouse2release);

        globals::RegisterGlobal(L, envobfuscate("mousemoveabs").decrypt().c_str(), mousemoveabs);
        globals::RegisterGlobal(L, envobfuscate("mousemoverel").decrypt().c_str(), mousemoverel);
        globals::RegisterGlobal(L, envobfuscate("mousescroll").decrypt().c_str(), mousescroll);
    }
}