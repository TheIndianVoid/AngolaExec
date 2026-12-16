#pragma once

#include <include.hpp>

namespace FileSystem {

    static std::filesystem::path ResolveWorkspacePath(lua_State* L, int idx = 1)
    {
        const char* rel = luaL_checkstring(L, idx);
        std::filesystem::path relPath(rel);

        if (relPath.is_absolute())
            luaL_error(L, obfuscate("absolute paths are not allowed").decrypt().c_str());

        auto combined = (globals::WorkspacePath / relPath).lexically_normal();

        auto it = globals::WorkspacePath.begin();
        auto jt = combined.begin();
        for (; it != globals::WorkspacePath.end(); ++it, ++jt)
            if (jt == combined.end() || *it != *jt)
                luaL_error(L, obfuscate("directory escape").decrypt().c_str());

        return combined;
    }

    static const std::unordered_set<std::string_view> blacklist = {
        ".exe",".dll",".bat",".cmd",".vbs",".ps1",".msi",".scr",
        ".com",".pif",".sh",".cpl",".msc",".js",".jse",".wsf",
        ".wsh",".hta",".scf",".lnk",".zip",".rar",".7z",".cab",
        ".iso",".img",".xml",".msp",".reg",".py",".pyc",".pyw",
        ".rb",".pl",".php",".jar",".sys",".drv",".ocx",".psd1",
        ".vbe",".inf",".url"
    };

    static bool IsAllowedExtension(const std::filesystem::path& p)
    {
        auto ext = p.extension().string();
        if (ext.empty())
            return true;

        for (auto& c : ext) c = static_cast<char>(::tolower(c));
        return !blacklist.contains(ext);
    }

    static void PushFileContents(lua_State* L, const std::filesystem::path& p)
    {
        HANDLE hFile = CreateFileW(
            p.c_str(),
            GENERIC_READ,
            FILE_SHARE_READ,
            nullptr,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN,
            nullptr
        );

        if (hFile == INVALID_HANDLE_VALUE)
            luaL_error(L, obfuscate("file could not be opened").decrypt().c_str());

        LARGE_INTEGER size{};
        if (!GetFileSizeEx(hFile, &size) || size.QuadPart == 0)
        {
            CloseHandle(hFile);
            lua_pushlstring(L, "", 0);
            return;
        }

        HANDLE hMap = CreateFileMappingW(hFile, nullptr, PAGE_READONLY, 0, 0, nullptr);
        CloseHandle(hFile);

        if (!hMap)
            luaL_error(L, obfuscate("mapping failed").decrypt().c_str());

        const char* view = static_cast<const char*>(
            MapViewOfFile(hMap, FILE_MAP_READ, 0, 0, 0));
        CloseHandle(hMap);

        if (!view)
            luaL_error(L, obfuscate("map view failed").decrypt().c_str());

        lua_pushlstring(L, view, static_cast<std::size_t>(size.QuadPart));
        UnmapViewOfFile(view);
    }

    static std::string ReadFileFast(lua_State* L, const std::filesystem::path& p)
    {
        HANDLE hFile = CreateFileW(
            p.c_str(),
            GENERIC_READ,
            FILE_SHARE_READ,
            nullptr,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN,
            nullptr
        );

        if (hFile == INVALID_HANDLE_VALUE)
            luaL_error(L, obfuscate("file could not be opened").decrypt().c_str());

        LARGE_INTEGER size{};
        if (!GetFileSizeEx(hFile, &size) || size.QuadPart == 0)
        {
            CloseHandle(hFile);
            return {};
        }

        HANDLE hMap = CreateFileMappingW(hFile, nullptr, PAGE_READONLY, 0, 0, nullptr);
        CloseHandle(hFile);

        if (!hMap)
            luaL_error(L, obfuscate("mapping failed").decrypt().c_str());

        const char* view = static_cast<const char*>(
            MapViewOfFile(hMap, FILE_MAP_READ, 0, 0, 0));
        CloseHandle(hMap);

        if (!view)
            luaL_error(L, obfuscate("map view failed").decrypt().c_str());

        std::string buf(view, static_cast<std::size_t>(size.QuadPart));
        UnmapViewOfFile(view);
        return buf;
    }

    static int CompileAndLoad(lua_State* L, const std::string& source, const std::string& chunk)
    {
        const auto bc = Scheduler::Compile(source);
        return luau_load(L, chunk.c_str(), bc.data(), bc.size(), 0);
    }

    static void WriteToFile(lua_State* L,
        const std::filesystem::path& p,
        const char* data,
        std::size_t len,
        bool append)
    {
        HANDLE h = CreateFileW(
            p.c_str(),
            GENERIC_WRITE,
            0,
            nullptr,
            append ? OPEN_ALWAYS : CREATE_ALWAYS,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN,
            nullptr
        );

        if (h == INVALID_HANDLE_VALUE)
            luaL_error(L, obfuscate("file could not be opened").decrypt().c_str());

        if (append)
            SetFilePointer(h, 0, nullptr, FILE_END);

        DWORD written;
        if (!WriteFile(h, data, static_cast<DWORD>(len), &written, nullptr))
        {
            CloseHandle(h);
            luaL_error(L, obfuscate("write failed").decrypt().c_str());
        }

        CloseHandle(h);
    }

    inline int isfile(lua_State* L)
    {
        lua_pushboolean(L, std::filesystem::is_regular_file(ResolveWorkspacePath(L)));
        return 1;
    }

    inline int isfolder(lua_State* L)
    {
        lua_pushboolean(L, std::filesystem::is_directory(ResolveWorkspacePath(L)));
        return 1;
    }

    inline int makefolder(lua_State* L)
    {
        std::filesystem::create_directories(ResolveWorkspacePath(L));
        return 0;
    }

    inline int readfile(lua_State* L)
    {
        PushFileContents(L, ResolveWorkspacePath(L));
        return 1;
    }

    inline int writefile(lua_State* L)
    {
        luaL_checktype(L, 2, LUA_TSTRING);

        auto p = ResolveWorkspacePath(L);

        if (!IsAllowedExtension(p))
            luaL_error(L, obfuscate("blacklisted extension").decrypt().c_str());

        if (!std::filesystem::exists(p.parent_path()))
            std::filesystem::create_directories(p.parent_path());

        std::size_t len;
        const char* data = luaL_checklstring(L, 2, &len);

        WriteToFile(L, p, data, len, false);
        return 0;
    }

    inline int appendfile(lua_State* L)
    {
        luaL_checktype(L, 2, LUA_TSTRING);

        auto p = ResolveWorkspacePath(L);

        if (!IsAllowedExtension(p))
            luaL_error(L, obfuscate("blacklisted extension").decrypt().c_str());

        std::size_t len;
        const char* data = luaL_checklstring(L, 2, &len);

        WriteToFile(L, p, data, len, true);
        return 0;
    }

    inline int delfile(lua_State* L)
    {
        std::filesystem::remove(ResolveWorkspacePath(L));
        return 0;
    }

    inline int delfolder(lua_State* L)
    {
        std::filesystem::remove_all(ResolveWorkspacePath(L));
        return 0;
    }

    inline int listfiles(lua_State* L)
    {
        auto p = ResolveWorkspacePath(L);

        lua_newtable(L);

        if (!std::filesystem::is_directory(p))
            return 1;

        int idx = 1;
        std::error_code ec;

        for (const auto& e : std::filesystem::directory_iterator(p, ec))
        {
            auto rel = e.path().lexically_relative(globals::WorkspacePath);

            if (rel.string().rfind("..", 0) == 0)
                continue;

            auto s = rel.generic_string();
            lua_pushlstring(L, s.c_str(), s.size());
            lua_rawseti(L, -2, idx++);
        }

        return 1;
    }

    inline int loadfile(lua_State* L)
    {
        auto p = ResolveWorkspacePath(L);

        const int res = CompileAndLoad(L, ReadFileFast(L, p), p.filename().string());

        if (res != LUA_OK)
        {
            const char* err = lua_tostring(L, -1);
            lua_pop(L, 1);
            lua_pushnil(L);
            lua_pushstring(L, err ? err : obfuscate("loadfile failed").decrypt().c_str());
            return 2;
        }

        if (auto* closure = clvalue(luaA_toobject(L, -1)); closure && closure->l.p)
            TaskScheduler::SetProtoCapabilities(closure->l.p, const_cast<uintptr_t*>(&maxCaps));

        return 1;
    }

    inline int dofile(lua_State* L)
    {
        auto p = ResolveWorkspacePath(L);

        const int res = CompileAndLoad(L, ReadFileFast(L, p), p.filename().string());

        if (res != LUA_OK)
        {
            const char* err = lua_tostring(L, -1);
            lua_pop(L, 1);
            luaL_error(L, err ? err : obfuscate("dofile failed").decrypt().c_str());
        }

        if (auto* closure = clvalue(luaA_toobject(L, -1)); closure && closure->l.p)
            TaskScheduler::SetProtoCapabilities(closure->l.p, const_cast<uintptr_t*>(&maxCaps));

        lua_call(L, 0, 0);
        return 0;
    }

    inline int getcustomasset(lua_State* L)
    {
        auto file_path = ResolveWorkspacePath(L);
        const std::string file_name = file_path.filename().string();

        static const auto content_base =
            (std::filesystem::current_path() / obfuscate("content").decrypt().c_str() / obfuscate("textures").decrypt().c_str())
            .lexically_normal();

        const auto content = content_base / file_name;

        std::filesystem::create_directories(content.parent_path());

        if (!std::filesystem::is_regular_file(content))
            std::filesystem::copy(file_path, content,
                std::filesystem::copy_options::skip_existing);

        lua_pushfstring(L, obfuscate("rbxasset://textures/%s").decrypt().c_str(), file_name.c_str());
        return 1;
    }

    inline void Load(lua_State* L)
    {
        globals::RegisterGlobal(L, envobfuscate("readfile").decrypt().c_str(), readfile);
        globals::RegisterGlobal(L, envobfuscate("loadfile").decrypt().c_str(), loadfile);
        globals::RegisterGlobal(L, envobfuscate("dofile").decrypt().c_str(), dofile);
        globals::RegisterGlobal(L, envobfuscate("listfiles").decrypt().c_str(), listfiles);
        globals::RegisterGlobal(L, envobfuscate("writefile").decrypt().c_str(), writefile);
        globals::RegisterGlobal(L, envobfuscate("makefolder").decrypt().c_str(), makefolder);
        globals::RegisterGlobal(L, envobfuscate("appendfile").decrypt().c_str(), appendfile);
        globals::RegisterGlobal(L, envobfuscate("isfile").decrypt().c_str(), isfile);
        globals::RegisterGlobal(L, envobfuscate("isfolder").decrypt().c_str(), isfolder);
        globals::RegisterGlobal(L, envobfuscate("delfile").decrypt().c_str(), delfile);
        globals::RegisterGlobal(L, envobfuscate("delfolder").decrypt().c_str(), delfolder);
        globals::RegisterGlobal(L, envobfuscate("getcustomasset").decrypt().c_str(), getcustomasset);
    }

}
