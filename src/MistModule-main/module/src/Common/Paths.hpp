#pragma once

#include <filesystem>
#include <string>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <ShlObj.h>

namespace Paths
{
    inline std::filesystem::path LocalAppData()
    {
        PWSTR raw = nullptr;
        if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &raw)))
        {
            std::filesystem::path result(raw);
            CoTaskMemFree(raw);
            return result;
        }

        wchar_t buffer[MAX_PATH]{};
        if (GetEnvironmentVariableW(L"LOCALAPPDATA", buffer, MAX_PATH))
            return std::filesystem::path(buffer);

        return std::filesystem::temp_directory_path();
    }

    inline const std::filesystem::path& Root()
    {
        static const std::filesystem::path root = LocalAppData() / L"AngolaExec";
        return root;
    }

    inline const std::filesystem::path& Bin()       { static const std::filesystem::path p = Root() / L"bin";       return p; }
    inline const std::filesystem::path& Logs()      { static const std::filesystem::path p = Root() / L"logs";      return p; }
    inline const std::filesystem::path& Workspace() { static const std::filesystem::path p = Root() / L"Workspace"; return p; }
    inline const std::filesystem::path& AutoExec()  { static const std::filesystem::path p = Root() / L"AutoExec";  return p; }
    inline const std::filesystem::path& ExecScript() { static const std::filesystem::path p = Bin() / L"exec.lua";   return p; }
    inline const std::filesystem::path& ExecFlag()   { static const std::filesystem::path p = Bin() / L"exec.flag";  return p; }
    inline const std::filesystem::path& LogFile()    { static const std::filesystem::path p = Logs() / L"AngolaExec.log";  return p; }

    inline void EnsureDirectories()
    {
        std::error_code ec;
        std::filesystem::create_directories(Bin(), ec);
        std::filesystem::create_directories(Logs(), ec);
        std::filesystem::create_directories(Workspace(), ec);
        std::filesystem::create_directories(AutoExec(), ec);
    }
}
