// launcher.cpp — deploy and start the emulated client.
//
// locates the roblox installation, drops the emulator DLL and the
// executor module alongside the exe, and launches.
//
// usage:  launcher.exe [--restore]      (undo and put the original back)
//         launcher.exe [--no-launch]    (deploy only, don't start)
//         launcher.exe                  (deploy + launch)

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shlobj.h>

#include <cstdio>
#include <cstring>
#include <filesystem>
#include <string>
#include <vector>

namespace fs = std::filesystem;

static constexpr const wchar_t *kExeName   = L"RobloxPlayerBeta.exe";
static constexpr const wchar_t *kDllName   = L"RobloxPlayerBeta.dll";
static constexpr const wchar_t *kModName   = L"Module.dll";
static constexpr const wchar_t *kBackup    = L"RobloxPlayerBeta.dll.orig";

static fs::path
local_appdata()
{
    wchar_t *p = nullptr;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &p))) {
        fs::path r(p);
        CoTaskMemFree(p);
        return r;
    }
    return {};
}

static fs::path
roaming_appdata()
{
    wchar_t *p = nullptr;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_RoamingAppData, 0, nullptr, &p))) {
        fs::path r(p);
        CoTaskMemFree(p);
        return r;
    }
    return {};
}

static fs::path
find_roblox()
{
    std::error_code ec;
    const std::vector<fs::path> roots = {
        roaming_appdata() / L"Froststrap" / L"Versions",
        local_appdata() / L"Bloxstrap" / L"Versions",
        local_appdata() / L"Fishstrap" / L"Versions",
        local_appdata() / L"Roblox" / L"Versions"
    };

    fs::path best;
    fs::file_time_type newest{};

    for (const auto &versions : roots) {
        if (versions.empty() || !fs::is_directory(versions, ec))
            continue;

        for (auto &dir : fs::directory_iterator(versions, ec)) {
            if (!dir.is_directory(ec))
                continue;
            fs::path exe = dir.path() / kExeName;
            if (!fs::exists(exe, ec))
                continue;
            auto t = fs::last_write_time(exe, ec);
            if (ec)
                continue;
            if (best.empty() || t > newest) {
                best = dir.path();
                newest = t;
            }
        }
    }
    return best;
}

static bool
copy_safe(const fs::path &src, const fs::path &dst)
{
    std::error_code ec;
    fs::copy_file(src, dst, fs::copy_options::overwrite_existing, ec);
    if (ec) {
        std::wprintf(L"  copy failed: %hs\n", ec.message().c_str());
        return false;
    }
    return true;
}

static int
deploy(const fs::path &roblox, const fs::path &here)
{
    const fs::path origDll = roblox / kDllName;
    const fs::path backup  = roblox / kBackup;
    std::error_code ec;

    // back up the original DLL if no backup exists yet
    if (fs::exists(origDll, ec) && !fs::exists(backup, ec)) {
        std::wprintf(L"  backing up original %ls\n", kDllName);
        if (!copy_safe(origDll, backup))
            return 1;
    }

    // deploy our emulator DLL
    fs::path ourDll = here / kDllName;
    if (!fs::exists(ourDll, ec)) {
        std::wprintf(L"  %ls not found next to launcher\n", kDllName);
        return 1;
    }
    std::wprintf(L"  deploying %ls\n", kDllName);
    if (!copy_safe(ourDll, roblox / kDllName))
        return 1;

    // deploy the executor module
    fs::path ourMod = here / kModName;
    if (fs::exists(ourMod, ec)) {
        std::wprintf(L"  deploying %ls\n", kModName);
        if (!copy_safe(ourMod, roblox / kModName))
            return 1;
    } else {
        std::wprintf(L"  %ls not found — executor module skipped\n", kModName);
    }

    // create workspace directories for the module's IPC
    fs::path ipcRoot = local_appdata() / L"AngolaExec";
    fs::create_directories(ipcRoot / L"bin", ec);
    fs::create_directories(ipcRoot / L"logs", ec);
    fs::create_directories(ipcRoot / L"Workspace", ec);
    fs::create_directories(ipcRoot / L"AutoExec", ec);

    return 0;
}

static int
restore(const fs::path &roblox)
{
    const fs::path backup = roblox / kBackup;
    const fs::path dll    = roblox / kDllName;
    const fs::path mod    = roblox / kModName;
    std::error_code ec;

    if (!fs::exists(backup, ec)) {
        std::wprintf(L"  no backup found — nothing to restore\n");
        return 1;
    }
    std::wprintf(L"  restoring original %ls\n", kDllName);
    if (!copy_safe(backup, dll))
        return 1;
    fs::remove(backup, ec);

    if (fs::exists(mod, ec)) {
        std::wprintf(L"  removing %ls\n", kModName);
        fs::remove(mod, ec);
    }
    std::wprintf(L"  done\n");
    return 0;
}

static int
launch(const fs::path &roblox)
{
    fs::path exe = roblox / kExeName;
    std::wstring cmd = L"\"" + exe.wstring() + L"\"";
    std::wstring dir = roblox.wstring();

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};

    if (!CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, FALSE,
                        0, nullptr, dir.c_str(), &si, &pi)) {
        std::wprintf(L"  CreateProcess failed (%lu)\n", GetLastError());
        return 1;
    }
    std::wprintf(L"  launched pid %lu\n", pi.dwProcessId);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return 0;
}

int
wmain(int argc, wchar_t **argv)
{
    std::wprintf(L"\n  OpenExec launcher\n\n");

    bool doRestore  = false;
    bool doLaunch   = true;

    for (int i = 1; i < argc; ++i) {
        if (std::wcscmp(argv[i], L"--restore") == 0) {
            doRestore = true;
        } else if (std::wcscmp(argv[i], L"--no-launch") == 0) {
            doLaunch = false;
        }
    }

    fs::path roblox = find_roblox();
    if (roblox.empty()) {
        std::wprintf(L"  roblox not found in %%LOCALAPPDATA%%\\Roblox\\Versions\\\n");
        return 1;
    }
    std::wprintf(L"  roblox: %ls\n", roblox.c_str());

    if (doRestore) {
        return restore(roblox);
    }

    // the launcher's own directory is where the built DLLs live
    wchar_t selfPath[MAX_PATH]{};
    GetModuleFileNameW(nullptr, selfPath, MAX_PATH);
    fs::path here = fs::path(selfPath).parent_path();

    int rc = deploy(roblox, here);
    if (rc != 0)
        return rc;

    if (doLaunch) {
        return launch(roblox);
    }
    std::wprintf(L"  deployed — launch skipped (--no-launch)\n");
    return 0;
}
