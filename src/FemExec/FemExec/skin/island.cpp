// island.cpp — per-process instance isolation.
//
// every singleton object the client creates or opens gets its name
// suffixed with the current pid. the isolation must apply to BOTH the
// create and the open side of each object, or a create/open pair
// disagrees on the name and the client fails to find its own object.

#include "island.h"
#include "../conf/tune.h"
#include "../kit/log.h"

#include <cstdint>
#include <cstring>
#include <cwchar>
#include <string>

namespace fem {
namespace island {

namespace {

using CreateEvtAFn = HANDLE(WINAPI *)(LPSECURITY_ATTRIBUTES, BOOL, BOOL, LPCSTR);
using OpenEvtAFn = HANDLE(WINAPI *)(DWORD, BOOL, LPCSTR);
using CreateMutAFn = HANDLE(WINAPI *)(LPSECURITY_ATTRIBUTES, BOOL, LPCSTR);
using CreateMutWFn = HANDLE(WINAPI *)(LPSECURITY_ATTRIBUTES, BOOL, LPCWSTR);
using CreateMutExWFn = HANDLE(WINAPI *)(LPSECURITY_ATTRIBUTES, LPCWSTR, DWORD, DWORD);
using CreateMapAFn = HANDLE(WINAPI *)(HANDLE, LPSECURITY_ATTRIBUTES, DWORD, DWORD, DWORD, LPCSTR);
using CreateMapWFn = HANDLE(WINAPI *)(HANDLE, LPSECURITY_ATTRIBUTES, DWORD, DWORD, DWORD, LPCWSTR);

CreateEvtAFn orig_create_evt_a = nullptr;
OpenEvtAFn orig_open_evt_a = nullptr;
CreateMutAFn orig_create_mut_a = nullptr;
CreateMutWFn orig_create_mut_w = nullptr;
CreateMutExWFn orig_create_mut_ex_w = nullptr;
CreateMapAFn orig_create_map_a = nullptr;
CreateMapWFn orig_create_map_w = nullptr;

bool
ends_with_mtx_a(LPCSTR name)
{
    if (!name) {
        return false;
    }
    const std::size_t n = std::strlen(name);
    return n >= 4u && _stricmp(name + (n - 4u), ".mtx") == 0;
}

bool
ends_with_mtx_w(LPCWSTR name)
{
    if (!name) {
        return false;
    }
    const std::size_t n = std::wcslen(name);
    return n >= 4u && _wcsicmp(name + (n - 4u), L".mtx") == 0;
}

std::string
scope_a(const char *name)
{
    return std::string(name) + "." + std::to_string(GetCurrentProcessId());
}

std::wstring
scope_w(const wchar_t *name)
{
    return std::wstring(name) + L"." + std::to_wstring(GetCurrentProcessId());
}

HANDLE WINAPI
create_evt_a(LPSECURITY_ATTRIBUTES sa, BOOL manual, BOOL init, LPCSTR name)
{
    if (name && (std::strcmp(name, "ROBLOX_singletonEvent") == 0 || ends_with_mtx_a(name))) {
        const std::string scoped = scope_a(name);
        return orig_create_evt_a ? orig_create_evt_a(sa, manual, init, scoped.c_str())
                                 : CreateEventA(sa, manual, init, scoped.c_str());
    }
    return orig_create_evt_a ? orig_create_evt_a(sa, manual, init, name) : nullptr;
}

HANDLE WINAPI
open_evt_a(DWORD access, BOOL inherit, LPCSTR name)
{
    if (name && (std::strcmp(name, "ROBLOX_singletonEvent") == 0 || ends_with_mtx_a(name))) {
        const std::string scoped = scope_a(name);
        return orig_open_evt_a ? orig_open_evt_a(access, inherit, scoped.c_str())
                               : OpenEventA(access, inherit, scoped.c_str());
    }
    return orig_open_evt_a ? orig_open_evt_a(access, inherit, name) : nullptr;
}

HANDLE WINAPI
create_mut_a(LPSECURITY_ATTRIBUTES sa, BOOL owner, LPCSTR name)
{
    if (name && (std::strcmp(name, "ROBLOX_singletonMutex") == 0 || ends_with_mtx_a(name))) {
        const std::string scoped = scope_a(name);
        return orig_create_mut_a ? orig_create_mut_a(sa, owner, scoped.c_str())
                                 : CreateMutexA(sa, owner, scoped.c_str());
    }
    return orig_create_mut_a ? orig_create_mut_a(sa, owner, name) : nullptr;
}

HANDLE WINAPI
create_mut_w(LPSECURITY_ATTRIBUTES sa, BOOL owner, LPCWSTR name)
{
    if (name && (std::wcscmp(name, L"ROBLOX_singletonMutex") == 0 || ends_with_mtx_w(name))) {
        const std::wstring scoped = scope_w(name);
        return orig_create_mut_w ? orig_create_mut_w(sa, owner, scoped.c_str())
                                 : CreateMutexW(sa, owner, scoped.c_str());
    }
    return orig_create_mut_w ? orig_create_mut_w(sa, owner, name) : nullptr;
}

HANDLE WINAPI
create_mut_ex_w(LPSECURITY_ATTRIBUTES sa, LPCWSTR name, DWORD flags, DWORD access)
{
    if (name && (std::wcscmp(name, L"ROBLOX_singletonMutex") == 0 || ends_with_mtx_w(name))) {
        const std::wstring scoped = scope_w(name);
        return orig_create_mut_ex_w ? orig_create_mut_ex_w(sa, scoped.c_str(), flags, access)
                                    : CreateMutexExW(sa, scoped.c_str(), flags, access);
    }
    return orig_create_mut_ex_w ? orig_create_mut_ex_w(sa, name, flags, access) : nullptr;
}

HANDLE WINAPI
create_map_a(HANDLE file, LPSECURITY_ATTRIBUTES sa, DWORD prot, DWORD hi, DWORD lo, LPCSTR name)
{
    if (name && ends_with_mtx_a(name)) {
        const std::string scoped = scope_a(name);
        return orig_create_map_a ? orig_create_map_a(file, sa, prot, hi, lo, scoped.c_str())
                                 : CreateFileMappingA(file, sa, prot, hi, lo, scoped.c_str());
    }
    return orig_create_map_a ? orig_create_map_a(file, sa, prot, hi, lo, name) : nullptr;
}

HANDLE WINAPI
create_map_w(HANDLE file, LPSECURITY_ATTRIBUTES sa, DWORD prot, DWORD hi, DWORD lo, LPCWSTR name)
{
    if (name && ends_with_mtx_w(name)) {
        const std::wstring scoped = scope_w(name);
        return orig_create_map_w ? orig_create_map_w(file, sa, prot, hi, lo, scoped.c_str())
                                 : CreateFileMappingW(file, sa, prot, hi, lo, scoped.c_str());
    }
    return orig_create_map_w ? orig_create_map_w(file, sa, prot, hi, lo, name) : nullptr;
}

} // namespace

FARPROC
intercept(const char *mod, const char *fn, FARPROC addr)
{
    if constexpr (!kMultiInstance) {
        return addr;
    } else {
        (void)mod;
        if (!fn || reinterpret_cast<std::uintptr_t>(fn) <= 0xFFFFu) {
            return addr;
        }
        if (std::strcmp(fn, "CreateEventA") == 0) {
            orig_create_evt_a = reinterpret_cast<CreateEvtAFn>(addr);
            return reinterpret_cast<FARPROC>(&create_evt_a);
        }
        if (std::strcmp(fn, "OpenEventA") == 0) {
            orig_open_evt_a = reinterpret_cast<OpenEvtAFn>(addr);
            return reinterpret_cast<FARPROC>(&open_evt_a);
        }
        if (std::strcmp(fn, "CreateMutexA") == 0) {
            orig_create_mut_a = reinterpret_cast<CreateMutAFn>(addr);
            return reinterpret_cast<FARPROC>(&create_mut_a);
        }
        if (std::strcmp(fn, "CreateMutexW") == 0) {
            orig_create_mut_w = reinterpret_cast<CreateMutWFn>(addr);
            return reinterpret_cast<FARPROC>(&create_mut_w);
        }
        if (std::strcmp(fn, "CreateMutexExW") == 0) {
            orig_create_mut_ex_w = reinterpret_cast<CreateMutExWFn>(addr);
            return reinterpret_cast<FARPROC>(&create_mut_ex_w);
        }
        if (std::strcmp(fn, "CreateFileMappingA") == 0) {
            orig_create_map_a = reinterpret_cast<CreateMapAFn>(addr);
            return reinterpret_cast<FARPROC>(&create_map_a);
        }
        if (std::strcmp(fn, "CreateFileMappingW") == 0) {
            orig_create_map_w = reinterpret_cast<CreateMapWFn>(addr);
            return reinterpret_cast<FARPROC>(&create_map_w);
        }
        return addr;
    }
}

} // namespace island
} // namespace fem
