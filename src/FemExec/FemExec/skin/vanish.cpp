// vanish.cpp — module hiding and probe blinding.

#include "vanish.h"
#include "../kit/mem.h"
#include "../kit/log.h"
#include "../core/state.h"
#include "../conf/tune.h"

#include <intrin.h>
#include <algorithm>
#include <cwchar>
#include <cstring>
#include <tlhelp32.h>

namespace fem {
namespace vanish {

namespace {

using VqFn = SIZE_T(WINAPI *)(LPCVOID, PMEMORY_BASIC_INFORMATION, SIZE_T);
using DbgFn = BOOL(WINAPI *)();
using MhWFn = HMODULE(WINAPI *)(LPCWSTR);
using MhAFn = HMODULE(WINAPI *)(LPCSTR);
using MhXFn = BOOL(WINAPI *)(DWORD, LPCWSTR, HMODULE *);
using EnumFn = BOOL(WINAPI *)(HANDLE, HMODULE *, DWORD, LPDWORD);
using LookupFn = PRUNTIME_FUNCTION(NTAPI *)(DWORD64, PDWORD64, PUNWIND_HISTORY_TABLE);

VqFn orig_vq = nullptr;
DbgFn orig_dbg = nullptr;
MhWFn orig_mhw = nullptr;
MhAFn orig_mha = nullptr;
MhXFn orig_mhx = nullptr;
EnumFn orig_enum = nullptr;
LookupFn orig_lookup = nullptr;

// the helper module (if any) that must stay invisible. empty means
// no side-load and every name check degrades to a passthrough.
bool
helper_active()
{
    return kHelperName && kHelperName[0] != L'\0';
}

bool
name_is_helper(const char *n)
{
    if (!helper_active() || !n || reinterpret_cast<std::uintptr_t>(n) <= 0xFFFFu) {
        return false;
    }
    // compare against the helper name as narrow chars
    char narrow[64];
    std::size_t i = 0;
    for (; i < sizeof(narrow) - 1 && kHelperName[i]; ++i) {
        narrow[i] = static_cast<char>(kHelperName[i]);
    }
    narrow[i] = '\0';
    return _stricmp(n, narrow) == 0;
}

bool
name_is_helper_w(const wchar_t *n)
{
    if (!helper_active() || !n || reinterpret_cast<std::uintptr_t>(n) <= 0xFFFFu) {
        return false;
    }
    const wchar_t *leaf = wcsrchr(n, L'\\');
    leaf = leaf ? leaf + 1 : n;
    return _wcsicmp(leaf, kHelperName) == 0;
}

bool
our_pages(std::uintptr_t addr)
{
    // trampoline pages: ours alone, always invisible.
    const bool inTramp = g.trampBase && g.trampSize &&
                         addr >= g.trampBase && addr - g.trampBase < g.trampSize;
    const bool inHelper = helper_active() && g.modBase && g.modSize &&
                          addr >= g.modBase && addr - g.modBase < g.modSize;
    return inTramp || inHelper;
}

// VirtualQuery: our pages report as unmapped.
SIZE_T WINAPI
vq_shim(LPCVOID addr, PMEMORY_BASIC_INFORMATION mbi, SIZE_T len)
{
    const SIZE_T r = orig_vq ? orig_vq(addr, mbi, len) : 0;

    if constexpr (kStealthHide) {
        if (r && mbi && (our_pages(reinterpret_cast<std::uintptr_t>(addr)) ||
                          our_pages(reinterpret_cast<std::uintptr_t>(mbi->BaseAddress)))) {
            mbi->AllocationBase = nullptr;
            mbi->AllocationProtect = 0;
            mbi->State = MEM_FREE;
            mbi->Protect = PAGE_NOACCESS;
            mbi->Type = 0;
        }
    }
    return r;
}

BOOL WINAPI
dbg_shim()
{
    return FALSE;
}

HMODULE WINAPI
mhw_shim(LPCWSTR name)
{
    if constexpr (kStealthHide) {
        if (name_is_helper_w(name)) {
            SetLastError(ERROR_MOD_NOT_FOUND);
            return nullptr;
        }
    }
    return orig_mhw ? orig_mhw(name) : nullptr;
}

HMODULE WINAPI
mha_shim(LPCSTR name)
{
    if constexpr (kStealthHide) {
        if (name_is_helper(name)) {
            SetLastError(ERROR_MOD_NOT_FOUND);
            return nullptr;
        }
    }
    return orig_mha ? orig_mha(name) : nullptr;
}

BOOL WINAPI
mhx_shim(DWORD flags, LPCWSTR name, HMODULE *out)
{
    if constexpr (kStealthHide) {
        if (name_is_helper_w(name) && !(flags & GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS)) {
            if (out) {
                *out = nullptr;
            }
            SetLastError(ERROR_MOD_NOT_FOUND);
            return FALSE;
        }
    }
    return orig_mhx ? orig_mhx(flags, name, out) : FALSE;
}

// K32EnumProcessModules: strip ourselves from the returned array.
BOOL WINAPI
enum_shim(HANDLE proc, HMODULE *mods, DWORD cb, LPDWORD needed)
{
    const BOOL r = orig_enum ? orig_enum(proc, mods, cb, needed) : FALSE;

    if constexpr (kStealthHide) {
        if (r && g.modBase && needed && *needed >= sizeof(HMODULE)) {
            const auto hidden = reinterpret_cast<HMODULE>(g.modBase);
            if (mods && cb >= sizeof(HMODULE)) {
                const DWORD cap = std::min<DWORD>(cb, *needed) / sizeof(HMODULE);
                DWORD out = 0;
                for (DWORD i = 0; i < cap; ++i) {
                    if (mods[i] != hidden) {
                        mods[out++] = mods[i];
                    }
                }
                if (out < cap) {
                    *needed -= (cap - out) * static_cast<DWORD>(sizeof(HMODULE));
                }
            }
        }
    }
    return r;
}

// RtlLookupFunctionEntry: no unwind data for our pages, so stack
// walkers see our frames as anonymous leaf noise.
PRUNTIME_FUNCTION NTAPI
lookup_shim(DWORD64 pc, PDWORD64 imageBase, PUNWIND_HISTORY_TABLE hist)
{
    if constexpr (kStealthHide) {
        if (our_pages(static_cast<std::uintptr_t>(pc))) {
            return nullptr;
        }
    }
    return orig_lookup ? orig_lookup(pc, imageBase, hist) : nullptr;
}

} // namespace

void
peb_scrub()
{
    auto *peb = reinterpret_cast<unsigned char *>(__readgsqword(0x60));
    if (!peb) {
        return;
    }
    peb[0x02] = 0;                                   // BeingDebugged
    *reinterpret_cast<std::uint32_t *>(peb + 0xBC) &= ~0x70u;  // NtGlobalFlag

    // process heap: clear the debug-heap flags the way the proven
    // reference does, or heap-walking checks see a debug pattern.
    auto *heap = *reinterpret_cast<unsigned char **>(peb + 0x30);
    if (heap) {
        *reinterpret_cast<std::uint32_t *>(heap + 0x70) &= ~0x50000060u;
        *reinterpret_cast<std::uint32_t *>(heap + 0x74) = 0;
    }
}

namespace {

// first read-only, non-executable, non-writable section of the client:
// its bytes are never fetched as instructions, so an execute breakpoint
// anchored there can never fire.
DWORD_PTR
canary_anchor(std::uintptr_t base)
{
    const auto *dos = reinterpret_cast<const IMAGE_DOS_HEADER *>(base);
    if (!dos || dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0) {
        return 0;
    }
    const auto *nt = reinterpret_cast<const IMAGE_NT_HEADERS64 *>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        return 0;
    }
    const auto *sh = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        const DWORD ch = sh[i].Characteristics;
        if ((ch & IMAGE_SCN_MEM_READ) && !(ch & IMAGE_SCN_MEM_EXECUTE) &&
            !(ch & IMAGE_SCN_MEM_WRITE)) {
            return static_cast<DWORD_PTR>(base + sh[i].VirtualAddress);
        }
    }
    return 0;
}

} // namespace

bool
arm_canary()
{
    if (!g.base) {
        return false;
    }
    CONTEXT c{};
    c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    const HANDLE th = GetCurrentThread();
    if (!GetThreadContext(th, &c)) {
        return false;
    }
    if ((c.Dr0 | c.Dr1 | c.Dr2 | c.Dr3 | c.Dr7) != 0) {
        return true;   // already armed by the client itself - leave it
    }
    const DWORD_PTR anchor = canary_anchor(reinterpret_cast<std::uintptr_t>(g.base));
    if (!anchor) {
        return false;
    }
    c.Dr0 = anchor;
    c.Dr6 = 0;
    c.Dr7 = 0x1;   // L0 enable, execute, length 1
    if (!SetThreadContext(th, &c)) {
        return false;
    }

    // arm every other thread too (the census samples 24 at random), then
    // keep re-arming: threads come and go, and the client clears DRs as
    // part of its own anti-debug hygiene. the anchor is non-executable,
    // so a breakpoint on it can never actually fire.
    HANDLE worker = CreateThread(nullptr, 0, [](void *param) -> DWORD {
        const DWORD_PTR a = static_cast<DWORD_PTR>(reinterpret_cast<std::uintptr_t>(param));
        Sleep(3000);   // let the boot settle first
        for (;;) {
            // the worker arms itself too: the census samples it like any
            // other thread, and skipping it leaves the count one short.
            {
                CONTEXT sc{};
                sc.ContextFlags = CONTEXT_DEBUG_REGISTERS;
                const HANDLE self = GetCurrentThread();
                if (GetThreadContext(self, &sc) &&
                    (sc.Dr0 | sc.Dr1 | sc.Dr2 | sc.Dr3 | sc.Dr7) == 0) {
                    sc.Dr0 = a;
                    sc.Dr6 = 0;
                    sc.Dr7 = 0x1;
                    SetThreadContext(self, &sc);
                }
            }
            const HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
            if (snap != INVALID_HANDLE_VALUE) {
                THREADENTRY32 te{};
                te.dwSize = sizeof(te);
                const DWORD me = GetCurrentProcessId();
                const DWORD skip = GetCurrentThreadId();
                if (Thread32First(snap, &te)) {
                    do {
                        if (te.th32OwnerProcessID != me || te.th32ThreadID == skip) {
                            continue;
                        }
                        const HANDLE h = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT |
                                                    THREAD_SET_CONTEXT, FALSE, te.th32ThreadID);
                        if (!h) {
                            continue;
                        }
                        if (SuspendThread(h) != static_cast<DWORD>(-1)) {
                            CONTEXT tc{};
                            tc.ContextFlags = CONTEXT_DEBUG_REGISTERS;
                            if (GetThreadContext(h, &tc) &&
                                (tc.Dr0 | tc.Dr1 | tc.Dr2 | tc.Dr3 | tc.Dr7) == 0) {
                                tc.Dr0 = a;
                                tc.Dr6 = 0;
                                tc.Dr7 = 0x1;
                                SetThreadContext(h, &tc);
                            }
                            ResumeThread(h);
                        }
                        CloseHandle(h);
                    } while (Thread32Next(snap, &te));
                }
                CloseHandle(snap);
            }
            Sleep(2000);
        }
        return 0;
    }, reinterpret_cast<void *>(anchor), 0, nullptr);
    if (worker) {
        CloseHandle(worker);
    }
    return true;
}

FARPROC
intercept(const char *mod, const char *fn, FARPROC addr)
{
    if constexpr (!kStealthEyes) {
        return addr;
    } else {
        if (!fn || reinterpret_cast<std::uintptr_t>(fn) <= 0xFFFFu) {
            return addr;
        }
        if (std::strcmp(fn, "VirtualQuery") == 0) {
            orig_vq = reinterpret_cast<VqFn>(addr);
            return reinterpret_cast<FARPROC>(&vq_shim);
        }
        if (std::strcmp(fn, "IsDebuggerPresent") == 0) {
            orig_dbg = reinterpret_cast<DbgFn>(addr);
            return reinterpret_cast<FARPROC>(&dbg_shim);
        }
        if (std::strcmp(fn, "GetModuleHandleW") == 0) {
            orig_mhw = reinterpret_cast<MhWFn>(addr);
            return reinterpret_cast<FARPROC>(&mhw_shim);
        }
        if (std::strcmp(fn, "GetModuleHandleA") == 0) {
            orig_mha = reinterpret_cast<MhAFn>(addr);
            return reinterpret_cast<FARPROC>(&mha_shim);
        }
        if (std::strcmp(fn, "GetModuleHandleExW") == 0) {
            orig_mhx = reinterpret_cast<MhXFn>(addr);
            return reinterpret_cast<FARPROC>(&mhx_shim);
        }
        if (std::strcmp(fn, "K32EnumProcessModules") == 0) {
            orig_enum = reinterpret_cast<EnumFn>(addr);
            return reinterpret_cast<FARPROC>(&enum_shim);
        }
        if (std::strcmp(fn, "RtlLookupFunctionEntry") == 0) {
            orig_lookup = reinterpret_cast<LookupFn>(addr);
            return reinterpret_cast<FARPROC>(&lookup_shim);
        }
        return addr;
    }
}

} // namespace vanish
} // namespace fem
