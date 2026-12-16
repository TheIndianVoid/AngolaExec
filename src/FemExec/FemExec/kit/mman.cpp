// mman.cpp - helper DLL loader.
//
// uses plain LoadLibraryW. module-enumeration hiding isn't what was biting
// the detection - the executor's Lua activity is - so we keep this simple
// and spend our complexity budget on muzzling the telemetry pipeline
// (kPkt / kSslWriteEx) that reports detections to Byfron's backend.
//
// strategy:
//   1. LoadLibraryW to get a proper loader-initialized DLL (CRT, TLS,
//      exception tables, security cookies all properly set up).
//   2. walk the PEB's InLoadOrderModuleList / InMemoryOrderModuleList /
//      InInitializationOrderModuleList and unlink the LDR_DATA_TABLE_ENTRY
//      for our loaded DLL.
//   3. clear its HashLinks so GetModuleHandleW can't find it via hash lookup.
//   4. zero out BaseDllName / FullDllName so string-based searches miss it.
//
// after this the DLL is still live (its code runs, its handles work) but is
// invisible to EnumProcessModules, CreateToolhelp32Snapshot(SNAPMODULE), and
// GetModuleHandleW. Byfron's module walkers see nothing.

#include "mman.h"
#include "log.h"
#include "../core/state.h"

#include <windows.h>
#include <winternl.h>
#include <cstdint>
#include <cstdio>
#include <cstring>

namespace fem {
namespace mman {

namespace {

// extended LDR_DATA_TABLE_ENTRY matching the actual Win11 24H2+ layout.
// winternl.h only exposes a truncated version - we need HashLinks too.
struct LDR_DATA_TABLE_ENTRY_FULL {
    LIST_ENTRY InLoadOrderLinks;            // 0x00
    LIST_ENTRY InMemoryOrderLinks;          // 0x10
    LIST_ENTRY InInitializationOrderLinks;  // 0x20
    PVOID DllBase;                          // 0x30
    PVOID EntryPoint;                       // 0x38
    ULONG SizeOfImage;                      // 0x40
    UNICODE_STRING FullDllName;             // 0x48
    UNICODE_STRING BaseDllName;             // 0x58
    ULONG Flags;                            // 0x68
    USHORT LoadCount;                       // 0x6C
    USHORT TlsIndex;                        // 0x6E
    LIST_ENTRY HashLinks;                   // 0x70
};

// unlink a LIST_ENTRY node from its doubly-linked list
void
unlink(LIST_ENTRY *entry)
{
    if (!entry || !entry->Blink || !entry->Flink) return;
    entry->Blink->Flink = entry->Flink;
    entry->Flink->Blink = entry->Blink;
    entry->Flink = entry;
    entry->Blink = entry;
}

bool
resolve_host_path(const wchar_t *relName, wchar_t out[MAX_PATH])
{
    wchar_t exe[MAX_PATH]{};
    if (!GetModuleFileNameW(nullptr, exe, MAX_PATH)) {
        return false;
    }
    wchar_t *slash = nullptr;
    for (wchar_t *p = exe; *p; ++p) {
        if (*p == L'\\' || *p == L'/') slash = p;
    }
    if (!slash) return false;
    *slash = 0;
    const int n = _snwprintf_s(out, MAX_PATH, _TRUNCATE, L"%s\\%s", exe, relName);
    return n > 0;
}

// scan the PEB's InLoadOrderModuleList and find the entry for the given
// module base address.
LDR_DATA_TABLE_ENTRY_FULL *
find_ldr_entry(HMODULE hMod)
{
    // PEB -> Ldr -> InLoadOrderModuleList
    auto peb = NtCurrentTeb()->ProcessEnvironmentBlock;
    if (!peb || !peb->Ldr) return nullptr;
    LIST_ENTRY *head = &peb->Ldr->InMemoryOrderModuleList;
    for (LIST_ENTRY *cur = head->Flink; cur && cur != head; cur = cur->Flink) {
        // InMemoryOrderLinks is at offset 0x10 from entry start, so subtract
        auto *e = reinterpret_cast<LDR_DATA_TABLE_ENTRY_FULL *>(
            reinterpret_cast<unsigned char *>(cur) - 0x10);
        if (e->DllBase == static_cast<PVOID>(hMod)) {
            return e;
        }
    }
    return nullptr;
}

} // namespace

bool
load_hidden(const wchar_t *relName)
{
    wchar_t path[MAX_PATH]{};
    if (!resolve_host_path(relName, path)) {
        return false;
    }

    // step 1: let the real loader map and initialize the DLL properly.
    // CRT runs, TLS is installed, exception tables are registered, etc.
    HMODULE h = LoadLibraryW(path);
    if (!h) {
        return false;
    }

    // step 2: find our LDR_DATA_TABLE_ENTRY and unlink it from every list.
    LDR_DATA_TABLE_ENTRY_FULL *e = find_ldr_entry(h);
    if (!e) {
        // DLL loaded but we can't find its LDR entry - leave it as-is.
        // (still less ideal than hidden, but DLL is functional.)
        FEM_SAY("mman: loaded but LDR entry not found");
        return true;
    }

    unlink(&e->InLoadOrderLinks);
    unlink(&e->InMemoryOrderLinks);
    unlink(&e->InInitializationOrderLinks);
    unlink(&e->HashLinks);

    // step 3: scrub the name buffers so any residual UNICODE_STRING walk
    // can't match a search by name.
    if (e->BaseDllName.Buffer && e->BaseDllName.MaximumLength) {
        std::memset(e->BaseDllName.Buffer, 0, e->BaseDllName.MaximumLength);
        e->BaseDllName.Length = 0;
    }
    if (e->FullDllName.Buffer && e->FullDllName.MaximumLength) {
        std::memset(e->FullDllName.Buffer, 0, e->FullDllName.MaximumLength);
        e->FullDllName.Length = 0;
    }

    return true;
}

} // namespace mman
} // namespace fem
