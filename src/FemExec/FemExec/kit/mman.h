// mman.h - stealth manual DLL mapper.
//
// loads a DLL from disk into the current process WITHOUT the Windows loader.
// the mapped module:
//   - does NOT appear in the PEB InLoadOrderList / InMemoryOrderList
//   - is NOT returned by GetModuleHandle, EnumProcessModules, or CreateToolhelp32Snapshot
//   - does NOT fire LdrpInitializeNode / LdrDllNotification callbacks
//   - does NOT register with the loader's security cookies
//
// trade-offs vs LoadLibrary: no reference counting, no FreeLibrary - the
// mapped page stays live for the process lifetime. this is a feature here,
// not a bug (the helper is supposed to persist until the game closes).

#pragma once

#include <windows.h>

namespace fem {
namespace mman {

// load the DLL at `relPath` (resolved relative to the host exe's directory)
// by manual mapping. returns true on success. `relPath` is treated as a
// name like L"Module.dll"; the full path becomes <exe_dir>\<relPath>.
bool load_hidden(const wchar_t *relPath);

} // namespace mman
} // namespace fem
