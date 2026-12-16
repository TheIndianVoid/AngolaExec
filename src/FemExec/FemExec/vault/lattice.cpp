// lattice.cpp — import lattice rebuild.

#include "lattice.h"
#include "../atlas/atlas.h"
#include "../kit/mem.h"
#include "../kit/log.h"
#include "../core/state.h"
#include "../skin/flesh.h"
#include "../skin/island.h"
#include "../skin/vanish.h"
#include "../conf/tune.h"

#include <windows.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace fem {
namespace lattice {

bool
weave()
{
    const char *lastMod = nullptr;
    HMODULE mod = nullptr;
    bool skip = false;
    std::size_t done = 0;

    for (std::size_t i = 0; i < off::kImportCount; ++i) {
        const off::Import &it = off::kImports[i];
        FARPROC addr = nullptr;

        if (std::strcmp(it.Mod, "RobloxPlayerBeta.dll") == 0) {
            // our own export; resolve against ourselves so the OS
            // never maps a second copy of this module.
            mod = g.self;
            skip = false;
        } else if (!lastMod || std::strcmp(lastMod, it.Mod) != 0) {
            lastMod = it.Mod;
            mod = GetModuleHandleA(it.Mod);
            if (!mod) {
                mod = LoadLibraryExA(it.Mod, nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
            }
            if (!mod) {
                mod = LoadLibraryA(it.Mod);
            }
            skip = (mod == nullptr);
        }
        if (skip || !mod) {
            char b[160];
            std::snprintf(b, sizeof(b), "lattice: module unavailable: %s (needed for %s)",
                          it.Mod, it.Fn ? it.Fn : "?");
            FEM_SAY(b);
            return false;
        }

        if (it.Fn && it.Fn[0] == '#') {
            addr = GetProcAddress(mod, MAKEINTRESOURCEA(std::atoi(it.Fn + 1)));
        } else {
            addr = GetProcAddress(mod, it.Fn);
        }
        if (!addr) {
            char b[160];
            std::snprintf(b, sizeof(b), "lattice: proc miss: %s!%s",
                          it.Mod, it.Fn ? it.Fn : "?");
            FEM_SAY(b);
            return false;
        }

        if constexpr (kSpoofHwid) {
            addr = flesh::intercept(it.Mod, it.Fn, addr);
        }
        if constexpr (kMultiInstance) {
            addr = island::intercept(it.Mod, it.Fn, addr);
        }
        if constexpr (kStealthEyes) {
            addr = vanish::intercept(it.Mod, it.Fn, addr);
        }

        if (!poke(g.base + it.Rva, &addr, sizeof(addr))) {
            FEM_SAY("lattice: slot poke failed");
            return false;
        }
        ++done;
    }
    return done == off::kImportCount;
}

} // namespace lattice
} // namespace fem
