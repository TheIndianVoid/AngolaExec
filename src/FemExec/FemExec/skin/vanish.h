// vanish.h — blind the common probe APIs.
//
// the module deployed as RobloxPlayerBeta.dll is EXPECTED to be
// loaded (the client imports it), so nothing here hides that name.
// the probes hide the hook trampoline pages and any future helper
// module named by kHelperName in tune.h.

#pragma once

#include <windows.h>
#include <cstdint>

namespace fem {
namespace vanish {

// PEB: clear BeingDebugged and the heap-debug global flags.
void peb_scrub();

// arm an inert hardware execute-breakpoint on the current thread so a
// context sampler sees an armed debug register set (hyperion's canary
// shape). the anchor is a read-only, non-executable section byte, so
// the breakpoint can never actually fire.
bool arm_canary();

// import interception: called by the lattice before each IAT poke.
// returns the pointer to install (original or a wrapped probe).
FARPROC intercept(const char *mod, const char *fn, FARPROC addr);

} // namespace vanish
} // namespace fem
