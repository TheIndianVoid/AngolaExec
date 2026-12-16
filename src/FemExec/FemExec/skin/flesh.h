// flesh.h — hardware identity spoofing.

#pragma once

#include <windows.h>
#include <cstdint>

namespace fem {
namespace flesh {

// seed the per-boot rng; false when the system rng refused.
bool seed();

// import interception for the hardware-reading APIs; returns the
// pointer the lattice should install (original or a spoof shim).
FARPROC intercept(const char *mod, const char *fn, FARPROC addr);

} // namespace flesh
} // namespace fem
