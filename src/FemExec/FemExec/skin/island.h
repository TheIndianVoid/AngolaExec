// island.h — per-process instance isolation.
//
// Roblox enforces one instance by taking global named objects:
// ROBLOX_singletonEvent, ROBLOX_singletonMutex and a family of *.mtx
// mutexes/mappings. We rewrite the name of each of those to a
// per-PID scoped variant the moment the client asks for it, so every
// process gets its own island of those objects and any number of
// instances can run side by side.

#pragma once

#include <windows.h>

namespace fem {
namespace island {

// import interception for the singleton APIs; returns the pointer
// the lattice should install (original or a scoped shim).
FARPROC intercept(const char *mod, const char *fn, FARPROC addr);

} // namespace island
} // namespace fem
