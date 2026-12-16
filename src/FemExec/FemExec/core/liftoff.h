// liftoff.h — boot orchestration: what runs, in what order, and why.

#pragma once

#include <windows.h>

namespace fem {

// called from DllMain: the full pre-TLS setup. the client's TLS
// watchdogs run the moment DllMain returns, so every muzzle must
// already be in place when they open their eyes.
bool ignite();

// called from the hijacked entrypoint: post-TLS prep, the VEH, the
// identity hook, and the transfer into the real client main.
DWORD WINAPI entry();

// unload path.
void unwind();

} // namespace fem
