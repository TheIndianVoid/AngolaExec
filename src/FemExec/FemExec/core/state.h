// state.h — the one global block. no scattered globals.

#pragma once

// include order is load-bearing: IPTypes.h gates IP_ADAPTER_ADDRESSES
// behind _WINSOCK2API_, and winsock1 (pulled by a plain windows.h)
// redefines everything winsock2 declares. winsock2 first, and the
// project defines WIN32_LEAN_AND_MEAN so windows.h never pulls the
// legacy winsock at all.
#include <winsock2.h>
#include <windows.h>
#include <iphlpapi.h>
#include <winreg.h>
#include <bcrypt.h>
#include <cstdint>

namespace fem {

using FirmwareFn = UINT(WINAPI *)(DWORD, DWORD, PVOID, DWORD);
using AdaptersFn = ULONG(WINAPI *)(ULONG, ULONG, PVOID, PIP_ADAPTER_ADDRESSES, PULONG);

struct St {
    HMODULE self;            // our module handle
    unsigned char *base;     // RobloxPlayerBeta.exe image base
    PVOID veh;               // our vectored exception handler
    BCRYPT_ALG_HANDLE hash;  // SHA256 provider for the challenge forge
    ULONG hashObj;           // hash object length
    LARGE_INTEGER t0;        // attach timestamp (QPC)
    LARGE_INTEGER t1;        // post-boot timestamp (QPC)
    std::uint32_t seed;      // per-boot spoof seed
    FirmwareFn firmware;    // original GetSystemFirmwareTable
    AdaptersFn adapters;     // original GetAdaptersAddresses
    std::uintptr_t modBase;  // hidden module base (us)
    std::size_t modSize;     // hidden module size
    std::uintptr_t trampBase;// ID-hook trampoline page
    std::size_t trampSize;
};

extern St g;

} // namespace fem
