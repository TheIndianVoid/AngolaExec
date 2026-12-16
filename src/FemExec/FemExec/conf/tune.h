// tune.h — runtime switches for FemExec. flip these to re-profile a build.

#pragma once

#include <cstdint>

#include "../atlas/atlas.h"

namespace fem {

// identity spoofing: fresh machine + account identity each boot.
inline constexpr bool kSpoofHwid = true;   // SMBIOS UUID / adapter MAC / registry GUIDs / volume serials
inline constexpr bool kSpoofId   = true;   // BTID / UserID strings through the json hook

// multi-instance: scope ROBLOX_singletonEvent/Mutex and *.mtx objects
// per PID so any number of clients can run side by side.
inline constexpr bool kMultiInstance = true;

// stealth: blind the common probe APIs around the hook trampoline.
inline constexpr bool kStealthHide = true;  // scrub PEB + heap debug flags
inline constexpr bool kStealthEyes = true;  // VirtualQuery / IsDebuggerPresent / module enum wraps

// diagnostic trace (OutputDebugStringA only; never writes files).
// leave on while bring-up; the sink only speaks on failure paths.
inline constexpr bool kTrace = true;

// the deployed module name (what the client will see in its own PEB).
// this module is SUPPOSED to be present — the exe imports it — so it
// is never hidden. a side-loaded helper (empty = none) WOULD be.
inline constexpr const wchar_t *kSelfName   = L"RobloxPlayerBeta.dll";
inline constexpr const wchar_t *kHelperName = L"Module.dll";

// vault container identity.
inline constexpr std::uint32_t kVaultMagic = 0x564D4546u; // 'FEMV' little-endian
inline constexpr std::uint32_t kVaultVer   = 1u;

} // namespace fem
