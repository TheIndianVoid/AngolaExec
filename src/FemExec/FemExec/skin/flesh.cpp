// flesh.cpp — hardware identity: SMBIOS UUID, adapter MACs, registry GUIDs.

#include "flesh.h"
#include "../kit/mem.h"
#include "../kit/log.h"
#include "../core/state.h"
#include "../conf/tune.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <cwchar>

namespace fem {
namespace flesh {

namespace {

using RegQExAFn = LSTATUS(WINAPI *)(HKEY, LPCSTR, LPDWORD, LPDWORD, LPBYTE, LPDWORD);
using RegQExWFn = LSTATUS(WINAPI *)(HKEY, LPCWSTR, LPDWORD, LPDWORD, LPBYTE, LPDWORD);
using RegGetWFn = LSTATUS(WINAPI *)(HKEY, LPCWSTR, LPCWSTR, DWORD, LPDWORD, PVOID, LPDWORD);
using VolInfoAFn = BOOL(WINAPI *)(LPCSTR, LPSTR, DWORD, LPDWORD, LPDWORD, LPDWORD, LPSTR, DWORD);
using VolInfoWFn = BOOL(WINAPI *)(LPCWSTR, LPWSTR, DWORD, LPDWORD, LPDWORD, LPDWORD, LPWSTR, DWORD);

RegQExAFn orig_regqa = nullptr;
RegQExWFn orig_regqw = nullptr;
RegGetWFn orig_reggetw = nullptr;
VolInfoAFn orig_volinfoa = nullptr;
VolInfoWFn orig_volinfow = nullptr;

bool
guid_key_a(LPCSTR name)
{
    return name && reinterpret_cast<std::uintptr_t>(name) > 0xFFFFu &&
           (_stricmp(name, "MachineGuid") == 0 || _stricmp(name, "HwProfileGuid") == 0);
}

bool
guid_key_w(LPCWSTR name)
{
    return name && reinterpret_cast<std::uintptr_t>(name) > 0xFFFFu &&
           (_wcsicmp(name, L"MachineGuid") == 0 || _wcsicmp(name, L"HwProfileGuid") == 0);
}

void
fresh_guid_a(char *buf, DWORD cap, std::uint32_t salt)
{
    if (!buf || cap < 37) {
        return;
    }
    const bool braced = (buf[0] == '{');
    const std::size_t need = braced ? 39u : 37u;
    if (cap < need) {
        return;
    }
    std::uint32_t s = g.seed ^ salt;
    unsigned char b[16]{};
    for (int i = 0; i < 16; ++i) {
        if ((i & 3) == 0) {
            roll(s);
        }
        b[i] = static_cast<unsigned char>(s >> ((i & 3) * 8));
    }
    b[6] = static_cast<unsigned char>((b[6] & 0x0Fu) | 0x40u);  // version 4
    b[8] = static_cast<unsigned char>((b[8] & 0x3Fu) | 0x80u);  // variant 1
    std::snprintf(buf, cap,
                  braced ? "{%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x}"
                         : "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
                  b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
                  b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
}

void
fresh_guid_w(wchar_t *buf, DWORD bytes, std::uint32_t salt)
{
    if (!buf || bytes < 37 * sizeof(wchar_t)) {
        return;
    }
    char tmp[48]{};
    if (buf[0] == L'{') {
        tmp[0] = '{';
    }
    fresh_guid_a(tmp, sizeof(tmp), salt);
    const std::size_t n = std::strlen(tmp);
    if ((n + 1) * sizeof(wchar_t) > bytes) {
        return;
    }
    for (std::size_t i = 0; i <= n; ++i) {
        buf[i] = static_cast<wchar_t>(tmp[i]);
    }
}

// SMBIOS type-1 structure: randomize the UUID at offset 8 with
// version/variant bits forced, leave the header bytes alone.
void
scramble_smbios(unsigned char *buf, std::size_t len)
{
    std::uint32_t tableLen = 0;

    if (!buf || len < 8) {
        return;
    }
    std::memcpy(&tableLen, buf + 4, sizeof(tableLen));
    unsigned char *p = buf + 8;
    unsigned char *end = p + std::min<std::size_t>(tableLen, len - 8);
    while (p + 4 <= end) {
        const std::size_t elen = p[1];
        unsigned char *scan;

        if (elen < 4 || p + elen > end) {
            break;
        }
        if (p[0] == 1 && elen >= 24) {   // system information structure
            std::uint32_t s = g.seed ^ 0xA511E9B3u;
            for (std::size_t i = 0; i < 16; ++i) {
                if ((i & 3) == 0) {
                    roll(s);
                }
                p[8 + i] = static_cast<unsigned char>(s >> ((i & 3) * 8));
            }
            p[14] = static_cast<unsigned char>((p[14] & 0x0Fu) | 0x40u);
            p[16] = static_cast<unsigned char>((p[16] & 0x3Fu) | 0x80u);
        }
        scan = p + elen;
        while (scan + 1 < end && (scan[0] != 0 || scan[1] != 0)) {
            ++scan;
        }
        if (scan + 1 >= end) {
            break;
        }
        p = scan + 2;
    }
}

UINT WINAPI
firmware_shim(DWORD provider, DWORD id, PVOID buf, DWORD len)
{
    const UINT got = g.firmware ? g.firmware(provider, id, buf, len) : 0;

    // 'RSMB' — the SMBIOS raw table fetch the fingerprinter uses.
    if (provider == 0x52534D42u && buf && got && got <= len) {
        scramble_smbios(static_cast<unsigned char *>(buf), got);
    }
    return got;
}

ULONG WINAPI
adapters_shim(ULONG family, ULONG flags, PVOID reserved,
              PIP_ADAPTER_ADDRESSES buf, PULONG size)
{
    const ULONG st = g.adapters
        ? g.adapters(family, flags, reserved, buf, size)
        : ERROR_INVALID_FUNCTION;
    const ULONG cap = size ? *size : 0;

    if (st != NO_ERROR || !buf || !size || cap == 0) {
        return st;
    }
    const auto lo = reinterpret_cast<std::uintptr_t>(buf);
    const auto hi = lo + cap;
    if (hi < lo) {
        return st;
    }
    PIP_ADAPTER_ADDRESSES cur = buf;
    for (std::uint32_t i = 0; cur && i < 256; ++i) {
        const auto at = reinterpret_cast<std::uintptr_t>(cur);
        if (at < lo || at > hi || hi - at < sizeof(IP_ADAPTER_ADDRESSES)) {
            break;
        }
        ULONG n = std::min<ULONG>(cur->PhysicalAddressLength, MAX_ADAPTER_ADDRESS_LENGTH);
        std::uint32_t s = g.seed ^ cur->IfIndex ^ (cur->Ipv6IfIndex << 16) ^
                          (0x9E3779B9u * (i + 1u));
        for (ULONG j = 0; j < n; ++j) {
            if ((j & 3) == 0) {
                roll(s);
            }
            cur->PhysicalAddress[j] = static_cast<unsigned char>(s >> ((j & 3) * 8));
        }
        if (n) {
            // locally administered unicast: bit1 set, bit0 clear.
            cur->PhysicalAddress[0] =
                static_cast<unsigned char>((cur->PhysicalAddress[0] | 2u) & 0xFEu);
        }
        cur = cur->Next;
    }
    return st;
}

LSTATUS WINAPI
regqa_shim(HKEY key, LPCSTR val, LPDWORD res, LPDWORD type, LPBYTE data, LPDWORD size)
{
    const LSTATUS st = orig_regqa
        ? orig_regqa(key, val, res, type, data, size)
        : ERROR_INVALID_FUNCTION;

    if (st == ERROR_SUCCESS && data && size && guid_key_a(val)) {
        fresh_guid_a(reinterpret_cast<char *>(data), *size, 0x4D475549u);
    }
    return st;
}

LSTATUS WINAPI
regqw_shim(HKEY key, LPCWSTR val, LPDWORD res, LPDWORD type, LPBYTE data, LPDWORD size)
{
    const LSTATUS st = orig_regqw
        ? orig_regqw(key, val, res, type, data, size)
        : ERROR_INVALID_FUNCTION;

    if (st == ERROR_SUCCESS && data && size && guid_key_w(val)) {
        fresh_guid_w(reinterpret_cast<wchar_t *>(data), *size, 0x4D475549u);
    }
    return st;
}

LSTATUS WINAPI
reggetw_shim(HKEY key, LPCWSTR sub, LPCWSTR val, DWORD flags,
             LPDWORD type, PVOID data, LPDWORD size)
{
    const LSTATUS st = orig_reggetw
        ? orig_reggetw(key, sub, val, flags, type, data, size)
        : ERROR_INVALID_FUNCTION;

    if (st == ERROR_SUCCESS && data && size && guid_key_w(val)) {
        fresh_guid_w(static_cast<wchar_t *>(data), *size, 0x4D475549u);
    }
    return st;
}

// volume serials: same stable-per-boot random on every query.
BOOL WINAPI
volinfoa_shim(LPCSTR root, LPSTR name, DWORD nameCch, LPDWORD serial,
              LPDWORD maxComp, LPDWORD flags, LPSTR fsName, DWORD fsCch)
{
    const BOOL r = orig_volinfoa
        ? orig_volinfoa(root, name, nameCch, serial, maxComp, flags, fsName, fsCch)
        : FALSE;

    if (serial && orig_volinfoa) {
        *serial = g.seed ^ 0x564F4C53u ^ (root ? static_cast<std::uint32_t>(*root) : 0u);
    }
    return r;
}

BOOL WINAPI
volinfow_shim(LPCWSTR root, LPWSTR name, DWORD nameCch, LPDWORD serial,
              LPDWORD maxComp, LPDWORD flags, LPWSTR fsName, DWORD fsCch)
{
    const BOOL r = orig_volinfow
        ? orig_volinfow(root, name, nameCch, serial, maxComp, flags, fsName, fsCch)
        : FALSE;

    if (serial && orig_volinfow) {
        *serial = g.seed ^ 0x564F4C53u ^ (root ? static_cast<std::uint32_t>(*root) : 0u);
    }
    return r;
}

} // namespace

bool
seed()
{
    if constexpr (!kSpoofHwid && !kSpoofId) {
        return true;
    }
    return BCryptGenRandom(nullptr, reinterpret_cast<PUCHAR>(&g.seed),
                           sizeof(g.seed), BCRYPT_USE_SYSTEM_PREFERRED_RNG) >= 0 &&
           g.seed != 0;
}

FARPROC
intercept(const char *mod, const char *fn, FARPROC addr)
{
    if constexpr (!kSpoofHwid) {
        return addr;
    } else {
        if (!fn || reinterpret_cast<std::uintptr_t>(fn) <= 0xFFFFu) {
            return addr;
        }
        if (std::strcmp(fn, "GetSystemFirmwareTable") == 0) {
            g.firmware = reinterpret_cast<FirmwareFn>(addr);
            return reinterpret_cast<FARPROC>(&firmware_shim);
        }
        if (std::strcmp(fn, "GetAdaptersAddresses") == 0) {
            g.adapters = reinterpret_cast<AdaptersFn>(addr);
            return reinterpret_cast<FARPROC>(&adapters_shim);
        }
        if (std::strcmp(fn, "RegQueryValueExA") == 0) {
            orig_regqa = reinterpret_cast<RegQExAFn>(addr);
            return reinterpret_cast<FARPROC>(&regqa_shim);
        }
        if (std::strcmp(fn, "RegQueryValueExW") == 0) {
            orig_regqw = reinterpret_cast<RegQExWFn>(addr);
            return reinterpret_cast<FARPROC>(&regqw_shim);
        }
        if (std::strcmp(fn, "RegGetValueW") == 0) {
            orig_reggetw = reinterpret_cast<RegGetWFn>(addr);
            return reinterpret_cast<FARPROC>(&reggetw_shim);
        }
        if (std::strcmp(fn, "GetVolumeInformationA") == 0) {
            orig_volinfoa = reinterpret_cast<VolInfoAFn>(addr);
            return reinterpret_cast<FARPROC>(&volinfoa_shim);
        }
        if (std::strcmp(fn, "GetVolumeInformationW") == 0) {
            orig_volinfow = reinterpret_cast<VolInfoWFn>(addr);
            return reinterpret_cast<FARPROC>(&volinfow_shim);
        }
        return addr;
    }
}

} // namespace flesh
} // namespace fem
