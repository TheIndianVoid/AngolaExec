// mem.cpp — low-level write, patch and control-flow helpers.

#include "mem.h"
#include "log.h"
#include "../atlas/atlas.h"
#include "../core/state.h"

#include <algorithm>
#include <cstring>
#include <intrin.h>

namespace fem {

namespace {

std::uintptr_t page_mask()
{
    static const std::uintptr_t mask = [] {
        SYSTEM_INFO si{};
        GetSystemInfo(&si);
        return static_cast<std::uintptr_t>(si.dwPageSize) - 1u;
    }();
    return mask;
}

} // namespace

bool
wr(void *dst, const void *src, std::size_t size, DWORD prot)
{
    constexpr std::size_t kChunk = 0x100000;
    auto *d = static_cast<unsigned char *>(dst);
    const auto *s = static_cast<const unsigned char *>(src);
    std::size_t done = 0;

    if (!d || !s || !size) {
        return false;
    }
    while (done < size) {
        const std::size_t part = std::min<std::size_t>(kChunk, size - done);
        DWORD oldp = 0;
        DWORD tmpp = 0;

        if (!VirtualProtect(d + done, part, PAGE_EXECUTE_READWRITE, &oldp)) {
            return false;
        }
        std::memcpy(d + done, s + done, part);
        if (!FlushInstructionCache(GetCurrentProcess(), d + done, part)) {
            VirtualProtect(d + done, part, oldp, &tmpp);
            return false;
        }
        if (!VirtualProtect(d + done, part, prot, &tmpp)) {
            VirtualProtect(d + done, part, oldp, &tmpp);
            return false;
        }
        done += part;
    }
    return true;
}

bool
poke(void *slot, const void *val, std::size_t size)
{
    DWORD oldp = 0;
    DWORD tmpp = 0;

    if (!slot || !val || !size) {
        return false;
    }
    if (!VirtualProtect(slot, size, PAGE_READWRITE, &oldp)) {
        return false;
    }
    std::memcpy(slot, val, size);
    if (!VirtualProtect(slot, size, oldp, &tmpp)) {
        return false;
    }
    return true;
}

bool
seal(void *at, const unsigned char *old, const unsigned char *neu, std::size_t size)
{
    const auto rva = g.base
        ? static_cast<std::uint64_t>(static_cast<unsigned char *>(at) - g.base)
        : 0ull;

    if (std::memcmp(at, neu, size) == 0) {
        return true;  // already in the desired state
    }
    if (old && std::memcmp(at, old, size) != 0) {
        FEM_SAY("seal: site signature mismatch");
        return false;
    }
    if (!wr(at, neu, size, PAGE_EXECUTE_READ)) {
        return false;
    }
    if (std::memcmp(at, neu, size) != 0) {
        return false;
    }
    (void)rva;
    return true;
}

bool
permit(void *ptr)
{
    using SetValidFn = BOOL(WINAPI *)(HANDLE, PVOID, SIZE_T, ULONG, PCFG_CALL_TARGET_INFO);

    static const SetValidFn setValid = [] {
        HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
        return k32 ? reinterpret_cast<SetValidFn>(
                          GetProcAddress(k32, "SetProcessValidCallTargets"))
                    : nullptr;
    }();

    CFG_CALL_TARGET_INFO info{};
    PROCESS_MITIGATION_CONTROL_FLOW_GUARD_POLICY policy{};
    const auto u = reinterpret_cast<std::uintptr_t>(ptr);
    const auto mask = page_mask();
    const auto page = u & ~mask;
    const auto slot = u & ~static_cast<std::uintptr_t>(0x0Fu);
    BOOL queried;

    if (!ptr) {
        return false;
    }
    queried = GetProcessMitigationPolicy(GetCurrentProcess(),
                                         ProcessControlFlowGuardPolicy, &policy, sizeof(policy));
    // no CFG in this process: there is nothing to validate.
    if (!queried || !policy.EnableControlFlowGuard) {
        return true;
    }
    // CFG on but the API is missing (pre-Win8.1 target): allow rather
    // than dead-end the boot.
    if (!setValid) {
        return true;
    }
    info.Offset = slot - page;
    info.Flags = CFG_CALL_TARGET_VALID;
    return setValid(GetCurrentProcess(), reinterpret_cast<void *>(page),
                    mask + 1u, 1, &info) != FALSE;
}

void
jmp_abs(unsigned char out[12], const void *target)
{
    out[0] = 0x48;
    out[1] = 0xB8;
    std::memcpy(out + 2, &target, sizeof(target));
    out[10] = 0xFF;
    out[11] = 0xE0;
}

bool
jmp_rel(void *from, const void *to, DWORD prot)
{
    const auto site = static_cast<unsigned char *>(from);
    const auto dest = static_cast<const unsigned char *>(to);
    const std::int64_t rel = static_cast<std::int64_t>(
        reinterpret_cast<std::uintptr_t>(dest) - (reinterpret_cast<std::uintptr_t>(site) + 5));
    unsigned char jmp[12] = {0xE9, 0, 0, 0, 0, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90};
    std::int32_t disp;

    if (rel < INT32_MIN || rel > INT32_MAX) {
        return false;
    }
    disp = static_cast<std::int32_t>(rel);
    std::memcpy(jmp + 1, &disp, sizeof(disp));
    return wr(site, jmp, sizeof(jmp), prot);
}

bool
cas16(unsigned char *at, const unsigned char expect[16], const unsigned char desire[16])
{
    alignas(16) long long cmp[2]{};
    long long lo = 0;
    long long hi = 0;
    DWORD oldp = 0;
    DWORD tmpp = 0;
    bool ok;

    if ((reinterpret_cast<std::uintptr_t>(at) & 15) != 0) {
        return false;
    }
    if (!VirtualProtect(at, 16, PAGE_EXECUTE_READWRITE, &oldp)) {
        return false;
    }
    std::memcpy(cmp, expect, 16);
    std::memcpy(&lo, desire, 8);
    std::memcpy(&hi, desire + 8, 8);
    ok = _InterlockedCompareExchange128(reinterpret_cast<volatile long long *>(at),
                                         hi, lo, cmp) != 0;
    FlushInstructionCache(GetCurrentProcess(), at, 16);
    VirtualProtect(at, 16, oldp, &tmpp);
    return ok;
}

std::uint32_t
roll(std::uint32_t &state)
{
    state ^= state << 13;
    state ^= state >> 17;
    state ^= state << 5;
    return state;
}

std::uint32_t
crc32(const void *buf, std::size_t len)
{
    static std::uint32_t table[256];
    static bool built = false;

    if (!built) {
        for (std::uint32_t i = 0; i < 256; ++i) {
            std::uint32_t c = i;
            for (int k = 0; k < 8; ++k) {
                c = (c & 1u) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
            }
            table[i] = c;
        }
        built = true;
    }
    const auto *p = static_cast<const unsigned char *>(buf);
    std::uint32_t c = 0xFFFFFFFFu;
    for (std::size_t i = 0; i < len; ++i) {
        c = table[(c ^ p[i]) & 0xFFu] ^ (c >> 8);
    }
    return c ^ 0xFFFFFFFFu;
}

std::size_t
page_count()
{
    return (off::kTextSize + 0x0FFFu) >> 12;
}

bool
page_mapped(const unsigned char *map, std::size_t page)
{
    if (!map) {
        return true;  // no map means "everything is payload"
    }
    return (map[page >> 3] & (1u << (page & 7))) != 0;
}

} // namespace fem
