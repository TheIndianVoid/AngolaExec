// mask.cpp — account identity: BTID / UserID strings leave the client
// looking like a fresh account on a fresh machine, every boot.
//
// the hook is a 16-byte CAS detour over a clean prologue boundary;
// the trampoline replays those exact bytes and jumps back, so the
// original writer is never re-entered mid-instruction.

#include "mask.h"
#include "../atlas/atlas.h"
#include "../kit/mem.h"
#include "../kit/log.h"
#include "../core/state.h"
#include "../conf/tune.h"

#include <cstring>
#include <string_view>

namespace fem {
namespace mask {

namespace {

struct StrView {
    const char *Ptr;
    std::size_t Len;
};

using IdFn = std::uintptr_t (*)(void *, const StrView *, const StrView *, unsigned char);

// the hook arena rides inside our own .text (see vpad.asm): file-backed
// executable memory, so no anonymous RX page ever exists in the process.
extern "C" const unsigned char g_HookArena[];

unsigned char g_slot[16];      // current (hooked) bytes
unsigned char g_pris[16];      // original bytes
bool g_live = false;
void *g_tramp = nullptr;
IdFn g_orig = nullptr;

constexpr std::size_t kTrampSize = off::kIdPro + 14;

bool
tramp_build(unsigned char *at)
{
    unsigned char code[64]{};
    const auto resume = reinterpret_cast<std::uintptr_t>(at + off::kIdPro);

    if (off::kIdPro + 14 > sizeof(code)) {
        return false;
    }
    std::memcpy(code, at, off::kIdPro);
    code[off::kIdPro] = 0xFF;
    code[off::kIdPro + 1] = 0x25;
    std::memcpy(code + off::kIdPro + 6, &resume, sizeof(resume));

    g_tramp = const_cast<unsigned char *>(g_HookArena);
    DWORD oldp = 0;
    if (!VirtualProtect(g_tramp, kTrampSize, PAGE_EXECUTE_READWRITE, &oldp)) {
        g_tramp = nullptr;
        return false;
    }
    std::memcpy(g_tramp, code, kTrampSize);
    DWORD tmpp = 0;
    if (!VirtualProtect(g_tramp, kTrampSize, PAGE_EXECUTE_READ, &tmpp)) {
        g_tramp = nullptr;
        return false;
    }
    FlushInstructionCache(GetCurrentProcess(), g_tramp, kTrampSize);
    return true;
}

void
tramp_free()
{
    // the arena belongs to the image: nothing to release.
    g_tramp = nullptr;
    g_orig = nullptr;
}

bool
sv_is(const StrView *s, std::string_view v)
{
    return s && s->Ptr && s->Len == v.size() &&
           std::memcmp(s->Ptr, v.data(), v.size()) == 0;
}

// 1 = browser-tracker family, 2 = account-user family, 0 = leave alone.
unsigned int
key_kind(const StrView *key)
{
    if (!key || !key->Ptr || !key->Len) {
        return 0;
    }
    switch (key->Len) {
    case 10:
        if (sv_is(key, "cookieBTID") || sv_is(key, "CookieBTID")) {
            return 1;
        }
        break;
    case 14:
        if (sv_is(key, "AppStorageBTID")) {
            return 1;
        }
        if (sv_is(key, "PreLoginUserID")) {
            return 2;
        }
        break;
    case 15:
        if (sv_is(key, "PostLoginUserID")) {
            return 2;
        }
        break;
    case 16:
        if (sv_is(key, "browserTrackerId")) {
            return 1;
        }
        break;
    case 17:
        if (sv_is(key, "protocolStringBTID")) {
            return 1;
        }
        break;
    default:
        break;
    }
    return 0;
}

std::uintptr_t
id_shim(void *obj, const StrView *key, const StrView *val, unsigned char flags)
{
    const unsigned int kind = key_kind(key);
    char buf[512]{};
    StrView spoof;

    if (!g_orig || !kind || !val || !val->Ptr || !val->Len || val->Len > sizeof(buf)) {
        return g_orig ? g_orig(obj, key, val, flags) : 0;
    }

    // scramble preserving character class: digits stay digits, hex
    // stays hex, letters stay letters — the value's shape survives.
    std::uint32_t state = g.seed ^
                          (kind == 1 ? 0x6C8E9CF5u : 0xA37F41D9u) ^
                          static_cast<std::uint32_t>(val->Len * 0x9E3779B9u);
    for (std::size_t i = 0; i < val->Len; ++i) {
        const unsigned char c = static_cast<unsigned char>(val->Ptr[i]);
        const std::uint32_t r = roll(state);

        if (c >= '0' && c <= '9') {
            buf[i] = static_cast<char>('0' + r % 10u);
        } else if (c >= 'a' && c <= 'f') {
            buf[i] = static_cast<char>('a' + r % 6u);
        } else if (c >= 'A' && c <= 'F') {
            buf[i] = static_cast<char>('A' + r % 6u);
        } else if (c >= 'a' && c <= 'z') {
            buf[i] = static_cast<char>('a' + r % 26u);
        } else if (c >= 'A' && c <= 'Z') {
            buf[i] = static_cast<char>('A' + r % 26u);
        } else {
            buf[i] = static_cast<char>(c);
        }
    }
    // never hand the client a value that starts with '0' when the
    // original did not — some parsers treat that as a format error.
    if (val->Ptr[0] >= '1' && val->Ptr[0] <= '9' && buf[0] == '0') {
        buf[0] = static_cast<char>('1' + roll(state) % 9u);
    }
    spoof = {buf, val->Len};
    return g_orig(obj, key, &spoof, flags);
}

} // namespace

bool
hook()
{
    if constexpr (!kSpoofId) {
        return true;
    } else {
        auto *at = g.base + off::kIdJson;

        if (std::memcmp(at, off::kIdSig, sizeof(off::kIdSig)) != 0) {
            FEM_SAY("mask: identity writer signature moved");
            return false;
        }
        if (!tramp_build(at)) {
            return false;
        }
        g_orig = reinterpret_cast<IdFn>(g_tramp);

        std::memcpy(g_pris, at, sizeof(g_pris));
        std::memcpy(g_slot, at, sizeof(g_slot));
        // 14-byte detour: ff 25 00 00 00 00 <abs64> — the rel32 MUST be
        // zeroed or the original prologue bytes become the displacement
        // and the jmp dereferences a wild pointer.
        g_slot[0] = 0xFF;
        g_slot[1] = 0x25;
        g_slot[2] = 0x00;
        g_slot[3] = 0x00;
        g_slot[4] = 0x00;
        g_slot[5] = 0x00;
        {
            const auto dest = reinterpret_cast<std::uintptr_t>(&id_shim);
            std::memcpy(g_slot + 6, &dest, sizeof(dest));
        }
        if (!cas16(at, g_pris, g_slot)) {
            tramp_free();
            FEM_SAY("mask: CAS lost the race");
            return false;
        }
        // the trampoline lives inside our own image: it is ordinary
        // file-backed .text now, so it must NOT be reported as hidden
        // (that would make the probes lie about our own module pages).
        g.trampBase = 0;
        g.trampSize = 0;
        g_live = true;
        return true;
    }
}

void
unhook()
{
    if (!g_live) {
        return;
    }
    auto *at = g.base + off::kIdJson;
    cas16(at, g_slot, g_pris);
    g_live = false;
    g.trampBase = 0;
    g.trampSize = 0;
    tramp_free();
}

} // namespace mask
} // namespace fem
