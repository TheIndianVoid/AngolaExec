// liftoff.cpp — the boot sequence.
//
// order is load-bearing:
//   DllMain -> ignite(): verify, unpack, muzzle, rebuild IAT, hijack EP
//   OS      -> fires the exe TLS callbacks (watchdogs, now defanged)
//   EP      -> entry(): scrub, re-fire TLS with THREAD_ATTACH, arm the
//             VEH, hook the identity writer, redirect, transfer

#include "liftoff.h"
#include "../atlas/atlas.h"
#include "../conf/tune.h"
#include "../kit/mem.h"
#include "../kit/log.h"
#include "../core/state.h"
#include "../vault/vault.h"
#include "../vault/graft.h"
#include "../vault/lattice.h"
#include "../fang/muzzle.h"
#include "../fang/forge.h"
#include "../fang/answers.h"
#include "../skin/vanish.h"
#include "../skin/flesh.h"
#include "../skin/mask.h"

#include <cstdio>
#include <intrin.h>
#include <cstring>

namespace fem {

namespace {

using TlsFn = void(NTAPI *)(void *, DWORD, void *);
using EpFn = DWORD(WINAPI *)();

bool
verify_image()
{
    auto *dos = reinterpret_cast<const IMAGE_DOS_HEADER *>(g.base);

    if (!g.base || dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0) {
        FEM_SAY("verify: dos header bad");
        return false;
    }
    auto *nt = reinterpret_cast<const IMAGE_NT_HEADERS64 *>(g.base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        FEM_SAY("verify: nt header bad");
        return false;
    }
    // the proven check: this build's optional header is intact.
    if (nt->OptionalHeader.SizeOfImage != off::kImageSize ||
        nt->OptionalHeader.AddressOfEntryPoint != off::kEpOrig) {
        FEM_SAY("verify: image size or entrypoint mismatch");
        return false;
    }
    // note: the tempest stub at kEpOrig is a runtime-stamped artifact —
    // the on-disk bytes are raw padding until a loader writes them, so
    // there is nothing to shape-check here.
    return true;
}

// walk the current stack and repoint any saved reference to the old
// entry so a later re-entry lands on the redirect site instead.
bool
stack_swap(void *old, void *neu)
{
    const auto a = reinterpret_cast<std::uintptr_t>(old);
    const auto b = reinterpret_cast<std::uintptr_t>(neu);
    auto cur = reinterpret_cast<std::uintptr_t>(_AddressOfReturnAddress());
    const auto top = __readgsqword(0x08);
    unsigned int hits = 0;

    cur = (cur + sizeof(std::uintptr_t) - 1u) & ~(sizeof(std::uintptr_t) - 1u);
    if (!a || !b || !top || cur >= top || top - cur > 0x1000000u) {
        return false;
    }
    for (auto *p = reinterpret_cast<std::uintptr_t *>(cur); p < reinterpret_cast<std::uintptr_t *>(top); ++p) {
        if (*p != a) {
            continue;
        }
        *p = b;
        ++hits;
    }
    _mm_mfence();
    return hits != 0;
}

} // namespace

bool
ignite()
{
    vault::Vault v;

    if (!verify_image()) {
        FEM_SAY("FAIL verify");
        return false;
    }
    FEM_SAY("ok verify");
    if (!flesh::seed()) {
        FEM_SAY("FAIL seed");
        return false;
    }
    FEM_SAY("ok seed");
    if (!fem::vault::open(v)) {
        FEM_SAY("FAIL vault");
        return false;
    }
    FEM_SAY("ok vault");
    if (!graft::sew(v)) {
        FEM_SAY("FAIL graft");
        return false;
    }
    FEM_SAY("ok graft");
    if (!graft::sections()) {
        FEM_SAY("FAIL sections");
        return false;
    }
    FEM_SAY("ok sections");
    if (!muzzle::silence_all()) {
        FEM_SAY("FAIL muzzle");
        return false;
    }
    FEM_SAY("ok muzzle");
    if (!lattice::weave()) {
        FEM_SAY("FAIL lattice");
        return false;
    }
    FEM_SAY("ok lattice");
    if (!answers::prime()) {
        FEM_SAY("FAIL answers");
        return false;
    }
    FEM_SAY("ok answers");
    QueryPerformanceCounter(&g.t1);

    // fresh session token into the mux slot — the client's freshness
    // check reads this and the proven reference writes it every boot.
    {
        std::uint64_t tok = 0;
        if (BCryptGenRandom(nullptr, reinterpret_cast<PUCHAR>(&tok), sizeof(tok),
                            BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0 || tok == 0) {
            FEM_SAY("FAIL token");
            return false;
        }
        *reinterpret_cast<volatile std::uint64_t *>(g.base + off::kMux) = tok;
    }
    FEM_SAY("ok token");

    // exception directory online before any code can throw through it.
    if (!RtlAddFunctionTable(reinterpret_cast<PRUNTIME_FUNCTION>(g.base + off::kRuntime),
                             off::kRtCount, reinterpret_cast<DWORD64>(g.base))) {
        FEM_SAY("FAIL functiontable");
        return false;
    }
    FEM_SAY("ok functiontable");

    // take the entrypoint: mov rax, <entry>; jmp rax — same 12 bytes
    // the packer's stub occupied, so no page layout moves.
    unsigned char jmp[12];
    jmp_abs(jmp, reinterpret_cast<const void *>(&entry));
    if (!wr(g.base + off::kEpOrig, jmp, sizeof(jmp), PAGE_EXECUTE_READ)) {
        FEM_SAY("FAIL ephijack");
        return false;
    }
    if (!permit(g.base + off::kEpOrig)) {
        FEM_SAY("FAIL ep-cfg");
        return false;
    }
    FEM_SAY("ok ephijack");
    return true;
}

DWORD WINAPI
entry()
{
    static LONG once = 0;
    EpFn client;
    DWORD code = 0;

    if (InterlockedCompareExchange(&once, 1, 0) != 0) {
        // a second arrival slides straight into the client; the site
        // redirect below already covers the normal re-entry path.
        FEM_SAY("entry again");
        client = reinterpret_cast<EpFn>(g.base + off::kEpNew);
        __try {
            return client();
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            return GetExceptionCode();
        }
    }
    FEM_SAY("entry");

    vanish::peb_scrub();

    // the packer's unpacker fires these with THREAD_ATTACH on the
    // main thread; the client's boot expects their side effects.
    for (const std::uint32_t rva : off::kTls) {
        if (!rva) {
            continue;
        }
        reinterpret_cast<TlsFn>(g.base + rva)(g.base, DLL_THREAD_ATTACH, nullptr);
    }
    FEM_SAY("ok tls");

    if (!mask::hook()) {
        FEM_SAY("FAIL mask");
        return ERROR_DLL_INIT_FAILED;
    }
    FEM_SAY("ok mask");
    if (!forge::arm()) {
        FEM_SAY("FAIL forge");
        mask::unhook();
        return ERROR_DLL_INIT_FAILED;
    }
    FEM_SAY("ok forge");

    // load the executor module while all defenses are live.
    // vanish already knows kHelperName and will hide it from probes.
    {
        HMODULE hmod = LoadLibraryW(kHelperName);
        if (hmod) {
            auto *info = reinterpret_cast<const unsigned char *>(hmod);
            auto *dh   = reinterpret_cast<const IMAGE_DOS_HEADER *>(info);
            if (dh->e_magic == IMAGE_DOS_SIGNATURE) {
                auto *nt = reinterpret_cast<const IMAGE_NT_HEADERS64 *>(
                    info + dh->e_lfanew);
                g.modBase = reinterpret_cast<std::uintptr_t>(hmod);
                g.modSize = nt->OptionalHeader.SizeOfImage;
            }
            FEM_SAY("ok module");
        } else {
            FEM_SAY("module absent — executor disabled");
        }
    }

    // hyperion's canary thread never runs under the emulator, so the main
    // thread arms an inert execute breakpoint itself: any context sampler
    // (the anti-debug census included) sees an armed DR set, and the
    // anchor sits in a non-executable section so it can never fire.
    if (!vanish::arm_canary()) {
        FEM_SAY("FAIL canary");
    } else {
        FEM_SAY("ok canary");
    }

    // redirect: patch the pre-stub site so the entry region now
    // jumps directly to the real client main, poison the tail of the
    // stub we replaced so nothing can re-enter our entry by accident,
    // then fix any saved entry references on this stack.
    {
        static constexpr unsigned char kTail[4] = {0xCC, 0xCC, 0xCC, 0xCC};
        auto *old = g.base + off::kEpOrig;
        auto *site = old - 4;
        if (!jmp_rel(site, g.base + off::kEpNew, PAGE_EXECUTE_READ) ||
            !permit(site)) {
            FEM_SAY("FAIL redirect");
            forge::disarm();
            mask::unhook();
            return ERROR_DLL_INIT_FAILED;
        }
        if (!wr(old + 8, kTail, sizeof(kTail), PAGE_EXECUTE_READ)) {
            FEM_SAY("entry: tail poison failed");
        }
        stack_swap(old, site);
    }
    FEM_SAY("ok redirect");

    client = reinterpret_cast<EpFn>(g.base + off::kEpNew);
    FEM_SAY("client launch");
    __try {
        code = client();
        FEM_SAY("client returned");
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        const DWORD ec = GetExceptionCode();
        char b[64];
        std::snprintf(b, sizeof(b), "client exception 0x%08lX",
                      static_cast<unsigned long>(ec));
        FEM_SAY(b);
        return ec;
    }
    {
        char b[64];
        std::snprintf(b, sizeof(b), "client exit %lu",
                      static_cast<unsigned long>(code));
        FEM_SAY(b);
    }
    return code;
}

void
unwind()
{
    forge::disarm();
    mask::unhook();
}

} // namespace fem
