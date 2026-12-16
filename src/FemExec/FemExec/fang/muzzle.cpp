// muzzle.cpp — the static patch set for build a6be0dc9d0dd480e.
//
// synced against the proven-working reference: the muzzle is MINIMAL.
// png + lua + tray + proxy. nothing else — the working reference proves
// the client boots without touching the yara stack, the scanner, the
// hook-list wake, the kill sites, or the codecvt gate, and every extra
// patched byte is a deviation a client-side integrity sweep could flag.
//
// order matters: silence_all() runs after graft::sew() so the patches
// land on the freshly written plaintext, never on the disk ciphertext.

#include "muzzle.h"
#include "../atlas/atlas.h"
#include "../kit/mem.h"
#include "../kit/log.h"
#include "../core/state.h"

#include <cstring>

namespace fem {
namespace muzzle {

namespace {

int g_silent = 0;

} // namespace

bool
silence_all()
{
    // --- png capability: the length check becomes a constant 7 --------

    if (!seal(g.base + off::kPng, off::kPngOld, off::kPngNew, sizeof(off::kPngOld))) {
        FEM_SAY("FAIL muzzle: png site moved");
        return false;
    }
    FEM_SAY("muzzle: png sealed");
    ++g_silent;

    // --- lua gate --------------------------------------------------------

    if (!seal(g.base + off::kLua, off::kLuaOld, off::kLuaNew, sizeof(off::kLuaOld))) {
        FEM_SAY("FAIL muzzle: lua gate site moved");
        return false;
    }
    FEM_SAY("muzzle: lua sealed");
    ++g_silent;

    // --- watchdog tray: no spawn, forced close path ---------------------

    if (!seal(g.base + off::kTraySpawn, off::kTraySpawnOld,
              off::kTraySpawnNew, sizeof(off::kTraySpawnOld))) {
        FEM_SAY("FAIL muzzle: tray spawn site moved");
        return false;
    }
    FEM_SAY("muzzle: tray spawn sealed");
    if (!seal(g.base + off::kTrayClose, off::kTrayCloseOld,
              off::kTrayCloseNew, sizeof(off::kTrayCloseOld))) {
        FEM_SAY("FAIL muzzle: tray close site moved");
        return false;
    }
    FEM_SAY("muzzle: tray close sealed");
    g_silent += 2;

    // --- yara: entry stub with null-check and explicit result zeroing ------
    // the caller's [rdx+4] and [rdx+8] fields are both cleared before the
    // ret (and rdx=null is skipped, not faulted on), so no stale buffer
    // state can ever read as "matches found".

    if (!seal(g.base + off::kScanner, off::kYaraScanOld,
              off::kYaraScanNew, sizeof(off::kYaraScanNew))) {
        FEM_SAY("FAIL muzzle: yara entry moved");
        return false;
    }
    FEM_SAY("muzzle: yara sealed");
    ++g_silent;

    // --- tattletale reporter: silenced ------------------------------------

    if (!seal(g.base + off::kTattletale, off::kTattletaleOld,
              off::kTattletaleNew, sizeof(off::kTattletaleNew))) {
        FEM_SAY("FAIL muzzle: tattletale moved");
        return false;
    }
    FEM_SAY("muzzle: tattletale sealed");
    ++g_silent;

    // --- QoS: empty-batch emulation ----------------------------------------
    // the size and fetch gates return zero; the client's own je logic then
    // skips the serialize/fetch blocks. the memory-status readers return
    // nothing. the scheduler, serializer, consumer and exec keep ticking
    // on an empty pipeline, and the flush faults are answered by the forge.

    if (!seal(g.base + off::kQosSizeCall, off::kQosSizeCallOld,
              off::kKill5, sizeof(off::kKill5))) {
        FEM_SAY("FAIL muzzle: qos size gate moved");
        return false;
    }
    FEM_SAY("muzzle: qos size gate sealed");
    if (!seal(g.base + off::kQosFetchCall, off::kQosFetchCallOld,
              off::kKill5, sizeof(off::kKill5))) {
        FEM_SAY("FAIL muzzle: qos fetch gate moved");
        return false;
    }
    FEM_SAY("muzzle: qos fetch gate sealed");
    if (!seal(g.base + off::kQosMemStatus, off::kQosMemStatusOld,
              off::kRet0, sizeof(off::kRet0))) {
        FEM_SAY("FAIL muzzle: qos mem status moved");
        return false;
    }
    FEM_SAY("muzzle: qos mem status sealed");
    if (!seal(g.base + off::kQosMemStatusDetail, off::kQosMemStatusDetailOld,
              off::kRet0, sizeof(off::kRet0))) {
        FEM_SAY("FAIL muzzle: qos mem status detail moved");
        return false;
    }
    FEM_SAY("muzzle: qos mem status detail sealed");
    g_silent += 4;

    // --- detection termination kill ---------------------------------------
    // sub_51216E0 is the first detection check inside sub_511FE10. if it
    // returns non-zero, Hyperion reports a detection and calls
    // TerminateProcess(0xC0000005) - this is the Error 268 kick path.
    // patch to xor eax, eax; ret so it always reports clean.

    if (!seal(g.base + off::kDtcCheck0, off::kDtcCheck0Old,
              off::kDtcCheck0New, sizeof(off::kDtcCheck0Old))) {
        FEM_SAY("FAIL muzzle: dtc check0 moved");
        return false;
    }
    FEM_SAY("muzzle: dtc check0 sealed");
    ++g_silent;

    // --- detection reporter kill ------------------------------------------
    // sub_5136970 is the central Byfron detection-event writer. patch first
    // byte to C3 (ret) so the function returns immediately. any event write
    // that would set a luau_dtc flag (vm execution / c-call hook / corrupted
    // bytecode) is silently dropped.

    if (!seal(g.base + off::kDtcReport, off::kDtcReportOld,
              off::kDtcReportNew, sizeof(off::kDtcReportOld))) {
        FEM_SAY("FAIL muzzle: dtc reporter moved");
        return false;
    }
    FEM_SAY("muzzle: dtc reporter sealed");
    ++g_silent;

    // --- secondary detection reporter kill --------------------------------
    // sub_5122E40 is the event-ID reporter (takes IDs 1/2/4/5/16).
    // same treatment: patch to immediate return so no events land.

    if (!seal(g.base + off::kDtcEventRpt, off::kDtcEventRptOld,
              off::kDtcEventRptNew, sizeof(off::kDtcEventRptOld))) {
        FEM_SAY("FAIL muzzle: dtc event rpt moved");
        return false;
    }
    FEM_SAY("muzzle: dtc event rpt sealed");
    ++g_silent;

    // --- proxy flag: force the "no proxy" state ---------------------------

    {
        auto *p = g.base + off::kProxy;
        const unsigned char cur = *p;
        if (cur > 1u) {
            FEM_SAY("FAIL muzzle: proxy flag out of range");
            return false;
        }
        const unsigned char zero = 0;
        if (!poke(p, &zero, 1)) {
            FEM_SAY("FAIL muzzle: proxy poke");
            return false;
        }
        FEM_SAY("muzzle: proxy cleared");
        ++g_silent;
    }

    return true;
}

std::size_t
silent_sites()
{
    return static_cast<std::size_t>(g_silent);
}

} // namespace muzzle
} // namespace fem
