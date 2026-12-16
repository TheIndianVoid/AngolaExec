// forge.cpp — fault-service dispatch.
//
// hyperion's services are `call [slot]` where the slot holds a small
// negative number: the call faults, the packer's VEH forges a return
// value, and the caller resumes at the site after the call (whose
// prolog is a jmp over the failure constant). we are that VEH.

#include "forge.h"
#include "answers.h"
#include "../atlas/atlas.h"
#include "../kit/log.h"
#include "../core/state.h"

#include <cstring>

namespace fem {
namespace forge {

namespace {

bool
in_text(std::uintptr_t addr)
{
    const auto lo = reinterpret_cast<std::uintptr_t>(g.base) + off::kTextRva;
    return addr >= lo && addr - lo < off::kTextMap;
}

} // namespace

LONG CALLBACK
veh(PEXCEPTION_POINTERS ep)
{
    if (!ep || !ep->ExceptionRecord || !ep->ContextRecord) {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION) {
        return EXCEPTION_CONTINUE_SEARCH;
    }

    const auto fault = reinterpret_cast<std::int64_t>(ep->ExceptionRecord->ExceptionAddress);
    // service ids live in the last page of the address space; the gate
    // matches the packer's own matcher (kTrapFaultLow = -0x1000).
    if (fault > -1 || fault < static_cast<std::int64_t>(off::kTrapFaultLow)) {
        return EXCEPTION_CONTINUE_SEARCH;   // not a service id
    }

    CONTEXT *cx = ep->ContextRecord;
    const auto ret = *reinterpret_cast<std::uintptr_t *>(cx->Rsp);
    if (!in_text(ret)) {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    if (std::memcmp(reinterpret_cast<const void *>(ret),
                    off::kFaultProlog, sizeof(off::kFaultProlog)) != 0) {
        return EXCEPTION_CONTINUE_SEARCH;
    }

    const auto retRva = static_cast<std::uint64_t>(ret - reinterpret_cast<std::uintptr_t>(g.base));
    for (const off::SvcRule &rule : off::kSvc) {
        std::uint64_t statusOverride = 1;
        bool ok;

        if (static_cast<std::uintptr_t>(fault) != rule.Fault || retRva != rule.Ret) {
            continue;
        }
        if (rule.MatchRcx && cx->Rcx != rule.Rcx) {
            continue;
        }
        ok = answers::serve(rule.Kind, cx, &statusOverride);
        if (rule.Kind == off::SvcKind::Records) {
            // the service id must not leak into the caller's continuation.
            // verified in the stub disassembly: after the call it only does
            // jmp / add rsp / ret, so rcx is dead here and zeroing is safe.
            cx->Rcx = 0;
        }
        cx->Rax = ok ? rule.OkRax : statusOverride;
        cx->Rip = *reinterpret_cast<std::uintptr_t *>(cx->Rsp);
        cx->Rsp += sizeof(std::uintptr_t);
        return EXCEPTION_CONTINUE_EXECUTION;
    }

    // unknown service id in the small-negative range: keep the client
    // moving with the individual fallbacks the original dispatch has.
    {
        const auto f = static_cast<std::int64_t>(fault);
        if (f >= -64 && f <= -1) {
            std::uint64_t raxVal = 0;
            if (f == -2) {
                raxVal = answers::attest(cx);
            } else if (f == -12) {
                answers::timing(cx);
            } else if (f == -9) {
                answers::banner(cx);
            }
            cx->Rax = raxVal;
            cx->Rip = *reinterpret_cast<std::uintptr_t *>(cx->Rsp);
            cx->Rsp += sizeof(std::uintptr_t);
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

bool
arm()
{
    if (g.veh) {
        return true;
    }
    g.veh = AddVectoredExceptionHandler(1, veh);
    return g.veh != nullptr;
}

void
disarm()
{
    if (g.veh) {
        RemoveVectoredExceptionHandler(g.veh);
        g.veh = nullptr;
    }
}

} // namespace forge
} // namespace fem
