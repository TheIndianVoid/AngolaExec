// atlas.h — build-locked offsets for the FemExec hyperion emulator.
// target build: version-70bb79661b974de9.
// synced against IDA pattern-match on the decrypted dump.
// all RVAs are relative to RobloxPlayerBeta.exe's preferred load base.

#pragma once

#include <cstddef>
#include <cstdint>

namespace off {

struct Import {
    const char *Mod;
    const char *Fn;
    std::uint32_t Rva;
};

// --- entrypoints / sections ------------------------------------------------

inline constexpr std::uint32_t kImageSize = 0x0A07E000u;  // version-70bb79661b974de9 (raw SizeOfImage; decrypted is 0x0A087000)
inline constexpr std::uint32_t kEpOrig   = 0x0A07C004u;  // hijacked EP, inside tempest
inline constexpr std::uint32_t kEpNew    = 0x063C8C70u;  // real client main (post-unpack; hyperion dump restored_entry)
inline constexpr std::uint32_t kRuntime  = 0x09B66000u;  // exception directory base
inline constexpr std::uint32_t kRtCount  = 0x00042508u;  // RUNTIME_FUNCTION entries

inline constexpr std::uint32_t kMux     = 0x0897C6D8u; // u64 token slot (hyperion dump mux_rva)
inline constexpr std::uint32_t kProxy   = 0x085F3960u; // proxy flag byte (r12b cmp+store pair found)
inline constexpr std::uint32_t kPng     = 0x04D67D52u; // png capability fn (patched)
inline constexpr std::uint32_t kLua     = 0x01FACF40u; // lua state gate (patched) - reads [rcx+0x1668]
inline constexpr std::uint32_t kIdJson  = 0x034D53F0u; // identity json writer (hooked)

// sites the proven reference leaves alone (zeroed / intel-only):
inline constexpr std::uint32_t kYara     = 0u;
inline constexpr std::uint32_t kYaraIn   = 0u;
inline constexpr std::uint32_t kYaraFree = 0u;
inline constexpr std::uint32_t kPkt      = 0u;

inline constexpr std::uint32_t kTraySpawn = 0x007DDA82u;
inline constexpr std::uint32_t kTrayClose = 0x007A0FB8u;

// detection termination kill: sub_51216E0 (new RVA 0x53C5EE0) is the FIRST
// detection check called inside the orchestrator. if it returns non-zero,
// Hyperion reports a detection then TerminateProcess(0xC0000005) -> this
// is the "Error 268" kick path. patch to `xor eax, eax; ret`.
inline constexpr std::uint32_t kDtcCheck0 = 0x053C5EE0u;
inline constexpr unsigned char kDtcCheck0Old[3] = {
    0x48, 0x83, 0xEC,
};
inline constexpr unsigned char kDtcCheck0New[3] = {
    0x31, 0xC0, 0xC3,
};

// detection reporter kill: sub_5136970 (new RVA 0x53DB150). central
// detection-event writer. patch first byte to C3 (ret) so events are
// silently dropped.
inline constexpr std::uint32_t kDtcReport = 0x053DB150u;
inline constexpr unsigned char kDtcReportOld[1] = {
    0x48,
};
inline constexpr unsigned char kDtcReportNew[1] = {
    0xC3,
};

// second reporter: sub_5122E40 (new RVA 0x53C7640) writes event IDs
// (1, 2, 4, 5, 16) to detection state. same C3 treatment.
inline constexpr std::uint32_t kDtcEventRpt = 0x053C7640u;
inline constexpr unsigned char kDtcEventRptOld[1] = {
    0x40,
};
inline constexpr unsigned char kDtcEventRptNew[1] = {
    0xC3,
};

// the TLS callbacks the boot must re-fire with THREAD_ATTACH.
// hyperion dump tls_rvas (70bb79661b974de9).
inline constexpr std::uint32_t kTls[] = {
    0x00753E50u,
    0x063C8470u,
    0x063C88C0u,
};

// --- intel-only: newer hunting sites (documented; the yara calls below
// are the surgical kill, the entry/function bodies stay original) ----

inline constexpr std::uint32_t kScanner       = 0x053C4490u;  // yara scan entry
inline constexpr std::uint32_t kHyperionInit  = 0x053C45B0u;
inline constexpr std::uint32_t kHyperionStart = 0x053C4630u;  // sub_511FE10 equiv
inline constexpr std::uint32_t kHookWake      = 0x053CA530u;
inline constexpr std::uint32_t kUnarmedRep    = 0x053CC950u;
inline constexpr std::uint32_t kKill1         = 0x053C5B75u;
inline constexpr std::uint32_t kKill2         = 0x053C48D7u;
inline constexpr std::uint32_t kByfronImg     = 0x0A07D000u;
inline constexpr std::uint32_t kTempestImg    = 0x0A07C000u;
inline constexpr std::uint32_t kXbldImg       = 0x09EA6000u;

// --- yara internals: kill the invocations, not the functions -------------
// the scanner and core keep their original prologues and control flow; the
// two driving calls return zero instead. the rules-table lea stays intact.

inline constexpr std::uint32_t kYaraCoreCall  = 0x053C44BEu;  // inside scan (70bb)
inline constexpr std::uint32_t kYaraNextCall  = 0u;           // TODO: find inside yara-core
inline constexpr std::uint32_t kYaraTablesLea = 0u;           // TODO

inline constexpr unsigned char kYaraCoreCallOld[5] = {
    0xE8, 0xED, 0xFD, 0xFF, 0xFF,  // 70bb: rel -0x213 -> target 0x53C42B0 (yara-core)
};
inline constexpr unsigned char kYaraNextCallOld[5] = {
    0xE8, 0x27, 0x70, 0x01, 0x00,  // TODO: 70bb — not yet resolved
};
// xor eax,eax + nops: "scan complete, zero findings" / "no next rule"
inline constexpr unsigned char kKill5[5] = {0x31, 0xC0, 0x90, 0x90, 0x90};

// --- QoS pipeline: the telemetry breathes, the content is zero ------------
// the two gate calls return zero and the client's own je logic skips the
// serialize/fetch blocks. the memory-status readers return nothing. the
// scheduler (0x511B2B0), serializer (0x511B570), consumer (0x5121E50) and
// exec (0x511F2B0) stay original on purpose — the heartbeat shape lives.
// the batch-flush fault services (stub 0x5122720 / 0x5122760, resumes
// 0x512274F / 0x512279F) are the forge's Records rules, already live.

inline constexpr std::uint32_t kQosSizeCall  = 0x053C673Cu;
inline constexpr std::uint32_t kQosFetchCall = 0x053C69EFu;
inline constexpr std::uint32_t kQosMemStatus = 0x053BC6C0u;
inline constexpr std::uint32_t kQosMemStatusDetail = 0x053BC910u;

// QoS stub decode for this build (handler's stack view):
//   size-query stub 0x5122720: R9 := 0; RCX := 5; RDX := request;
//       R8 := 0x120; capacity lands at [rsp+30h], dword length slot
//       at [rsp+28h]; resume 0x512274F.
//   fetch stub 0x5122760: R9 := output buffer; same call shape;
//       resume 0x512279F.
// the answer is a flat ASCII key:value blob, NUL-record separated,
// with the trailing NUL counted in the required size.
inline constexpr std::uint32_t kQosStubSize  = 0x053C6F20u;  // 70bb
inline constexpr std::uint32_t kQosStubFetch = 0x053C6F60u;  // 70bb

inline constexpr unsigned char kQosSizeCallOld[5] = {
    0xE8, 0xDF, 0x07, 0x00, 0x00,
};
inline constexpr unsigned char kQosFetchCallOld[5] = {
    0xE8, 0x6C, 0x05, 0x00, 0x00,
};
inline constexpr unsigned char kQosMemStatusOld[3] = {
    0x48, 0x89, 0x5C,
};
inline constexpr unsigned char kQosMemStatusDetailOld[3] = {
    0x40, 0x55, 0x53,
};
inline constexpr unsigned char kRet0[3] = {0x31, 0xC0, 0xC3};

// --- next-gen intel (documented, parked pending decode) -------------------
// the hashed dispatch table and the per-thread timing lanes from the
// newer emulator set. the multipliers are recorded for the day the
// transform over TrapRecordTable is verified; nothing here is wired.

inline constexpr std::uint64_t kObfSeed      = 0xD6459F29158C81DEULL;
inline constexpr std::uint64_t kHashPrimary  = 0xD1342543DE82EF95ULL;
inline constexpr std::uint64_t kHashSecondary = 0x2ECBDABC217D106BULL;
inline constexpr std::uint64_t kRdtscMult    = 0x5A46117EACB056B3ULL;
inline constexpr std::uint64_t kRdtscAddLo   = 0x0C8360107F1D2682ULL;
inline constexpr std::uint32_t kRdtscAddHi   = 0xDEF27229u;
inline constexpr std::uint32_t kSharedTick   = 0x7FFE0014u;  // KUSER_SHARED_DATA

// TLS obfuscation lanes (per-thread timing state machinery).
inline constexpr std::uint32_t kTlsMixStateOff  = 0x4038u;
inline constexpr std::uint32_t kTlsRingIndexOff = 0x2010u;
inline constexpr std::uint32_t kTlsRingBaseOff  = 0x10u;
inline constexpr std::uint32_t kTlsRingSlotShift = 0x0Au;
inline constexpr std::uint32_t kTlsLaneSlots[16] = {
    0x4050, 0x4058, 0x4060, 0x4068, 0x4070, 0x4078, 0x4080, 0x4088,
    0x4090, 0x4098, 0x40A0, 0x40A8, 0x40B0, 0x40B8, 0x40C0, 0x40C8,
};
inline constexpr std::uint32_t kLaneTablesA[16] = {
    0x691970, 0x699E60, 0x6A2350, 0x6AA840, 0x6B2D30, 0x6BB220, 0x6C3710, 0x6CBC00,
    0x6D40F0, 0x6DC5B0, 0x6E4A70, 0x6ECF30, 0x6F53F0, 0x6FD8B0, 0x705D70, 0x70E230,
};
inline constexpr std::uint32_t kLaneTablesB[16] = {
    0x697D10, 0x6A0200, 0x6A86F0, 0x6B0BE0, 0x6B90D0, 0x6C15C0, 0x6C9AB0, 0x6D1FA0,
    0x6DA470, 0x6E2930, 0x6EADF0, 0x6F32B0, 0x6FB770, 0x703C30, 0x70C0F0, 0x7145B0,
};

// identity counters (intel only — recorded, never dereferenced).
inline constexpr std::uint32_t kIdentityCounters[10] = {
    0x732D08, 0x732D18, 0x732D20, 0x732D28, 0x732D30,
    0x732D38, 0x732D48, 0x732D50, 0x732D58, 0x7374CC,
};

// --- section geometry ------------------------------------------------------
// the payload's text region is the full page-aligned span from .text start
// to the .rodata boundary — 0x657C000 bytes, not the section VirtualSize.

inline constexpr std::uint32_t kTextRva  = 0x00001000u;
inline constexpr std::uint32_t kTextSize = 0x06807000u;  // hyperion dump text_bytes / payload_text
inline constexpr std::uint32_t kTextMap  = kTextSize;
inline constexpr std::uint32_t kRtSize   = kRtCount * 12u;
inline constexpr std::uint32_t kTextPages = (kTextSize + 0x0FFFu) >> 12;
inline constexpr std::uint32_t kTextMapBytes = (kTextPages + 7u) / 8u;  // canonical page bitmap

// --- fault-service dispatch table ------------------------------------------

inline constexpr unsigned char kFaultProlog[7] = {
    0xEB, 0x05, 0xB8, 0x01, 0x00, 0x00, 0x00,
};

enum class SvcKind : std::uint8_t {
    None = 0,
    Callbacks = 1,
    Timing = 2,
    Banner = 3,
    Challenge = 4,
    Records = 5,
};

struct SvcRule {
    std::uintptr_t Fault;
    std::uint64_t Ret;
    std::uint64_t Rcx;
    bool MatchRcx;
    SvcKind Kind;
    std::uint64_t OkRax;
};

// 70bb: all 18 kSvc pads re-resolved via fault-prolog scan + (fault, rcx)
// classification. lowest-RVA Fault=-3 pad promoted to Callbacks per atlas
// convention. order matches the old table.
inline constexpr SvcRule kSvc[] = {
    {static_cast<std::uintptr_t>(static_cast<std::int64_t>(-7)),  0x00A7119Au, 0, false, SvcKind::Callbacks, 0xD3A84AB4u},
    {static_cast<std::uintptr_t>(static_cast<std::int64_t>(-7)),  0x00A73BDAu, 0, false, SvcKind::Callbacks, 0xD3A84AB4u},
    {static_cast<std::uintptr_t>(static_cast<std::int64_t>(-7)),  0x00FB1B2Au, 0, false, SvcKind::Callbacks, 0xD3A84AB4u},
    {static_cast<std::uintptr_t>(static_cast<std::int64_t>(-7)),  0x030435CAu, 0, false, SvcKind::Callbacks, 0xD3A84AB4u},
    {static_cast<std::uintptr_t>(static_cast<std::int64_t>(-3)),  0x030460A1u, 0, false, SvcKind::Callbacks, 0xD3A84AB4u},
    {static_cast<std::uintptr_t>(static_cast<std::int64_t>(-3)),  0x03049DF1u, 0, false, SvcKind::None,     0},
    {static_cast<std::uintptr_t>(static_cast<std::int64_t>(-5)),  0x03BFD3CCu, 0, false, SvcKind::None,     0},
    {static_cast<std::uintptr_t>(static_cast<std::int64_t>(-8)),  0x03BFD3F7u, 0, false, SvcKind::None,     0},
    {static_cast<std::uintptr_t>(static_cast<std::int64_t>(-7)),  0x0523DB9Au, 0, false, SvcKind::Callbacks, 0xD3A84AB4u},
    {static_cast<std::uintptr_t>(static_cast<std::int64_t>(-10)), 0x053C5EF6u, 0, false, SvcKind::None,     0},
    {static_cast<std::uintptr_t>(static_cast<std::int64_t>(-12)), 0x053C5F24u, 0, false, SvcKind::Timing,  0},
    {static_cast<std::uintptr_t>(static_cast<std::int64_t>(-9)),  0x053C5F44u, 0, false, SvcKind::Banner,  0},
    {static_cast<std::uintptr_t>(static_cast<std::int64_t>(-11)), 0x053C5F78u, 1, true,  SvcKind::Challenge, 0},
    {static_cast<std::uintptr_t>(static_cast<std::int64_t>(-11)), 0x053C5FB4u, 3, true,  SvcKind::None,     0},
    {static_cast<std::uintptr_t>(static_cast<std::int64_t>(-11)), 0x053C6624u, 4, true,  SvcKind::None,     0},
    {static_cast<std::uintptr_t>(static_cast<std::int64_t>(-4)),  0x053C6641u, 0, false, SvcKind::None,     0},
    {static_cast<std::uintptr_t>(static_cast<std::int64_t>(-11)), 0x053C6F4Fu, 5, true,  SvcKind::Records,  0},
    {static_cast<std::uintptr_t>(static_cast<std::int64_t>(-11)), 0x053C6F9Fu, 5, true,  SvcKind::Records,  0},
};
inline constexpr std::size_t kSvcCount = sizeof(kSvc) / sizeof(kSvc[0]);

// --- patch signatures (byte-verified against this build) ------------------

// lua gate: the FULL 24-byte body rewrite from the next-gen set —
// keeps the real prologue/epilogue shape (push rbx / sub rsp / add
// rsp / pop rbx / ret) instead of a stub, writes capability 7 into
// the out param, returns it. original verified against the payload
// (70bb build reads [rcx+0x1668], was 0x1608 on a6be0dc).
inline constexpr unsigned char kLuaOld[24] = {
    0x40, 0x53, 0x48, 0x83, 0xEC, 0x30, 0x48, 0x8B, 0xDA, 0x48,
    0x8B, 0xD1, 0x8B, 0x81, 0x68, 0x16, 0x00, 0x00, 0x90, 0x83,
    0xF8, 0x03, 0x0F, 0x8D,
};
inline constexpr unsigned char kLuaNew[24] = {
    0x40, 0x53, 0x48, 0x83, 0xEC, 0x30, 0x48, 0x8B, 0xDA, 0xC7,
    0x03, 0x07, 0x00, 0x00, 0x00, 0x48, 0x8B, 0xC3, 0x48, 0x83,
    0xC4, 0x30, 0x5B, 0xC3,
};

// yara entry stub (next-gen, 24 bytes): null-check the result buffer
// first, then zero BOTH result fields, xor al,al and return. the null
// check is what keeps a caller that passes rdx=0 from faulting inside
// our patch.
inline constexpr unsigned char kYaraScanOld[24] = {
    0x40, 0x53, 0x48, 0x83, 0xEC, 0x30, 0x33, 0xC0, 0x48, 0x8B, 0xDA, 0x8B,
    0x51, 0x08, 0x48, 0x8B, 0x09, 0x48, 0x89, 0x44, 0x24, 0x48, 0x89, 0x44,
};
inline constexpr unsigned char kYaraScanNew[24] = {
    0x48, 0x85, 0xD2, 0x74, 0x0E, 0xC7, 0x42, 0x04, 0x00, 0x00, 0x00, 0x00,
    0xC7, 0x42, 0x08, 0x00, 0x00, 0x00, 0x00, 0x30, 0xC0, 0xC3, 0x90, 0x90,
};

// tattletale reporter: neutralized to xor eax,eax; ret.
inline constexpr std::uint32_t kTattletale = 0x035CD050u;
inline constexpr unsigned char kTattletaleOld[10] = {
    0x48, 0x89, 0x5C, 0x24, 0x10, 0x55, 0x56, 0x57, 0x41, 0x54,
};
inline constexpr unsigned char kTattletaleNew[10] = {
    0x33, 0xC0, 0xC3, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
};

// the fault-address gate: the packer's service ids live within the
// last page of the address space; anything higher is not a service.
inline constexpr std::uintptr_t kTrapFaultLow = static_cast<std::uintptr_t>(-0x1000);

// png capability: push 7; pop r13 — no zero-immediate bytes, the
// next-gen encoding. replaces the length check.
inline constexpr unsigned char kPngOld[7] = {
    0x44, 0x8B, 0x6D, 0xAF, 0x45, 0x0B, 0xEA,
};
inline constexpr unsigned char kPngNew[7] = {
    0x6A, 0x07, 0x41, 0x5D, 0x90, 0x90, 0x90,
};

// tray watchdog spawn: kill the CreateProcessW call (70bb IAT disp)
inline constexpr unsigned char kTraySpawnOld[6] = {
    0xFF, 0x15, 0x90, 0xB9, 0x02, 0x06,
};
inline constexpr unsigned char kTraySpawnNew[6] = {
    0x31, 0xC0, 0x90, 0x90, 0x90, 0x90,
};

// tray close: force the close path (je -> jmp, disp+1 keeps the target)
inline constexpr unsigned char kTrayCloseOld[6] = {
    0x0F, 0x84, 0xFC, 0x00, 0x00, 0x00,
};
inline constexpr unsigned char kTrayCloseNew[6] = {
    0xE9, 0xFD, 0x00, 0x00, 0x00, 0x90,
};

// identity hook: 16-byte signature with a 17-byte clean prologue
// (mov [rsp+20],rbx; push rbp,rsi,rdi,r14,r15; lea rbp,[rsp-10]).
inline constexpr unsigned char kIdSig[16] = {
    0x48, 0x89, 0x5C, 0x24, 0x20, 0x55, 0x56, 0x57,
    0x41, 0x56, 0x41, 0x57, 0x48, 0x8D, 0x6C, 0x24,
};
inline constexpr std::size_t kIdPro = 17;

// tempest EP stub shape: mov rax, imm64; push rax; ret
inline constexpr unsigned char kEpStubShape[4] = {
    0x48, 0xB8, 0x50, 0xC3,
};

inline constexpr std::uint32_t kCallbacksMagic = 0xD3A84AB4u;

// --- import table (the proven 831-slot set, verbatim) ----------------------
// split out to atlas_imports.h so the geometry stays reviewable.
#include "atlas_imports.h"

} // namespace off
