// answers.cpp — service response bodies.
//
// abis were decoded from the packer's own dispatch (same contract the
// original handler honors): rcx/rdx/r8 carry caller buffers, stack
// slots carry lengths, and rax carries the acknowledged result.

#include "answers.h"
#include "../kit/crypto.h"
#include "../kit/mem.h"
#include "../kit/log.h"
#include "../core/state.h"

#include <algorithm>
#include <cstring>
#include <string_view>

namespace fem {
namespace answers {

namespace {

// the challenge blob template the client's validator expects after
// keying. captured from the packer's own response builder.
constexpr unsigned char kBlob[0x80] = {
    0xB4, 0x48, 0xDF, 0x04, 0xE7, 0x0F, 0x2A, 0xB9, 0xFA, 0xF3, 0x98, 0xB6, 0x68, 0x51, 0xCC, 0x14, 0x3B, 0x61, 0x60, 0xF5, 0x7D, 0x4F, 0xDC, 0x31, 0xDC, 0x47,
    0xBB, 0x16, 0xD1, 0xB0, 0x01, 0xD4, 0xCE, 0x9B, 0x19, 0xD0, 0x1A, 0x9E, 0x2B, 0x39, 0x64, 0xBC, 0x5B, 0x81, 0xD7, 0xA5, 0xC9, 0xDD, 0xD4, 0x49, 0x88, 0x2C,
    0xE7, 0x54, 0x3F, 0x7E, 0xEC, 0x8D, 0x02, 0x36, 0x1A, 0xF5, 0x6B, 0xCD, 0x0A, 0xAE, 0xEC, 0xE0, 0x94, 0x80, 0x66, 0x10, 0xD4, 0x51, 0x4B, 0x98, 0xF1, 0xDE,
    0xB0, 0xB5, 0x0A, 0x38, 0x19, 0x6D, 0xA8, 0x67, 0x1A, 0xD8, 0x51, 0x06, 0x41, 0xFA, 0xC0, 0x4F, 0xAB, 0xF6, 0x27, 0xAA, 0x62, 0xF0, 0xE3, 0x85, 0x50, 0xA6,
    0xA9, 0x48, 0xF0, 0x43, 0xE5, 0xA2, 0x68, 0x32, 0xDE, 0x30, 0x88, 0x48, 0x23, 0xC4, 0xAB, 0x60, 0x81, 0xDC, 0x1F, 0x81, 0xE8, 0xC5, 0x10, 0xC5,
};

// the legal banner the client renders on the tamper notice. exact
// size matters: the caller's buffer is sized for this string.
constexpr char kNotice[] =
    "Copyright (c) Roblox Corporation. Hyperion anti-tamper technology and "
    "the Roblox client are protected under 17 U.S.C. Section 1201. "
    "Development, distribution, or use of circumvention tools constitutes "
    "willful infringement, including violation of terms of use (User Terms, "
    "Section 6.a; see also 17 U.S.C. Section 106).";
static_assert(sizeof(kNotice) - 1 == 0x13D, "notice text must stay 0x13D");

// the client's attest tokens (13 indices; index 11 is the "locked"
// sentinel and index 12 is the final token).
constexpr std::string_view kAttestTokens[13] = {
    "yXUtipADCxLILsf5SQw3",
    "LuvV7wjFIiXFuIoz5qep",
    "O6e7GA9D90wQmmAzD6jM",
    "VNwRPYguQYjoit2IfjRf",
    "m6uxYbrqPoIYNGDRuJ3X",
    "IZwIkbqUBIqYN2Un2duD",
    "VMgWxMTrPFSBB0Mm5M66",
    "0LaUoAv5C6K5n1JciQzY",
    "A56YW6axTXdVWlHVQRz8",
    "0LaUoAv5C6K5n1JciQzY",
    "4kxdc2QWBomxnpGMqvoI",
    "",
    "eOj7IvEHtbPqBn5MLun2",
};

// session secret for attest: 32 bytes, generated once per process.
std::uint64_t g_sessionSecret[4]{};
bool g_secretReady = false;
SRWLOCK g_secretLock = SRWLOCK_INIT;

bool
sha256(const unsigned char *in, ULONG len, unsigned char out[32])
{
    alignas(16) unsigned char obj[1024]{};
    BCRYPT_HASH_HANDLE h = nullptr;
    NTSTATUS st;

    if (!g.hash || g.hashObj == 0 || g.hashObj > 1024) {
        return false;
    }
    st = BCryptCreateHash(g.hash, &h, obj, g.hashObj, nullptr, 0, 0);
    if (st >= 0) {
        st = BCryptHashData(h, const_cast<PUCHAR>(in), len, 0);
    }
    if (st >= 0) {
        st = BCryptFinishHash(h, out, 32, 0);
    }
    if (h) {
        BCryptDestroyHash(h);
    }
    return st >= 0;
}

// rcx <- callback registration block (ver 2 + two inert sinks).
__declspec(noinline) std::uintptr_t sink_a() { return 0; }
__declspec(noinline) std::uintptr_t sink_b() { return 0; }

bool
answer_callbacks(CONTEXT *cx)
{
    const auto a = reinterpret_cast<std::uintptr_t>(&sink_a);
    const auto b = reinterpret_cast<std::uintptr_t>(&sink_b);
    const std::uint32_t ver = 2;

    if (!cx || !cx->Rcx || cx->Rdx < 0x18) {
        return false;
    }
    auto *dst = reinterpret_cast<unsigned char *>(cx->Rcx);
    std::memcpy(dst, &ver, sizeof(ver));
    std::memcpy(dst + 0x08, &a, sizeof(a));
    std::memcpy(dst + 0x10, &b, sizeof(b));
    return true;
}

bool
answer_timing(CONTEXT *cx)
{
    std::uint64_t ds[8]{};
    FILETIME ft{};
    LARGE_INTEGER now{};

    if (!cx || !cx->Rcx) {
        return false;
    }
    GetSystemTimeAsFileTime(&ft);
    ds[0] = (static_cast<std::uint64_t>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
    QueryPerformanceCounter(&now);

    const std::uint64_t first = g.t0.QuadPart ? static_cast<std::uint64_t>(g.t0.QuadPart)
                                               : static_cast<std::uint64_t>(now.QuadPart);
    const std::uint64_t last = static_cast<std::uint64_t>(now.QuadPart);
    std::uint64_t mid = static_cast<std::uint64_t>(g.t1.QuadPart);
    if (!mid || mid < first || mid > last) {
        mid = first + (last - first) * 3 / 4;
    }
    ds[1] = ds[2] = first;
    ds[3] = ds[4] = mid;
    ds[5] = last;
    ds[6] = std::max<std::uint64_t>(1, (mid - first) / 10);
    ds[7] = std::max<std::uint64_t>(1, (last - first) * 45 / 100);
    std::memcpy(reinterpret_cast<void *>(cx->Rcx), ds, sizeof(ds));
    return true;
}

bool
answer_banner(CONTEXT *cx)
{
    if (!cx || !cx->Rcx) {
        return false;
    }
    std::memcpy(reinterpret_cast<void *>(cx->Rcx + 0x20), kNotice, sizeof(kNotice) - 1);
    return true;
}

bool
answer_challenge(CONTEXT *cx)
{
    std::uint64_t rnd = 0;
    unsigned char buf[0xC0]{};
    unsigned char kb[4];

    if (!cx || !cx->R9) {
        return false;
    }
    const auto cap = *reinterpret_cast<const std::uint32_t *>(cx->Rsp + 0x28);
    auto *len = *reinterpret_cast<std::uint32_t **>(cx->Rsp + 0x30);
    if (!len || cap < sizeof(buf)) {
        return false;
    }
    if (BCryptGenRandom(nullptr, reinterpret_cast<PUCHAR>(&rnd), sizeof(rnd),
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) {
        return false;
    }
    const std::uint64_t nonce = rnd ? rnd : 1;
    const std::uint64_t tag =
        0x00000C3823000000ull | (GetTickCount64() & 0x0000000000FFFFFFull);
    const std::uint32_t key = static_cast<std::uint32_t>(nonce);

    kb[0] = static_cast<unsigned char>(key);
    kb[1] = static_cast<unsigned char>(key >> 8);
    kb[2] = static_cast<unsigned char>(key >> 16);
    kb[3] = static_cast<unsigned char>(key >> 24);

    std::memcpy(buf + 0x20, &nonce, sizeof(nonce));
    {
        const std::uint64_t et = nonce ^ tag;
        std::memcpy(buf + 0x28, &et, sizeof(et));
    }
    const std::uint32_t chk = key ^ 1u;
    std::memcpy(buf + 0x30, &chk, sizeof(chk));
    std::memcpy(buf + 0x34, &key, sizeof(key));
    for (std::size_t b = 0; b < 4; ++b) {
        for (std::size_t i = 0; i < 0x20; ++i) {
            buf[0x40 + b * 0x20 + i] = kBlob[b * 0x20 + i] ^ kb[b];
        }
    }
    if (!sha256(buf + 0x20, 0xA0, buf)) {
        return false;
    }
    std::memcpy(reinterpret_cast<void *>(cx->R9), buf, sizeof(buf));
    *len = sizeof(buf);
    return true;
}

// the records service speaks the QoS report protocol:
//   phase 1 (R9 == 0): size query - answer the required byte count
//                      (trailing NUL included) through the length slot
//   phase 2:           if the capacity is big enough, serialize the
//                      report into R9 and answer the written length
// the report is a flat ASCII blob of key:value records separated by
// NUL, each record split on its first colon. the client decodes the
// key names at runtime and an absent key is never an error, so an
// empty record set is a valid idle report.
struct ReportRec {
    const char *key;
    const char *val;
};

// FILL: key:value pairs recovered from the client's name decoder.
// kReportN is the live entry count (zero = idle report, which is a
// valid answer: absent keys are never an error).
constexpr std::size_t kReportN = 0;
constexpr ReportRec kReport[8] = {};

std::size_t
report_size()
{
    std::size_t n = 1;   // trailing NUL
    for (std::size_t i = 0; i < kReportN; ++i) {
        n += std::strlen(kReport[i].key) + 1 + std::strlen(kReport[i].val) + 1;
    }
    return n;
}

std::size_t
report_write(unsigned char *dst, std::size_t cap)
{
    std::size_t pos = 0;

    for (std::size_t i = 0; i < kReportN; ++i) {
        const std::size_t kl = std::strlen(kReport[i].key);
        const std::size_t vl = std::strlen(kReport[i].val);
        if (pos + kl + 1 + vl + 1 > cap) {
            break;
        }
        std::memcpy(dst + pos, kReport[i].key, kl);
        pos += kl;
        dst[pos++] = ':';
        std::memcpy(dst + pos, kReport[i].val, vl);
        pos += vl;
        dst[pos++] = 0;
    }
    if (pos < cap) {
        dst[pos++] = 0;
    }
    return pos;
}

// the stub family passes bookkeeping in two stack slots; which slot is
// the length out-pointer and which is the capacity differs between
// builds (verified from this build's stub: capacity at our +30h, a
// dword slot at +28h). every candidate pointer is checked against the
// real memory map before it is ever written through, so a wrong guess
// can never fault.
bool
writable_ptr(const void *p)
{
    MEMORY_BASIC_INFORMATION mbi{};

    if (reinterpret_cast<std::uintptr_t>(p) < 0x10000u) {
        return false;
    }
    if (VirtualQuery(p, &mbi, sizeof(mbi)) != sizeof(mbi)) {
        return false;
    }
    if (mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) != 0) {
        return false;
    }
    const DWORD prot = mbi.Protect & 0xFFu;
    return prot == PAGE_READWRITE || prot == PAGE_EXECUTE_READWRITE ||
           prot == PAGE_WRITECOPY || prot == PAGE_EXECUTE_WRITECOPY;
}

std::uint64_t
records_status(CONTEXT *cx)
{
    const std::size_t need = report_size();

    if (!cx || !cx->Rdx || cx->R8 < 0x120) {
        return 4u;
    }
    const std::uint64_t s28 = *reinterpret_cast<const std::uint64_t *>(cx->Rsp + 0x28);
    const std::uint64_t s30 = *reinterpret_cast<const std::uint64_t *>(cx->Rsp + 0x30);

    std::uint32_t *len = nullptr;
    std::uint64_t cap = s30;
    if (writable_ptr(reinterpret_cast<const void *>(s30))) {
        len = reinterpret_cast<std::uint32_t *>(s30);
        cap = s28;
    } else if (writable_ptr(reinterpret_cast<const void *>(s28))) {
        len = reinterpret_cast<std::uint32_t *>(s28);
        cap = s30;
    }
    if (len) {
        *len = 0u;
    }

    // size query: the client zeroes R9 and asks how much to allocate.
    if (cx->R9 == 0 || cap == 0u) {
        if (len) {
            *len = static_cast<std::uint32_t>(need);
        }
        return 0u;
    }
    if (cap < need) {
        if (len) {
            *len = static_cast<std::uint32_t>(need);
        }
        return 12u;   // buffer too small
    }
    const std::size_t wrote = report_write(reinterpret_cast<unsigned char *>(cx->R9),
                                            static_cast<std::size_t>(cap));
    if (len) {
        *len = static_cast<std::uint32_t>(wrote);
    }
    return 0u;
}

} // namespace

bool
prime()
{
    NTSTATUS st = BCryptOpenAlgorithmProvider(&g.hash, BCRYPT_SHA256_ALGORITHM, nullptr, 0);
    ULONG got = 0;

    if (st >= 0) {
        st = BCryptGetProperty(g.hash, BCRYPT_OBJECT_LENGTH,
                               reinterpret_cast<PUCHAR>(&g.hashObj), sizeof(g.hashObj), &got, 0);
    }
    if (st < 0 || got != sizeof(g.hashObj) || g.hashObj == 0 || g.hashObj > 1024) {
        FEM_SAY("answers: sha256 provider unusable");
        return false;
    }
    return true;
}

bool
serve(off::SvcKind kind, CONTEXT *cx, std::uint64_t *outRax)
{
    switch (kind) {
    case off::SvcKind::Callbacks:
        return answer_callbacks(cx);
    case off::SvcKind::Timing:
        return answer_timing(cx);
    case off::SvcKind::Banner:
        return answer_banner(cx);
    case off::SvcKind::Challenge:
        return answer_challenge(cx);
    case off::SvcKind::Records: {
        const std::uint64_t st = records_status(cx);
        if (outRax) {
            *outRax = st;
        }
        return st == 0u;
    }
    case off::SvcKind::None:
    default:
        return true;
    }
}

void
timing(CONTEXT *cx)
{
    answer_timing(cx);
}

void
banner(CONTEXT *cx)
{
    answer_banner(cx);
}

// attest: the client asks for a keyed digest of one of 13 tokens over a
// per-process session secret. the secret is generated once and kept, so
// repeated calls agree with each other.
std::uint64_t
attest(CONTEXT *cx)
{
    const std::uint32_t idx = static_cast<std::uint32_t>(cx->Rcx);
    auto *out = reinterpret_cast<std::uint64_t *>(cx->Rdx);
    const std::size_t cap = static_cast<std::size_t>(cx->R8);
    auto *req = reinterpret_cast<std::size_t *>(cx->R9);

    if (idx > 12u) {
        return 11u;
    }
    if (idx == 11u) {
        return 1u;   // locked sentinel
    }
    if (!req) {
        return 4u;
    }
    *req = 40u;
    if (cap < 40u) {
        if (out && cap > 0) {
            std::memset(out, 0, cap);
        }
        return 12u;
    }
    if (!out) {
        return 4u;
    }

    AcquireSRWLockExclusive(&g_secretLock);
    if (!g_secretReady) {
        BCryptGenRandom(nullptr, reinterpret_cast<PUCHAR>(g_sessionSecret),
                        sizeof(g_sessionSecret), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        g_secretReady = true;
    }
    ReleaseSRWLockExclusive(&g_secretLock);

    const std::string_view tok = kAttestTokens[idx];
    unsigned char preimage[96]{};
    const std::size_t tokLen = std::min<std::size_t>(tok.size(), 32u);
    std::memcpy(preimage, tok.data(), tokLen);
    std::memcpy(preimage + tokLen, g_sessionSecret, sizeof(g_sessionSecret));

    unsigned char digest[32]{};
    if (!sha256(preimage, static_cast<ULONG>(tokLen + sizeof(g_sessionSecret)), digest)) {
        return 12u;
    }
    out[0] = 1ull;
    std::memcpy(out + 1, digest, sizeof(digest));
    return 0u;
}

} // namespace answers
} // namespace fem
