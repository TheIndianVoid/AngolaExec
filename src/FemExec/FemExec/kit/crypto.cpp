// crypto.cpp — ChaCha20-Poly1305 sealing for the telemetry answer.
// ported from the working reference's crypto core (RFC 8439 math is
// the same everywhere; only the state bindings are ours).

#include "crypto.h"
#include "../core/state.h"

#include <windows.h>
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <intrin.h>

namespace fem {

namespace {

inline std::uint32_t
rotl32(std::uint32_t x, int n)
{
    return (x << n) | (x >> (32 - n));
}

inline std::uint32_t
load_le32(const std::uint8_t *p)
{
    return static_cast<std::uint32_t>(p[0]) |
           (static_cast<std::uint32_t>(p[1]) << 8) |
           (static_cast<std::uint32_t>(p[2]) << 16) |
           (static_cast<std::uint32_t>(p[3]) << 24);
}

inline void
store_le32(std::uint8_t *p, std::uint32_t v)
{
    p[0] = static_cast<std::uint8_t>(v);
    p[1] = static_cast<std::uint8_t>(v >> 8);
    p[2] = static_cast<std::uint8_t>(v >> 16);
    p[3] = static_cast<std::uint8_t>(v >> 24);
}

inline void
quarter_round(std::uint32_t &a, std::uint32_t &b, std::uint32_t &c, std::uint32_t &d)
{
    a += b; d = rotl32(d ^ a, 16);
    c += d; b = rotl32(b ^ c, 12);
    a += b; d = rotl32(d ^ a, 8);
    c += d; b = rotl32(b ^ c, 7);
}

inline std::uint64_t
splitmix64(std::uint64_t x)
{
    x += 0x9E3779B97F4A7C15ull;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ull;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBull;
    return x ^ (x >> 31);
}

bool
sha256_direct(const std::uint8_t *in, ULONG len, std::uint8_t out[32])
{
    alignas(16) unsigned char obj[1024]{};
    BCRYPT_HASH_HANDLE h = nullptr;
    NTSTATUS st;

    if (!g.hash || g.hashObj == 0 || g.hashObj > sizeof(obj)) {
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

} // namespace

void
chacha20_block(const std::uint8_t key[32], std::uint32_t counter,
               const std::uint8_t nonce[12], std::uint8_t out[64])
{
    static constexpr std::uint32_t kSigma[4] = {
        0x61707865u, 0x3320646Eu, 0x79622D32u, 0x6B206574u
    };
    std::uint32_t st[16]{};
    std::uint32_t x[16]{};

    for (int i = 0; i < 4; ++i) {
        st[i] = kSigma[i];
    }
    for (int i = 0; i < 8; ++i) {
        st[4 + i] = load_le32(key + i * 4);
    }
    st[12] = counter;
    for (int i = 0; i < 3; ++i) {
        st[13 + i] = load_le32(nonce + i * 4);
    }

    std::memcpy(x, st, sizeof(x));
    for (int i = 0; i < 10; ++i) {
        quarter_round(x[0], x[4], x[8], x[12]);
        quarter_round(x[1], x[5], x[9], x[13]);
        quarter_round(x[2], x[6], x[10], x[14]);
        quarter_round(x[3], x[7], x[11], x[15]);
        quarter_round(x[0], x[5], x[10], x[15]);
        quarter_round(x[1], x[6], x[11], x[12]);
        quarter_round(x[2], x[7], x[8], x[13]);
        quarter_round(x[3], x[4], x[9], x[14]);
    }
    for (int i = 0; i < 16; ++i) {
        store_le32(out + i * 4, x[i] + st[i]);
    }
}

void
poly1305_mac(const std::uint8_t key[32], const std::uint8_t *msg,
             std::size_t len, std::uint8_t outTag[16])
{
    std::uint8_t rBytes[16]{};
    std::memcpy(rBytes, key, 16);
    rBytes[3] &= 0x0Fu;
    rBytes[7] &= 0x0Fu;
    rBytes[11] &= 0x0Fu;
    rBytes[15] &= 0x0Fu;
    rBytes[4] &= 0xFCu;
    rBytes[8] &= 0xFCu;
    rBytes[12] &= 0xFCu;

    const std::uint64_t r0 = load_le32(rBytes + 0) & 0x3FFFFFFu;
    const std::uint64_t r1 = (load_le32(rBytes + 3) >> 2) & 0x3FFFFFFu;
    const std::uint64_t r2 = (load_le32(rBytes + 6) >> 4) & 0x3FFFFFFu;
    const std::uint64_t r3 = (load_le32(rBytes + 9) >> 6) & 0x3FFFFFFu;
    const std::uint64_t r4 = (load_le32(rBytes + 12) >> 8) & 0x3FFFFFFu;

    const std::uint64_t s1 = r1 * 5;
    const std::uint64_t s2 = r2 * 5;
    const std::uint64_t s3 = r3 * 5;
    const std::uint64_t s4 = r4 * 5;

    std::uint64_t h0 = 0, h1 = 0, h2 = 0, h3 = 0, h4 = 0;
    std::size_t offset = 0;

    while (offset < len) {
        const std::size_t chunk = std::min<std::size_t>(16, len - offset);
        std::uint8_t block[17]{};
        std::memcpy(block, msg + offset, chunk);
        block[chunk] = 1;

        h0 += load_le32(block + 0) & 0x3FFFFFFu;
        h1 += (load_le32(block + 3) >> 2) & 0x3FFFFFFu;
        h2 += (load_le32(block + 6) >> 4) & 0x3FFFFFFu;
        h3 += (load_le32(block + 9) >> 6) & 0x3FFFFFFu;
        h4 += (load_le32(block + 12) >> 8) | (chunk == 16 ? (1u << 24) : 0u);

        const std::uint64_t d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
        std::uint64_t d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
        std::uint64_t d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
        std::uint64_t d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
        std::uint64_t d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;

        std::uint64_t c = d0 >> 26; h0 = d0 & 0x3FFFFFFu;
        d1 += c; c = d1 >> 26; h1 = d1 & 0x3FFFFFFu;
        d2 += c; c = d2 >> 26; h2 = d2 & 0x3FFFFFFu;
        d3 += c; c = d3 >> 26; h3 = d3 & 0x3FFFFFFu;
        d4 += c; c = d4 >> 26; h4 = d4 & 0x3FFFFFFu;
        h0 += c * 5;
        c = h0 >> 26; h0 &= 0x3FFFFFFu;
        h1 += c;

        offset += chunk;
    }

    std::uint64_t c = h1 >> 26; h1 &= 0x3FFFFFFu;
    h2 += c; c = h2 >> 26; h2 &= 0x3FFFFFFu;
    h3 += c; c = h3 >> 26; h3 &= 0x3FFFFFFu;
    h4 += c; c = h4 >> 26; h4 &= 0x3FFFFFFu;
    h0 += c * 5; c = h0 >> 26; h0 &= 0x3FFFFFFu;
    h1 += c;

    std::uint64_t g0 = h0 + 5; c = g0 >> 26; g0 &= 0x3FFFFFFu;
    std::uint64_t g1 = h1 + c; c = g1 >> 26; g1 &= 0x3FFFFFFu;
    std::uint64_t g2 = h2 + c; c = g2 >> 26; g2 &= 0x3FFFFFFu;
    std::uint64_t g3 = h3 + c; c = g3 >> 26; g3 &= 0x3FFFFFFu;
    std::uint64_t g4 = h4 + c - (1ull << 26);

    const std::uint64_t mask = (g4 >> 63) - 1;
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
    const std::uint64_t nmask = ~mask;
    h0 = (h0 & nmask) | g0;
    h1 = (h1 & nmask) | g1;
    h2 = (h2 & nmask) | g2;
    h3 = (h3 & nmask) | g3;
    h4 = (h4 & nmask) | g4;

    const std::uint64_t f0 = (h0 | (h1 << 26)) & 0xFFFFFFFFu;
    const std::uint64_t f1 = ((h1 >> 6) | (h2 << 20)) & 0xFFFFFFFFu;
    const std::uint64_t f2 = ((h2 >> 12) | (h3 << 14)) & 0xFFFFFFFFu;
    const std::uint64_t f3 = ((h3 >> 18) | (h4 << 8)) & 0xFFFFFFFFu;

    std::uint64_t t = f0 + load_le32(key + 16);
    store_le32(outTag + 0, static_cast<std::uint32_t>(t));
    t = f1 + load_le32(key + 20) + (t >> 32);
    store_le32(outTag + 4, static_cast<std::uint32_t>(t));
    t = f2 + load_le32(key + 24) + (t >> 32);
    store_le32(outTag + 8, static_cast<std::uint32_t>(t));
    t = f3 + load_le32(key + 28) + (t >> 32);
    store_le32(outTag + 12, static_cast<std::uint32_t>(t));
}

std::size_t
b64_encode(const std::uint8_t *in, std::size_t len, char *out, std::size_t outCap)
{
    static constexpr char kAlpha[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::size_t pos = 0;

    for (std::size_t i = 0; i < len && pos + 4 <= outCap; i += 3) {
        const std::size_t rem = len - i;
        const std::uint32_t b0 = in[i];
        const std::uint32_t b1 = rem > 1 ? in[i + 1] : 0;
        const std::uint32_t b2 = rem > 2 ? in[i + 2] : 0;
        const std::uint32_t v = (b0 << 16) | (b1 << 8) | b2;
        out[pos++] = kAlpha[(v >> 18) & 0x3Fu];
        out[pos++] = kAlpha[(v >> 12) & 0x3Fu];
        out[pos++] = rem > 1 ? kAlpha[(v >> 6) & 0x3Fu] : '=';
        out[pos++] = rem > 2 ? kAlpha[v & 0x3Fu] : '=';
    }
    return pos;
}

bool
build_sealed_telemetry_261(std::uint8_t out[261], std::size_t *outLen)
{
    static volatile LONG s_counter = 0;
    std::uint8_t key32[32]{};
    std::uint8_t nonce12[12]{};
    std::uint8_t randBuf[12]{};
    std::uint8_t plain[192]{};
    std::uint8_t cipher[192]{};
    std::uint8_t polyKey[64]{};
    std::uint8_t keystream[64]{};
    std::uint8_t digest[32]{};
    std::uint8_t tag[16]{};

    if (outLen) {
        *outLen = 261;
    }
    if (!out) {
        return true;
    }
    if (BCryptGenRandom(nullptr, key32, sizeof(key32), BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0 ||
        BCryptGenRandom(nullptr, nonce12, sizeof(nonce12), BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0 ||
        BCryptGenRandom(nullptr, randBuf, sizeof(randBuf), BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) {
        return false;
    }

    std::uint64_t seed = 0;
    std::memcpy(&seed, randBuf, sizeof(seed));
    seed ^= __rdtsc();
    seed ^= static_cast<std::uint64_t>(InterlockedIncrement(&s_counter));
    if (g.seed) {
        seed ^= (static_cast<std::uint64_t>(g.seed) << 32) | g.seed;
    }

    FILETIME ft{};
    GetSystemTimeAsFileTime(&ft);
    const std::uint64_t ftMs =
        ((static_cast<std::uint64_t>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime) / 10000ull;
    const std::uint64_t keySeed = splitmix64(seed ^ ftMs);

    std::memcpy(plain + 0, &seed, 8);
    std::memcpy(plain + 8, &ftMs, 8);
    std::memcpy(plain + 32, &keySeed, 8);

    if (!sha256_direct(plain, 40, digest)) {
        return false;
    }

    std::size_t kvPos = 80;
    for (int i = 0; i < 4 && kvPos + 50 < sizeof(plain); ++i) {
        const std::uint64_t fieldVal =
            splitmix64(keySeed ^ static_cast<std::uint64_t>(i) ^ seed);
        char rec[64]{};
        const int rlen = std::snprintf(rec, sizeof(rec), "%srbx1%016llx:",
                                       i == 0 ? "" : ";",
                                       static_cast<unsigned long long>(fieldVal));
        if (rlen <= 0) {
            continue;
        }
        const std::size_t prefixLen = static_cast<std::size_t>(rlen);
        const std::size_t copyPrefix = std::min<std::size_t>(prefixLen, sizeof(plain) - kvPos);
        std::memcpy(plain + kvPos, rec, copyPrefix);
        kvPos += copyPrefix;
        if (kvPos < sizeof(plain)) {
            char b64[32]{};
            const std::size_t bLen = b64_encode(digest + ((i & 1) * 16), 16, b64, sizeof(b64));
            const std::size_t copyB64 = std::min<std::size_t>(bLen, sizeof(plain) - kvPos);
            std::memcpy(plain + kvPos, b64, copyB64);
            kvPos += copyB64;
        }
    }

    chacha20_block(key32, 0, nonce12, polyKey);
    for (std::size_t off = 0; off < sizeof(plain); off += 64) {
        chacha20_block(key32, static_cast<std::uint32_t>(1 + off / 64), nonce12, keystream);
        const std::size_t chunk = std::min<std::size_t>(64, sizeof(plain) - off);
        for (std::size_t j = 0; j < chunk; ++j) {
            cipher[off + j] = plain[off + j] ^ keystream[j];
        }
    }

    poly1305_mac(polyKey, cipher, sizeof(cipher), tag);

    const std::uint8_t flags = randBuf[8] & 0x0Fu;
    std::memset(out, 0, 261);
    std::memcpy(out + 0, key32, 32);
    std::memcpy(out + 32, nonce12, 12);
    out[44] = flags;
    out[48] = flags ^ nonce12[0];
    std::memcpy(out + 52, cipher, sizeof(cipher));
    out[244] = tag[0] ^ tag[1] ^ 0x67u;
    std::memcpy(out + 245, tag, sizeof(tag));

    SecureZeroMemory(plain, sizeof(plain));
    SecureZeroMemory(polyKey, sizeof(polyKey));
    SecureZeroMemory(keystream, sizeof(keystream));
    return true;
}

} // namespace fem
