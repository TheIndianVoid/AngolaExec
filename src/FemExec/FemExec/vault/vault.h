// vault.h — the embedded payload: extract, verify, hand over.

#pragma once

#include <cstddef>
#include <cstdint>

namespace fem {

// container layout (little-endian):
//   VaultHead | text[textSize] | rt[rtCount*12] | pageMap[mapBytes]
// pageMap is a bit per 4KB .text page; set = the page holds plaintext.
// pages left clear stay untouched at graft time so a later, fuller
// payload can fill them in without disturbing the rest.
#pragma pack(push, 1)
struct VaultHead {
    std::uint32_t magic;    // 'FEMV'
    std::uint32_t version;
    std::uint32_t textRva;
    std::uint32_t textSize;
    std::uint32_t rtRva;
    std::uint32_t rtCount;
    std::uint32_t mapBytes;
    std::uint32_t flags;    // bit0: full coverage
    std::uint32_t crcText;
    std::uint32_t crcRt;
    std::uint64_t tstamp;
};
#pragma pack(pop)

inline constexpr std::uint32_t kFlagFull = 0x1u;

namespace vault {

struct Vault {
    const unsigned char *text;
    std::uint32_t textSize;
    const unsigned char *rt;
    std::uint32_t rtCount;
    const unsigned char *map;   // page bitmap, may be null
    std::uint32_t mapBytes;
    bool full;
};

// unpack + verify the embedded resource. returns false and leaves
// `out` untouched on any mismatch (fail closed).
bool open(Vault &out);

} // namespace vault
} // namespace fem
