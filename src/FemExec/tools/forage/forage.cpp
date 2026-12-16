// forage.cpp — payload harvester for FemExec.
//
// the packer decrypts .text on demand: pages the game has run are
// plain and readable; pages it has not run stay locked ciphertext.
// forage walks the live process, takes every readable page, attempts
// a protection-lift on locked ones, and classifies what it gets by
// entropy (code lands ~6.5 bits/byte, ciphertext ~7.9).
//
// usage:
//   forage live <pid> <out.fem> [--base 0x...] [--merge old.fem]
//   forage file <flat-image.bin> <out.fem>        (fully decrypted source)
//   forage cover <in.fem>                         (coverage report)
//
// run `forage live` repeatedly while playing; coverage only grows.

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <string>
#include <vector>

// ---------------------------------------------------------------------------
// build geometry (must match atlas.h for build 70bb79661b974de9).
// the text region is the full page-aligned span through the .rodata
// boundary — 0x6807000 on this build, not the section VirtualSize.

static constexpr std::uint32_t kTextRva   = 0x00001000u;
static constexpr std::uint32_t kTextSize  = 0x06807000u;
static constexpr std::uint32_t kRtRva     = 0x09B66000u;
static constexpr std::uint32_t kRtCount  = 0x00042508u;
static constexpr std::uint32_t kRtSize   = kRtCount * 12u;
static constexpr std::uint32_t kPages    = (kTextSize + 0x0FFFu) >> 12;
static constexpr std::uint32_t kMapBytes = (kPages + 7u) / 8u;
static constexpr std::uint32_t kMagic    = 0x564D4546u;   // 'FEMV'
static constexpr std::uint32_t kFlagFull = 0x1u;

#pragma pack(push, 1)
struct VaultHead {
    std::uint32_t magic;
    std::uint32_t version;
    std::uint32_t textRva;
    std::uint32_t textSize;
    std::uint32_t rtRva;
    std::uint32_t rtCount;
    std::uint32_t mapBytes;
    std::uint32_t flags;
    std::uint32_t crcText;
    std::uint32_t crcRt;
    std::uint64_t tstamp;
};
#pragma pack(pop)

static const std::size_t kOutSize = sizeof(VaultHead) + kTextSize + kRtSize + kMapBytes;

// ---------------------------------------------------------------------------

static std::uint32_t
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

static double
entropy(const unsigned char *p, std::size_t len)
{
    int counts[256]{};
    for (std::size_t i = 0; i < len; ++i) {
        ++counts[p[i]];
    }
    double e = 0.0;
    for (int c : counts) {
        if (c > 0) {
            const double q = static_cast<double>(c) / static_cast<double>(len);
            e += -q * (std::log(q) / std::log(2.0));
        }
    }
    return e;
}

static bool
write_all(const char *path, const void *buf, std::size_t len)
{
    FILE *f = std::fopen(path, "wb");
    if (!f) {
        return false;
    }
    const bool ok = std::fwrite(buf, 1, len, f) == len;
    std::fclose(f);
    return ok;
}

static bool
read_all(const char *path, std::vector<unsigned char> &buf)
{
    FILE *f = std::fopen(path, "rb");
    if (!f) {
        return false;
    }
    std::fseek(f, 0, SEEK_END);
    const long n = std::ftell(f);
    std::fseek(f, 0, SEEK_SET);
    if (n <= 0) {
        std::fclose(f);
        return false;
    }
    buf.resize(static_cast<std::size_t>(n));
    const bool ok = std::fread(buf.data(), 1, buf.size(), f) == buf.size();
    std::fclose(f);
    return ok;
}

// find the exe base inside the target pid
static std::uintptr_t
find_base(DWORD pid)
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) {
        return 0;
    }
    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    std::uintptr_t base = 0;
    if (Module32FirstW(snap, &me)) {
        do {
            if (_wcsicmp(me.szModule, L"RobloxPlayerBeta.exe") == 0) {
                base = reinterpret_cast<std::uintptr_t>(me.modBaseAddr);
                break;
            }
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return base;
}

static std::size_t
mapped_pages(const std::vector<unsigned char> &map)
{
    std::size_t n = 0;
    for (std::uint32_t p = 0; p < kPages; ++p) {
        if (map[p >> 3] & (1u << (p & 7))) {
            ++n;
        }
    }
    return n;
}

// ---------------------------------------------------------------------------
// container io

static bool
emit(const char *path, std::vector<unsigned char> &text,
     const std::vector<unsigned char> &rt, const std::vector<unsigned char> &map)
{
    VaultHead head{};
    head.magic = kMagic;
    head.version = 1;
    head.textRva = kTextRva;
    head.textSize = kTextSize;
    head.rtRva = kRtRva;
    head.rtCount = kRtCount;
    head.mapBytes = kMapBytes;
    head.flags = (mapped_pages(map) == kPages) ? kFlagFull : 0;
    head.crcText = crc32(text.data(), text.size());
    head.crcRt = crc32(rt.data(), rt.size());
    head.tstamp = static_cast<std::uint64_t>(time(nullptr));

    std::vector<unsigned char> out;
    out.reserve(kOutSize);
    out.insert(out.end(), reinterpret_cast<const unsigned char *>(&head),
               reinterpret_cast<const unsigned char *>(&head) + sizeof(head));
    out.insert(out.end(), text.begin(), text.end());
    out.insert(out.end(), rt.begin(), rt.end());
    out.insert(out.end(), map.begin(), map.end());
    if (out.size() != kOutSize) {
        std::printf("emit: size drift %zu != %zu\n", out.size(), kOutSize);
        return false;
    }
    return write_all(path, out.data(), out.size());
}

static bool
ingest(const char *path, std::vector<unsigned char> &text,
       std::vector<unsigned char> &rt, std::vector<unsigned char> &map)
{
    std::vector<unsigned char> buf;
    if (!read_all(path, buf) || buf.size() != kOutSize) {
        return false;
    }
    const auto *head = reinterpret_cast<const VaultHead *>(buf.data());
    if (head->magic != kMagic || head->textSize != kTextSize ||
        head->rtCount != kRtCount || head->mapBytes != kMapBytes) {
        return false;
    }
    text.assign(buf.begin() + sizeof(VaultHead),
                buf.begin() + sizeof(VaultHead) + kTextSize);
    rt.assign(buf.begin() + sizeof(VaultHead) + kTextSize,
              buf.begin() + sizeof(VaultHead) + kTextSize + kRtSize);
    map.assign(buf.begin() + sizeof(VaultHead) + kTextSize + kRtSize,
               buf.begin() + sizeof(VaultHead) + kTextSize + kRtSize + kMapBytes);
    return true;
}

// ---------------------------------------------------------------------------
// live harvest

static int
harvest_live(DWORD pid, const char *outPath, const char *mergePath,
             std::uintptr_t baseOverride)
{
    const std::uintptr_t base = baseOverride ? baseOverride : find_base(pid);
    if (!base) {
        std::printf("live: cannot locate RobloxPlayerBeta.exe in pid %lu\n",
                    static_cast<unsigned long>(pid));
        return 1;
    }
    std::printf("live: pid %lu base 0x%zX\n", static_cast<unsigned long>(pid), base);

    HANDLE h = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION,
                           FALSE, pid);
    if (!h) {
        std::printf("live: OpenProcess refused (%lu)\n", GetLastError());
        return 1;
    }

    std::vector<unsigned char> text(kTextSize, 0);
    std::vector<unsigned char> rt(kRtSize, 0);
    std::vector<unsigned char> map(kMapBytes, 0);

    if (mergePath && ingest(mergePath, text, rt, map)) {
        std::printf("live: merged prior container (%zu pages)\n", mapped_pages(map));
    }

    // .pdata first: it is always readable in a live process.
    {
        SIZE_T got = 0;
        if (!ReadProcessMemory(h, reinterpret_cast<LPCVOID>(base + kRtRva),
                               rt.data(), rt.size(), &got) || got != rt.size()) {
            std::printf("live: runtime block read failed (%lu)\n", GetLastError());
            CloseHandle(h);
            return 1;
        }
    }

    std::size_t harvested = 0;
    std::size_t plain = 0;
    std::size_t lifted = 0;
    std::size_t dark = 0;
    unsigned char page[0x1000];

    for (std::uint32_t p = 0; p < kPages; ++p) {
        const auto addr = base + kTextRva + p * 0x1000u;
        // the final page is short: .text ends mid-page.
        const std::size_t plen = (p + 1 == kPages)
            ? static_cast<std::size_t>(kTextSize - kPages * 0x1000u + 0x1000u)
            : sizeof(page);
        SIZE_T got = 0;

        if (map[p >> 3] & (1u << (p & 7))) {
            ++harvested;   // carried over from the merge
            continue;
        }
        if (ReadProcessMemory(h, reinterpret_cast<LPCVOID>(addr), page, plen, &got) &&
            got == plen) {
            std::memcpy(text.data() + p * 0x1000u, page, plen);
            map[p >> 3] |= 1u << (p & 7);
            ++harvested;
            ++plain;
            continue;
        }

        // locked: lift the guard, look, restore the guard exactly.
        DWORD oldp = 0;
        if (VirtualProtectEx(h, reinterpret_cast<LPVOID>(addr), 0x1000,
                             PAGE_EXECUTE_READ, &oldp)) {
            if (ReadProcessMemory(h, reinterpret_cast<LPCVOID>(addr), page, plen, &got) &&
                got == plen) {
                const double e = entropy(page, plen);
                if (e <= 7.5) {
                    std::memcpy(text.data() + p * 0x1000u, page, plen);
                    map[p >> 3] |= 1u << (p & 7);
                    ++harvested;
                    ++lifted;
                } else {
                    ++dark;   // still ciphertext: the game has not run it yet
                }
            } else {
                ++dark;
            }
            DWORD tmpp = 0;
            VirtualProtectEx(h, reinterpret_cast<LPVOID>(addr), 0x1000, oldp, &tmpp);
        } else {
            ++dark;
        }

        if ((p & 0x3FF) == 0) {
            std::fflush(stdout);
            std::printf("live: page %u/%u  got=%zu plain=%zu lifted=%zu dark=%zu\r",
                        p, kPages, harvested, plain, lifted, dark);
        }
    }
    std::fflush(stdout);
    std::printf("live: page %u/%u  got=%zu plain=%zu lifted=%zu dark=%zu\n",
                kPages, kPages, harvested, plain, lifted, dark);

    CloseHandle(h);

    if (!emit(outPath, text, rt, map)) {
        std::printf("live: emit failed\n");
        return 1;
    }
    std::printf("live: coverage %.2f%% (%zu/%u pages) -> %s\n",
                100.0 * static_cast<double>(mapped_pages(map)) / kPages,
                mapped_pages(map), kPages, outPath);
    if (mapped_pages(map) != kPages) {
        std::printf("live: dark pages remain — play the game (join a world, move\n"
                    "around, open menus) and re-run with --merge %s\n", outPath);
    }
    return 0;
}

// ---------------------------------------------------------------------------
// flat-file source

static int
harvest_file(const char *inPath, const char *outPath)
{
    std::vector<unsigned char> img;
    if (!read_all(inPath, img)) {
        std::printf("file: cannot read %s\n", inPath);
        return 1;
    }
    if (img.size() < static_cast<std::size_t>(kRtRva) + kRtSize) {
        std::printf("file: image too small (%zu bytes)\n", img.size());
        return 1;
    }
    std::printf("file: image %zu bytes — full coverage assumed\n", img.size());

    std::vector<unsigned char> text(img.begin() + kTextRva, img.begin() + kTextRva + kTextSize);
    std::vector<unsigned char> rt(img.begin() + kRtRva, img.begin() + kRtRva + kRtSize);
    std::vector<unsigned char> map(kMapBytes, 0xFF);

    if (!emit(outPath, text, rt, map)) {
        std::printf("file: emit failed\n");
        return 1;
    }
    std::printf("file: wrote %s (100%%)\n", outPath);
    return 0;
}

// ---------------------------------------------------------------------------
// reference-layout source: [text][u64 count][pdata count*12]

static int
harvest_ref(const char *inPath, const char *outPath)
{
    std::vector<unsigned char> raw;
    if (!read_all(inPath, raw)) {
        std::printf("ref: cannot read %s\n", inPath);
        return 1;
    }
    const long long textEnd = static_cast<long long>(raw.size()) - 8 - kRtSize;
    // the reference packs exactly [RVA 0x1000, 0x657D000) — the same
    // page-aligned span the container carries.
    if (textEnd < static_cast<long long>(kTextSize)) {
        std::printf("ref: source too small (text %lld < %u)\n", textEnd, kTextSize);
        return 1;
    }
    std::uint64_t count = 0;
    std::memcpy(&count, raw.data() + textEnd, sizeof(count));
    if (count != kRtCount) {
        std::printf("ref: count mismatch (0x%llX != 0x%X) — wrong build?\n",
                    static_cast<unsigned long long>(count), kRtCount);
        return 1;
    }
    // first pdata entry must look like .text's first function
    {
        std::uint32_t beg = 0, end = 0;
        std::memcpy(&beg, raw.data() + textEnd + 8, sizeof(beg));
        std::memcpy(&end, raw.data() + textEnd + 12, sizeof(end));
        if (beg != 0x1000 || end <= beg || end > 0x2000) {
            std::printf("ref: pdata head unexpected (0x%X..0x%X)\n", beg, end);
            return 1;
        }
    }
    std::printf("ref: verified [text 0..0x%X][count 0x%llX][pdata]\n",
                static_cast<unsigned>(textEnd),
                static_cast<unsigned long long>(count));

    std::vector<unsigned char> text(raw.begin(), raw.begin() + kTextSize);
    std::vector<unsigned char> rt(raw.begin() + textEnd + 8,
                                   raw.begin() + textEnd + 8 + kRtSize);
    std::vector<unsigned char> map(kMapBytes, 0xFF);   // full coverage

    if (!emit(outPath, text, rt, map)) {
        std::printf("ref: emit failed\n");
        return 1;
    }
    std::printf("ref: wrote %s (100%%, full flag set)\n", outPath);
    return 0;
}

// ---------------------------------------------------------------------------

int
main(int argc, char **argv)
{
    if (argc >= 3 && std::strcmp(argv[1], "cover") == 0) {
        std::vector<unsigned char> text, rt, map;
        if (!ingest(argv[2], text, rt, map)) {
            std::printf("cover: container unreadable\n");
            return 1;
        }
        std::printf("cover: %.2f%% (%zu/%u pages) full=%s\n",
                    100.0 * static_cast<double>(mapped_pages(map)) / kPages,
                    mapped_pages(map), kPages,
                    (mapped_pages(map) == kPages) ? "yes" : "no");
        return 0;
    }
    if (argc >= 4 && std::strcmp(argv[1], "ref") == 0) {
        return harvest_ref(argv[2], argv[3]);
    }
    if (argc >= 4 && std::strcmp(argv[1], "file") == 0) {
        return harvest_file(argv[2], argv[3]);
    }
    if (argc >= 4 && std::strcmp(argv[1], "live") == 0) {
        const DWORD pid = static_cast<DWORD>(std::strtoul(argv[2], nullptr, 0));
        const char *merge = nullptr;
        std::uintptr_t baseOverride = 0;
        for (int i = 4; i + 1 < argc; i += 2) {
            if (std::strcmp(argv[i], "--merge") == 0) {
                merge = argv[i + 1];
            } else if (std::strcmp(argv[i], "--base") == 0) {
                baseOverride = std::strtoull(argv[i + 1], nullptr, 0);
            }
        }
        return harvest_live(pid, argv[3], merge, baseOverride);
    }
    std::printf("usage:\n"
                "  forage live <pid> <out.fem> [--base 0x..] [--merge old.fem]\n"
                "  forage ref  <reference-payload.bin> <out.fem>   ([text][u64 n][pdata])\n"
                "  forage file <flat-image.bin> <out.fem>\n"
                "  forage cover <in.fem>\n");
    return 1;
}
