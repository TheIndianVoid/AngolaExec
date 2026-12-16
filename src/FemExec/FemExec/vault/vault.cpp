// vault.cpp — resource extraction + container verification.

#include "vault.h"
#include "../conf/tune.h"
#include "../atlas/atlas.h"
#include "../kit/mem.h"
#include "../kit/log.h"
#include "../core/state.h"

#include <windows.h>
#include <cstring>
#include <vector>

extern "C" int Mem7zExtract(const void *src, size_t srcLen, void *dst, size_t dstLen);

namespace fem {
namespace vault {

namespace {

// the 7z glue picks the archive entry by exact size, so the container
// length is canonical: head | text | rt | fixed-size page bitmap.
constexpr std::size_t kOutSize =
    sizeof(VaultHead) + off::kTextSize + off::kRtSize + off::kTextMapBytes;

} // namespace

bool
open(Vault &out)
{
    const HRSRC res = FindResourceW(g.self, L"VAULT", RT_RCDATA);
    HGLOBAL hold;
    const unsigned char *raw;
    DWORD packed;
    std::vector<unsigned char> buf;
    const VaultHead *head;
    const unsigned char *p;

    if (!res) {
        FEM_SAY("vault: resource missing");
        return false;
    }
    packed = SizeofResource(g.self, res);
    if (!packed) {
        return false;
    }
    hold = LoadResource(g.self, res);
    if (!hold) {
        return false;
    }
    raw = static_cast<const unsigned char *>(LockResource(hold));
    if (!raw) {
        return false;
    }

    // forage emits a raw uncompressed container (magic 'FEMV' at byte 0).
    // keep 7z as a fallback path for the day we actually compress the resource.
    if (packed >= sizeof(VaultHead) &&
        *reinterpret_cast<const std::uint32_t *>(raw) == kVaultMagic) {
        buf.assign(raw, raw + packed);
        FEM_SAY("vault: raw container");
    } else {
        buf.resize(kOutSize);
        if (!Mem7zExtract(raw, packed, buf.data(), buf.size())) {
            FEM_SAY("vault: 7z extract failed");
            return false;
        }
    }

    head = reinterpret_cast<const VaultHead *>(buf.data());
    if (head->magic != kVaultMagic || head->version != kVaultVer) {
        FEM_SAY("vault: bad magic/version");
        return false;
    }
    if (head->textRva != off::kTextRva || head->textSize != off::kTextSize) {
        FEM_SAY("vault: text geometry mismatch");
        return false;
    }
    if (head->rtRva != off::kRuntime || head->rtCount != off::kRtCount) {
        FEM_SAY("vault: runtime geometry mismatch");
        return false;
    }
    if (head->mapBytes != off::kTextMapBytes) {
        FEM_SAY("vault: page map size mismatch");
        return false;
    }

    p = buf.data() + sizeof(VaultHead);
    if (fem::crc32(p, head->textSize) != head->crcText) {
        FEM_SAY("vault: text crc mismatch");
        return false;
    }
    p += head->textSize;
    if (fem::crc32(p, head->rtCount * 12u) != head->crcRt) {
        FEM_SAY("vault: runtime crc mismatch");
        return false;
    }
    p += head->rtCount * 12u;

    // move the buffer into a heap allocation that outlives this frame;
    // the payload is large so we never copy it again after this point.
    auto *keep = new std::vector<unsigned char>(std::move(buf));
    const unsigned char *base = keep->data();

    out.text = base + sizeof(VaultHead);
    out.textSize = head->textSize;
    out.rt = base + sizeof(VaultHead) + head->textSize;
    out.rtCount = head->rtCount;
    out.map = head->mapBytes ? base + sizeof(VaultHead) + head->textSize + head->rtCount * 12u : nullptr;
    out.mapBytes = head->mapBytes;
    out.full = (head->flags & kFlagFull) != 0;
    if (!out.full) {
        FEM_SAY("vault: partial coverage payload — cold pages left as loaded");
    }
    return true;
}

} // namespace vault
} // namespace fem
