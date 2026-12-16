// graft.cpp — restore engine.

#include "graft.h"
#include "../atlas/atlas.h"
#include "../kit/mem.h"
#include "../kit/log.h"
#include "../core/state.h"

#include <windows.h>
#include <cstring>

namespace fem {
namespace graft {

bool
sew(const vault::Vault &v)
{
    // .text: write only the pages the payload actually holds. dark
    // pages keep whatever the OS mapped from disk so a fuller payload
    // can replace them later without any coordination.
    //
    // the payload's text region is the full page-aligned span through
    // the .rodata boundary (0x657C000 bytes) — NOT the section
    // VirtualSize — and there is no zeroed tail: the packer's span
    // is the truth.
    if (!v.map) {
        if (!wr(g.base + off::kTextRva, v.text, v.textSize, PAGE_EXECUTE_READ)) {
            FEM_SAY("graft: full text write failed");
            return false;
        }
    } else {
        std::size_t run = 0;
        for (std::size_t page = 0; page <= off::kTextPages; ++page) {
            const bool mapped = page < off::kTextPages && page_mapped(v.map, page);
            if (mapped) {
                ++run;
                continue;
            }
            if (run) {
                const std::size_t off = (page - run) * 0x1000u;
                // the final page is short: clamp the run to the span.
                std::size_t len = run * 0x1000u;
                if (off + len > off::kTextSize) {
                    len = off::kTextSize - off;
                }
                if (!wr(g.base + off::kTextRva + off, v.text + off, len, PAGE_EXECUTE_READ)) {
                    FEM_SAY("graft: text run write failed");
                    return false;
                }
                run = 0;
            }
            if (page == off::kTextPages) {
                break;
            }
        }
    }

    // exception directory: fully sourced.
    if (!wr(g.base + off::kRuntime, v.rt, v.rtCount * 12u, PAGE_READONLY)) {
        FEM_SAY("graft: runtime write failed");
        return false;
    }
    return true;
}

bool
sections()
{
    auto *dos = reinterpret_cast<IMAGE_DOS_HEADER *>(g.base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0) {
        return false;
    }
    auto *nt = reinterpret_cast<IMAGE_NT_HEADERS64 *>(g.base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        return false;
    }
    auto *sh = IMAGE_FIRST_SECTION(nt);
    bool text = false;
    bool tempest = false;

    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        const bool isText = std::strncmp(reinterpret_cast<const char *>(sh[i].Name),
                                          ".text", IMAGE_SIZEOF_SHORT_NAME) == 0;
        const bool isTempest = std::strncmp(reinterpret_cast<const char *>(sh[i].Name),
                                            "tempest", IMAGE_SIZEOF_SHORT_NAME) == 0;
        if (!isText && !isTempest) {
            continue;
        }
        DWORD oldp = 0;
        DWORD tmpp = 0;
        if (!VirtualProtect(&sh[i].Characteristics, sizeof(sh[i].Characteristics),
                            PAGE_READWRITE, &oldp)) {
            return false;
        }
        sh[i].Characteristics = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;
        VirtualProtect(&sh[i].Characteristics, sizeof(sh[i].Characteristics), oldp, &tmpp);
        text |= isText;
        tempest |= isTempest;
    }
    return text && tempest;
}

} // namespace graft
} // namespace fem
