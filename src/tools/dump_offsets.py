"""
dump_offsets.py — extract PE header values and IAT from RobloxPlayerBeta.exe
for use in atlas.h and atlas_imports.h.

Usage:
    python -I dump_offsets.py <path-to-RobloxPlayerBeta.exe>

Requires: pip install pefile
"""

import sys
import os
import struct

try:
    import pefile
except ImportError:
    print("ERROR: pefile not installed. Run: pip install pefile")
    sys.exit(1)


def dump_pe_header(pe, path):
    """Dump key PE header values for atlas.h."""
    opt = pe.OPTIONAL_HEADER

    print("=" * 60)
    print(f"PE Analysis: {os.path.basename(path)}")
    print("=" * 60)
    print()

    # version hash from parent directory name
    dirname = os.path.basename(os.path.dirname(path))
    print(f"// Version directory: {dirname}")
    print()

    print("// --- PE Header Values for atlas.h ---")
    print(f"inline constexpr std::uint32_t kImageSize   = 0x{opt.SizeOfImage:08X};")
    print(f"inline constexpr std::uint32_t kEpOrig      = 0x{opt.AddressOfEntryPoint:08X};")
    print()

    # sections
    print("// --- Section Layout ---")
    for s in pe.sections:
        name = s.Name.rstrip(b'\x00').decode('ascii', errors='replace')
        print(f"//   {name:10s}  VA=0x{s.VirtualAddress:08X}  "
              f"VSize=0x{s.Misc_VirtualSize:08X}  "
              f"RawSize=0x{s.SizeOfRawData:08X}  "
              f"Chars=0x{s.Characteristics:08X}")
    print()

    # find .text section
    text_sec = None
    for s in pe.sections:
        if s.Name.startswith(b'.text'):
            text_sec = s
            break

    if text_sec:
        text_rva = text_sec.VirtualAddress
        text_vsize = text_sec.Misc_VirtualSize
        # page-align up
        text_pages = (text_vsize + 0xFFF) >> 12
        text_aligned = text_pages << 12
        print(f"inline constexpr std::uint32_t kTextRva    = 0x{text_rva:08X};")
        print(f"inline constexpr std::uint32_t kTextSize   = 0x{text_aligned:08X};")
        print(f"inline constexpr std::uint32_t kTextPages  = 0x{text_pages:X};")
        print(f"inline constexpr std::uint32_t kTextMap    = 0x{text_aligned:08X};")
        print()

    # find .pdata (exception directory)
    pdata_sec = None
    for s in pe.sections:
        if s.Name.startswith(b'.pdata'):
            pdata_sec = s
            break

    if pdata_sec:
        rt_rva = pdata_sec.VirtualAddress
        rt_size = pdata_sec.Misc_VirtualSize
        rt_count = rt_size // 12
        print(f"inline constexpr std::uint32_t kRuntime    = 0x{rt_rva:08X};")
        print(f"inline constexpr std::uint32_t kRtCount    = 0x{rt_count:08X};")
        print()

    # find tempest / byfron sections
    for s in pe.sections:
        name = s.Name.rstrip(b'\x00').decode('ascii', errors='replace')
        if name in ('tempest', '.byfron'):
            print(f"// Hyperion section: {name}  VA=0x{s.VirtualAddress:08X}  Size=0x{s.Misc_VirtualSize:08X}")
    print()

    # TLS directory
    if hasattr(pe, 'DIRECTORY_ENTRY_TLS'):
        tls = pe.DIRECTORY_ENTRY_TLS.struct
        print(f"// TLS Directory:")
        print(f"//   AddressOfCallBacks = 0x{tls.AddressOfCallBacks:016X}")
        cb_rva = tls.AddressOfCallBacks - opt.ImageBase if tls.AddressOfCallBacks else 0
        if cb_rva > 0 and cb_rva < opt.SizeOfImage:
            print("//   TLS Callbacks:")
            idx = 0
            while idx < 32:
                try:
                    addr_bytes = pe.get_data(cb_rva + idx * 8, 8)
                    if len(addr_bytes) < 8:
                        break
                    addr = struct.unpack('<Q', addr_bytes)[0]
                    if addr == 0:
                        break
                    rva = addr - opt.ImageBase
                    print(f"//     [{idx}] RVA = 0x{rva:08X}")
                    idx += 1
                except Exception:
                    break
            print()
            print("inline constexpr std::uint32_t kTls[] = {")
            idx = 0
            while idx < 32:
                try:
                    addr_bytes = pe.get_data(cb_rva + idx * 8, 8)
                    if len(addr_bytes) < 8:
                        break
                    addr = struct.unpack('<Q', addr_bytes)[0]
                    if addr == 0:
                        break
                    rva = addr - opt.ImageBase
                    print(f"    0x{rva:08X},")
                    idx += 1
                except Exception:
                    break
            print("};")
        else:
            print("//   TLS callbacks: null pointer or relocated")
            print("//   FILL: dump TLS callbacks from IDA/Ghidra")
        print()


def dump_imports(pe, outpath=None):
    """Dump full import table for atlas_imports.h."""
    if not hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
        print("ERROR: No import directory found")
        return

    lines = []
    lines.append("// atlas_imports.h — auto-generated import table")
    lines.append("// regenerate with: python -I dump_offsets.py <exe>")
    lines.append("")
    lines.append("#pragma once")
    lines.append("#include <cstdint>")
    lines.append("")
    lines.append("namespace fem { namespace off {")
    lines.append("")
    lines.append("struct Import {")
    lines.append("    std::uint32_t Rva;")
    lines.append("    const char   *Mod;")
    lines.append("    const char   *Fn;")
    lines.append("};")
    lines.append("")

    base = pe.OPTIONAL_HEADER.ImageBase
    count = 0
    entries = []

    for entry in pe.DIRECTORY_ENTRY_IMPORT:
        dll_name = entry.dll.decode('ascii', errors='replace')
        for imp in entry.imports:
            iat_rva = imp.address - base if imp.address else 0
            if imp.name:
                fn_name = imp.name.decode('ascii', errors='replace')
                entries.append(f'    {{0x{iat_rva:08X}, "{dll_name}", "{fn_name}"}},')
            elif imp.ordinal is not None:
                entries.append(f'    {{0x{iat_rva:08X}, "{dll_name}", "#{imp.ordinal}"}},')
            count += 1

    lines.append(f"inline constexpr std::size_t kImportCount = {count};")
    lines.append(f"inline constexpr Import kImports[kImportCount] = {{")
    lines.extend(entries)
    lines.append("};")
    lines.append("")
    lines.append("} } // namespace fem::off")
    lines.append("")

    text = "\n".join(lines)
    if outpath:
        with open(outpath, 'w') as f:
            f.write(text)
        print(f"Wrote {count} imports to {outpath}")
    else:
        print(f"// {count} imports total")
        # print first 20 and last 5 as preview
        for line in entries[:20]:
            print(line)
        if len(entries) > 25:
            print(f"    // ... {len(entries) - 25} more entries ...")
        for line in entries[-5:]:
            print(line)

    return count


def dump_forage_constants(pe):
    """Dump geometry constants for forage.cpp."""
    text_sec = None
    pdata_sec = None
    for s in pe.sections:
        if s.Name.startswith(b'.text'):
            text_sec = s
        if s.Name.startswith(b'.pdata'):
            pdata_sec = s

    if text_sec and pdata_sec:
        text_rva = text_sec.VirtualAddress
        text_pages = (text_sec.Misc_VirtualSize + 0xFFF) >> 12
        text_size = text_pages << 12
        rt_rva = pdata_sec.VirtualAddress
        rt_count = pdata_sec.Misc_VirtualSize // 12

        print()
        print("// --- forage.cpp constants ---")
        print(f"static constexpr std::uint32_t kTextRva   = 0x{text_rva:08X}u;")
        print(f"static constexpr std::uint32_t kTextSize  = 0x{text_size:08X}u;")
        print(f"static constexpr std::uint32_t kRtRva     = 0x{rt_rva:08X}u;")
        print(f"static constexpr std::uint32_t kRtCount  = 0x{rt_count:08X}u;")


def main():
    if len(sys.argv) < 2:
        print("Usage: python -I dump_offsets.py <RobloxPlayerBeta.exe> [--imports-out <path>]")
        sys.exit(1)

    exe_path = sys.argv[1]
    imports_out = None
    if '--imports-out' in sys.argv:
        idx = sys.argv.index('--imports-out')
        if idx + 1 < len(sys.argv):
            imports_out = sys.argv[idx + 1]

    if not os.path.isfile(exe_path):
        print(f"ERROR: File not found: {exe_path}")
        sys.exit(1)

    print(f"Loading {exe_path} ({os.path.getsize(exe_path):,} bytes)...")
    pe = pefile.PE(exe_path)

    dump_pe_header(pe, exe_path)
    dump_imports(pe, imports_out)
    dump_forage_constants(pe)

    pe.close()
    print()
    print("Done. Manual offset work still needed:")
    print("  - kEpNew (real WinMain): trace entry stub in IDA/Ghidra")
    print("  - Patch sites (kPng, kLua, kTray, etc.): pattern search in IDA")
    print("  - YARA kills, QoS gates: pattern search")
    print("  - Challenge service rules (kSvc[]): disassemble Hyperion stubs")
    print("  - Module offsets (Update.hpp): search for known strings/patterns")


if __name__ == "__main__":
    main()
