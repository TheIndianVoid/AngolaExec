"""
iat_dumper.py - Dump the IAT from a live Roblox process for atlas_imports.h.
Hyperion strips the import directory and rebuilds it at runtime.
This scans all readable sections for pointers into loaded DLL exports.

Usage:
    python -I iat_dumper.py --pid <PID>
    python -I iat_dumper.py --pid <PID> --out atlas_imports.h

Safe: read-only (ReadProcessMemory only).
"""

import ctypes
import ctypes.wintypes as wt
import struct
import sys
import argparse

k32 = ctypes.windll.kernel32
psapi = ctypes.windll.psapi

PROCESS_VM_READ = 0x0010
PROCESS_QUERY_INFORMATION = 0x0400

def open_process(pid):
    h = k32.OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, pid)
    if not h:
        print(f"[!] OpenProcess failed for PID {pid}")
        sys.exit(1)
    return h

def rpm(hProc, addr, size):
    buf = ctypes.create_string_buffer(size)
    read = ctypes.c_size_t(0)
    ok = k32.ReadProcessMemory(hProc, ctypes.c_uint64(addr), buf, size, ctypes.byref(read))
    if not ok or read.value != size:
        return None
    return buf.raw

def get_module_base(hProc):
    hMods = (ctypes.c_uint64 * 1024)()
    cbNeeded = wt.DWORD()
    psapi.EnumProcessModulesEx(hProc, ctypes.byref(hMods), ctypes.sizeof(hMods),
                                ctypes.byref(cbNeeded), 0x03)
    return hMods[0]

def get_loaded_modules(hProc):
    hMods = (ctypes.c_uint64 * 2048)()
    cbNeeded = wt.DWORD()
    psapi.EnumProcessModulesEx(hProc, ctypes.byref(hMods), ctypes.sizeof(hMods),
                                ctypes.byref(cbNeeded), 0x03)

    nMods = cbNeeded.value // 8
    modules = {}

    for i in range(nMods):
        hMod = hMods[i]
        name_buf = ctypes.create_unicode_buffer(260)
        psapi.GetModuleBaseNameW(hProc, ctypes.c_uint64(hMod), name_buf, 260)
        name = name_buf.value

        if not name:
            continue

        header = rpm(hProc, hMod, 0x1000)
        if not header:
            continue

        try:
            e_lfanew = struct.unpack_from('<I', header, 0x3C)[0]
            if e_lfanew > 0x800:
                continue
            opt_start = e_lfanew + 0x18
            dd_start = opt_start + 0x70
            export_rva = struct.unpack_from('<I', header, dd_start)[0]
            export_size = struct.unpack_from('<I', header, dd_start + 4)[0]

            if export_rva == 0:
                continue

            export_dir = rpm(hProc, hMod + export_rva, min(export_size, 0x10000))
            if not export_dir:
                continue

            n_names = struct.unpack_from('<I', export_dir, 24)[0]
            addr_table_rva = struct.unpack_from('<I', export_dir, 28)[0]
            name_table_rva = struct.unpack_from('<I', export_dir, 32)[0]
            ordinal_table_rva = struct.unpack_from('<I', export_dir, 36)[0]

            if n_names > 10000:
                continue

            name_ptrs = rpm(hProc, hMod + name_table_rva, n_names * 4)
            ordinals = rpm(hProc, hMod + ordinal_table_rva, n_names * 2)
            addrs = rpm(hProc, hMod + addr_table_rva, (n_names + 100) * 4)

            if not name_ptrs or not ordinals or not addrs:
                continue

            exports = {}
            for j in range(n_names):
                name_rva = struct.unpack_from('<I', name_ptrs, j*4)[0]
                ordinal = struct.unpack_from('<H', ordinals, j*2)[0]
                func_rva = struct.unpack_from('<I', addrs, ordinal*4)[0]

                fn_name_data = rpm(hProc, hMod + name_rva, 256)
                if fn_name_data:
                    fn_name = fn_name_data.split(b'\x00')[0].decode('ascii', errors='replace')
                    exports[hMod + func_rva] = (name.lower(), fn_name)

            modules[name.lower()] = (hMod, exports)
        except Exception:
            continue

    return modules

def main():
    parser = argparse.ArgumentParser(description='Dump IAT from live Roblox')
    parser.add_argument('--pid', type=int, required=True)
    parser.add_argument('--out', type=str, default=None)
    args = parser.parse_args()

    print(f"[*] iat_dumper.py - targeting PID {args.pid}")

    hProc = open_process(args.pid)
    base = get_module_base(hProc)
    print(f"[+] Module base: 0x{base:X}")

    print("[*] Enumerating loaded modules...")
    modules = get_loaded_modules(hProc)
    print(f"[+] Found {len(modules)} modules")

    # Build reverse lookup: address -> (module, function)
    addr_to_func = {}
    for mod_name, (mod_base, exports) in modules.items():
        for addr, (dll, fn) in exports.items():
            addr_to_func[addr] = (dll, fn)

    print(f"[+] {len(addr_to_func)} total exported functions indexed")

    # Hyperion strips the PE import directory. Scan all readable data sections
    # for 8-byte pointers that resolve to a loaded DLL export.
    scan_regions = [
        (0x06809000, 0x01D2C000, ".rdata"),
        (0x08535000, 0x014ED000, ".data"),
        (0x09E82000, 0x001FC000, ".didat"),
    ]

    imports = []
    seen_addrs = set()

    for region_rva, region_size, region_name in scan_regions:
        region_count = 0
        chunk_size = 0x100000
        for chunk_off in range(0, region_size, chunk_size):
            actual_size = min(chunk_size, region_size - chunk_off)
            chunk_rva = region_rva + chunk_off
            chunk_data = rpm(hProc, base + chunk_rva, actual_size)
            if not chunk_data:
                continue

            n_qwords = actual_size // 8
            for i in range(n_qwords):
                ptr = struct.unpack_from('<Q', chunk_data, i*8)[0]
                if ptr == 0 or ptr < 0x10000:
                    continue

                if ptr in addr_to_func:
                    dll, fn = addr_to_func[ptr]
                    rva = chunk_rva + i * 8
                    if rva not in seen_addrs:
                        imports.append((rva, dll, fn))
                        seen_addrs.add(rva)
                        region_count += 1

        print(f"[*] {region_name}: {region_count} imports found")

    print(f"[+] Total: {len(imports)} IAT entries")

    # Group by module
    by_module = {}
    for rva, dll, fn in imports:
        if dll not in by_module:
            by_module[dll] = []
        by_module[dll].append((rva, fn))

    for mod, entries in sorted(by_module.items()):
        print(f"  {mod}: {len(entries)} imports")

    # Generate atlas_imports.h
    lines = []
    lines.append("// atlas_imports.h - auto-generated by iat_dumper.py")
    lines.append(f"// PID: {args.pid}, {len(imports)} entries")
    lines.append("#pragma once")
    lines.append("")
    lines.append("inline constexpr Import kImports[] = {")

    for rva, dll, fn in sorted(imports, key=lambda x: x[0]):
        lines.append(f'    {{"{dll}", "{fn}", 0x{rva:08X}u}},')

    lines.append("};")
    lines.append(f"inline constexpr std::size_t kImportCount = {len(imports)};")

    output = '\n'.join(lines)

    if args.out:
        with open(args.out, 'w') as f:
            f.write(output + '\n')
        print(f"\n[+] Written to {args.out}")
    else:
        print("\n" + output[:3000])
        if len(output) > 3000:
            print(f"... ({len(imports)} total entries)")

    k32.CloseHandle(hProc)

if __name__ == '__main__':
    main()
