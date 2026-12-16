"""
atlas_dumper.py — Dump all atlas.h FILL values from a live Roblox process.
Reads decrypted .text pages via ReadProcessMemory, finds Hyperion internals
by pattern matching, and outputs atlas.h-ready C++ snippets.

Usage:
    python -I atlas_dumper.py --pid <PID>
    python -I atlas_dumper.py --pid <PID> --out atlas_fills.h

Safe: read-only (ReadProcessMemory only), no writes, no injection.
"""

import ctypes
import ctypes.wintypes as wt
import struct
import sys
import argparse
import re
from collections import defaultdict

k32 = ctypes.windll.kernel32
ntdll = ctypes.windll.ntdll

PROCESS_VM_READ = 0x0010
PROCESS_QUERY_INFORMATION = 0x0400
MEM_COMMIT = 0x1000
PAGE_NOACCESS = 0x01

# PE geometry for version-70bb79661b974de9
IMAGE_BASE = 0x00400000  # default for 64-bit Roblox (ASLR rebased at runtime)
TEXT_RVA = 0x00001000
TEXT_SIZE = 0x06807000
RDATA_RVA = 0x06809000
DATA_RVA = 0x08535000

class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_uint64),
        ("AllocationBase", ctypes.c_uint64),
        ("AllocationProtect", wt.DWORD),
        ("RegionSize", ctypes.c_uint64),
        ("State", wt.DWORD),
        ("Protect", wt.DWORD),
        ("Type", wt.DWORD),
    ]

def open_process(pid):
    h = k32.OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, pid)
    if not h:
        print(f"[!] OpenProcess failed for PID {pid}, error {k32.GetLastError()}")
        sys.exit(1)
    return h

def get_module_base(hProc, pid):
    """Find RobloxPlayerBeta.exe base address via EnumProcessModulesEx."""
    import ctypes
    psapi = ctypes.windll.psapi
    hMods = (ctypes.c_uint64 * 1024)()
    cbNeeded = wt.DWORD()
    psapi.EnumProcessModulesEx(hProc, ctypes.byref(hMods), ctypes.sizeof(hMods),
                                ctypes.byref(cbNeeded), 0x03)
    # First module is always the exe
    return hMods[0]

def rpm(hProc, addr, size):
    buf = ctypes.create_string_buffer(size)
    read = ctypes.c_size_t(0)
    ok = k32.ReadProcessMemory(hProc, ctypes.c_uint64(addr), buf, size, ctypes.byref(read))
    if not ok or read.value != size:
        return None
    return buf.raw

def rpm_safe(hProc, addr, size):
    """Read with fallback for partially readable regions."""
    data = rpm(hProc, addr, size)
    if data:
        return data
    # Try page by page
    result = bytearray(size)
    page = 0x1000
    for off in range(0, size, page):
        chunk = min(page, size - off)
        d = rpm(hProc, addr + off, chunk)
        if d:
            result[off:off+chunk] = d
    return bytes(result)

def scan_text_pages(hProc, base):
    """Read all accessible .text pages, return (data, bitmap)."""
    text_start = base + TEXT_RVA
    total_pages = (TEXT_SIZE + 0xFFF) // 0x1000
    data = bytearray(TEXT_SIZE)
    bitmap = bytearray(total_pages)
    readable = 0

    print(f"[*] Scanning {total_pages} .text pages starting at 0x{text_start:X}...")

    for i in range(total_pages):
        page_addr = text_start + i * 0x1000
        page_data = rpm(hProc, page_addr, 0x1000)
        if page_data:
            # Check if it's decrypted (not all zeros, not high entropy ciphertext)
            if page_data != b'\x00' * 0x1000:
                data[i*0x1000:(i+1)*0x1000] = page_data
                bitmap[i] = 1
                readable += 1

        if (i+1) % 1000 == 0:
            print(f"    {i+1}/{total_pages} pages scanned, {readable} readable...")

    pct = readable * 100.0 / total_pages
    print(f"[+] Coverage: {readable}/{total_pages} pages ({pct:.1f}%)")
    return bytes(data), bitmap, readable

def find_pattern(data, pattern, mask=None):
    """Find all occurrences of pattern in data. mask: '?' = wildcard."""
    results = []
    if mask is None:
        # Simple exact search
        start = 0
        while True:
            idx = data.find(pattern, start)
            if idx == -1:
                break
            results.append(idx)
            start = idx + 1
    else:
        plen = len(pattern)
        for i in range(len(data) - plen):
            match = True
            for j in range(plen):
                if mask[j] != '?' and data[i+j] != pattern[j]:
                    match = False
                    break
            if match:
                results.append(i)
    return results

def read_rdata_strings(hProc, base):
    """Read .rdata section to find string references."""
    rdata_start = base + RDATA_RVA
    rdata_size = 0x01D2C000  # from PE header
    print(f"[*] Reading .rdata ({rdata_size/1024/1024:.1f} MB)...")
    rdata = rpm_safe(hProc, rdata_start, min(rdata_size, 0x2000000))
    return rdata

def find_string_rvas(rdata, target_string):
    """Find RVAs of a string in .rdata."""
    encoded = target_string.encode('utf-8')
    results = []
    start = 0
    while True:
        idx = rdata.find(encoded, start)
        if idx == -1:
            break
        results.append(RDATA_RVA + idx)
        start = idx + 1
    return results

def find_xrefs_to_rva(text_data, bitmap, target_rva, base_rva=TEXT_RVA):
    """Find RIP-relative references to target_rva in .text."""
    results = []
    for i in range(len(text_data) - 7):
        page = i // 0x1000
        if not bitmap[page]:
            continue
        # LEA reg, [rip+disp32] patterns: 48 8D xx, 4C 8D xx
        # Also MOV, CALL with rip-relative
        if i >= 3:
            b0 = text_data[i-3]
            b1 = text_data[i-2]
            b2 = text_data[i-1]
            # Check for LEA with REX.W prefix
            if b0 in (0x48, 0x4C) and b1 == 0x8D:
                modrm = b2
                if (modrm & 0xC7) == 0x05:  # [rip+disp32]
                    disp = struct.unpack_from('<i', text_data, i)[0]
                    rip = base_rva + i + 4  # RIP after the instruction
                    effective = rip + disp
                    if effective == target_rva:
                        instr_addr = base_rva + i - 3
                        results.append(instr_addr)
    return results

def walk_back_to_prologue(text_data, bitmap, offset, max_back=256):
    """Walk backwards from an instruction to find function prologue."""
    # Common x64 prologues
    prologues = [
        bytes([0x48, 0x89, 0x5C, 0x24]),  # mov [rsp+xx], rbx
        bytes([0x40, 0x53]),                # push rbx (with REX)
        bytes([0x40, 0x55]),                # push rbp (with REX)
        bytes([0x48, 0x83, 0xEC]),          # sub rsp, imm8
        bytes([0x48, 0x81, 0xEC]),          # sub rsp, imm32
        bytes([0x55]),                       # push rbp
        bytes([0x53]),                       # push rbx
        bytes([0x56]),                       # push rsi
        bytes([0x41, 0x56]),                # push r14
        bytes([0x48, 0x8B, 0xC4]),          # mov rax, rsp
        bytes([0xCC]),                       # int3 (function boundary)
    ]

    for back in range(0, max_back):
        pos = offset - back
        if pos < 0:
            break
        page = pos // 0x1000
        if not bitmap[page]:
            continue
        for pro in prologues:
            if text_data[pos:pos+len(pro)] == pro:
                # Check that the byte before is CC, C3, or 00 (function boundary)
                if pos > 0 and text_data[pos-1] in (0xCC, 0xC3, 0x00, 0x90):
                    return pos
                # Still return if at page boundary
                if pos % 0x1000 == 0:
                    return pos
    return None

def dump_bytes_hex(data, count):
    """Format bytes as C++ array initializer."""
    return ', '.join(f'0x{b:02X}' for b in data[:count])

def find_identity_signature(text_data, bitmap):
    """Find the kIdSig pattern (identity writer hook point)."""
    sig = bytes([0x48, 0x89, 0x5C, 0x24, 0x20, 0x55, 0x56, 0x57,
                 0x41, 0x56, 0x41, 0x57, 0x48, 0x8D, 0x6C, 0x24])
    results = []
    for i in range(len(text_data) - len(sig)):
        page = i // 0x1000
        if not bitmap[page]:
            continue
        if text_data[i:i+len(sig)] == sig:
            results.append(TEXT_RVA + i)
    return results

def find_ep_new(text_data, bitmap, rdata, hProc, base):
    """Find the real client main (kEpNew) via tempest stub decode."""
    # The tempest stub at kTempestImg (0x0A07C000) contains: mov rax, imm64; push rax; ret
    # Read the tempest section from live process
    tempest_addr = base + 0x0A07C000
    stub = rpm(hProc, tempest_addr, 0x20)
    if stub and stub[0] == 0x48 and stub[1] == 0xB8:
        target = struct.unpack_from('<Q', stub, 2)[0]
        rva = target - base
        print(f"[+] kEpNew: tempest stub points to 0x{rva:08X}")
        return rva
    # Fallback: search for entrypoint pattern
    return None

def find_tls_callbacks(hProc, base):
    """Read TLS directory and callback array from live process."""
    # PE TLS directory is at a known location in the PE header
    # Read PE header
    pe_header = rpm(hProc, base, 0x1000)
    if not pe_header:
        return []

    # Find TLS directory RVA from optional header
    e_lfanew = struct.unpack_from('<I', pe_header, 0x3C)[0]
    opt_start = e_lfanew + 0x18  # optional header
    # TLS directory is data directory index 9
    dd_start = opt_start + 0x70  # start of data directories (64-bit)
    tls_rva = struct.unpack_from('<I', pe_header, dd_start + 9*8)[0]
    tls_size = struct.unpack_from('<I', pe_header, dd_start + 9*8 + 4)[0]

    if tls_rva == 0:
        print("[*] No TLS directory in PE header (expected — Hyperion adds at runtime)")
        # Try to read TLS callback array from known offset patterns
        return []

    # Read TLS directory
    tls_dir = rpm(hProc, base + tls_rva, 40)
    if not tls_dir:
        return []

    # AddressOfCallBacks is at offset 24 in IMAGE_TLS_DIRECTORY64
    cb_addr = struct.unpack_from('<Q', tls_dir, 24)[0]
    if cb_addr == 0:
        print("[*] TLS AddressOfCallBacks is NULL (Hyperion patches at runtime)")
        return []

    # Read callback array (up to 16 entries)
    cb_data = rpm(hProc, cb_addr, 128)
    if not cb_data:
        return []

    callbacks = []
    for i in range(16):
        val = struct.unpack_from('<Q', cb_data, i*8)[0]
        if val == 0:
            break
        rva = val - base
        callbacks.append(rva)
        print(f"[+] kTls[{i}] = 0x{rva:08X}")

    return callbacks

def find_svc_returns(text_data, bitmap):
    """Find service return addresses by looking for the fault prolog pattern."""
    # kFaultProlog = EB 05 B8 01 00 00 00
    prolog = bytes([0xEB, 0x05, 0xB8, 0x01, 0x00, 0x00, 0x00])
    results = []
    for i in range(len(text_data) - len(prolog)):
        page = i // 0x1000
        if not bitmap[page]:
            continue
        if text_data[i:i+len(prolog)] == prolog:
            rva = TEXT_RVA + i
            results.append(rva)
    return results

def find_yara_scanner(text_data, bitmap):
    """Find YARA scanner entry by looking for the scan pattern."""
    # The scanner typically has a distinctive pattern of:
    # sub rsp, XX; mov [rsp+XX], rbx; ... followed by YARA-related calls
    # Look for E8 calls that are within the scanner body
    # For now, return candidates based on pattern
    pass

def main():
    parser = argparse.ArgumentParser(description='Dump atlas.h FILL values from live Roblox')
    parser.add_argument('--pid', type=int, required=True, help='Roblox process PID')
    parser.add_argument('--out', type=str, default=None, help='Output file for atlas fills')
    args = parser.parse_args()

    print(f"[*] atlas_dumper.py — targeting PID {args.pid}")
    print(f"[*] Target: version-70bb79661b974de9")

    hProc = open_process(args.pid)
    base = get_module_base(hProc, args.pid)
    print(f"[+] Module base: 0x{base:X}")

    results = {}

    # 1. Find kEpNew from tempest stub
    print("\n=== Entrypoint ===")
    ep = find_ep_new(None, None, None, hProc, base)
    if ep:
        results['kEpNew'] = ep

    # 2. TLS callbacks
    print("\n=== TLS Callbacks ===")
    tls = find_tls_callbacks(hProc, base)
    results['kTls'] = tls

    # 3. Scan .text pages
    print("\n=== Text Section Scan ===")
    text_data, bitmap, coverage = scan_text_pages(hProc, base)

    if coverage < 100:
        print(f"[!] Low coverage ({coverage} pages). Play the game longer for more decrypted pages.")

    # 4. Find identity signature
    print("\n=== Identity Signature ===")
    id_sigs = find_identity_signature(text_data, bitmap)
    for s in id_sigs:
        print(f"[+] kIdSig match at 0x{s:08X}")

    # 5. Find fault prolog sites (service return addresses)
    print("\n=== Fault Service Prologues ===")
    fault_sites = find_svc_returns(text_data, bitmap)
    print(f"[+] Found {len(fault_sites)} fault prolog sites")
    for i, s in enumerate(fault_sites[:20]):
        print(f"    [{i}] 0x{s:08X}")

    # 6. Read .rdata and find string xrefs
    print("\n=== String Xref Search ===")
    rdata = read_rdata_strings(hProc, base)

    search_strings = {
        'kTraySpawn': ['CreateProcessW', 'RobloxPlayerBeta'],
        'kScanner': ['yr_rules_scan', 'yara'],
        'kTattletale': ['tattletale', 'report'],
        'kMux': ['BCryptGenRandom', 'session'],
        'kPng': ['png', 'capability'],
        'kIdJson': ['identity', 'json'],
        'kHyperionInit': ['hyperion', 'byfron'],
    }

    for target_name, search_terms in search_strings.items():
        for term in search_terms:
            rvas = find_string_rvas(rdata, term)
            if rvas:
                print(f"\n  String '{term}' found at {len(rvas)} locations")
                for rva in rvas[:3]:
                    xrefs = find_xrefs_to_rva(text_data, bitmap, rva)
                    for xref in xrefs:
                        pro = walk_back_to_prologue(text_data, bitmap, xref - TEXT_RVA)
                        if pro is not None:
                            func_rva = TEXT_RVA + pro
                            print(f"    [{target_name}] xref at 0x{xref:08X} -> prologue at 0x{func_rva:08X}")
                            if target_name not in results:
                                results[target_name] = func_rva

    # 7. For found addresses, dump original bytes for patch signatures
    print("\n=== Patch Signature Bytes ===")
    patch_defs = {
        'kScanner': ('kYaraScanOld', 24),
        'kTattletale': ('kTattletaleOld', 10),
        'kPng': ('kPngOld', 7),
        'kTraySpawn': ('kTraySpawnOld', 6),
        'kTrayClose': ('kTrayCloseOld', 6),
    }

    for addr_name, (patch_name, size) in patch_defs.items():
        if addr_name in results:
            rva = results[addr_name]
            offset = rva - TEXT_RVA
            page = offset // 0x1000
            if bitmap[page]:
                original = text_data[offset:offset+size]
                results[patch_name] = original
                print(f"[+] {patch_name}[{size}] = {{{dump_bytes_hex(original, size)}}}")

    # 8. Read kLua original bytes (already known address 0x02137460)
    kLua_offset = 0x02137460 - TEXT_RVA
    kLua_page = kLua_offset // 0x1000
    if bitmap[kLua_page]:
        lua_bytes = text_data[kLua_offset:kLua_offset+24]
        print(f"[+] kLuaOld[24] verify = {{{dump_bytes_hex(lua_bytes, 24)}}}")

    # 9. Output results
    print("\n" + "="*60)
    print("=== ATLAS.H FILL VALUES ===")
    print("="*60)

    out_lines = []
    out_lines.append("// atlas_fills.h — auto-generated by atlas_dumper.py")
    out_lines.append(f"// PID: {args.pid}, coverage: {coverage} pages")
    out_lines.append("")

    if 'kEpNew' in results:
        out_lines.append(f"inline constexpr std::uint32_t kEpNew = 0x{results['kEpNew']:08X}u;")

    if 'kTls' in results and results['kTls']:
        out_lines.append("inline constexpr std::uint32_t kTls[] = {")
        for t in results['kTls']:
            out_lines.append(f"    0x{t:08X}u,")
        out_lines.append("};")

    for name in ['kMux', 'kProxy', 'kPng', 'kIdJson', 'kTraySpawn', 'kTrayClose',
                 'kScanner', 'kHyperionInit', 'kHyperionStart', 'kHookWake',
                 'kUnarmedRep', 'kKill1', 'kKill2', 'kTattletale']:
        if name in results and isinstance(results[name], int):
            out_lines.append(f"inline constexpr std::uint32_t {name} = 0x{results[name]:08X}u;")

    for patch_name in ['kYaraScanOld', 'kTattletaleOld', 'kPngOld', 'kTraySpawnOld', 'kTrayCloseOld']:
        if patch_name in results:
            data = results[patch_name]
            out_lines.append(f"inline constexpr unsigned char {patch_name}[{len(data)}] = {{{dump_bytes_hex(data, len(data))}}};")

    if fault_sites:
        out_lines.append("")
        out_lines.append("// Fault prolog sites (candidates for kSvc[].Ret):")
        for i, s in enumerate(fault_sites):
            out_lines.append(f"//   [{i}] 0x{s:08X}")

    output = '\n'.join(out_lines)
    print(output)

    if args.out:
        with open(args.out, 'w') as f:
            f.write(output + '\n')
        print(f"\n[+] Written to {args.out}")

    # Summary
    print(f"\n[*] Summary: {len([k for k,v in results.items() if v])} values found")
    print(f"[*] Coverage: {coverage} pages decrypted")
    if coverage < 5000:
        print("[!] RECOMMENDATION: Play the game actively for 5-10 minutes,")
        print("    then re-run this script for better coverage.")

    k32.CloseHandle(hProc)

if __name__ == '__main__':
    main()
