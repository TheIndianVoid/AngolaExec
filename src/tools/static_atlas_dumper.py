"""
static_atlas_dumper.py - Extract all atlas.h FILL values from a DECRYPTED
RobloxPlayerBeta exe (full .text available, no Hyperion encryption).
Reads the file on disk — no live process needed.

Usage:
    python -I static_atlas_dumper.py --exe <path> --out atlas_fills.h
"""

import struct
import sys
import argparse

# PE geometry for version-70bb79661b974de9
TEXT_RVA = 0x00001000
TEXT_SIZE = 0x06807000
RDATA_RVA = 0x06809000
DATA_RVA = 0x08535000
TEMPEST_RVA = 0x0A07C000
BYFRON_RVA = 0x0A07D000

def parse_pe(data):
    e_lfanew = struct.unpack_from('<I', data, 0x3C)[0]
    sig = data[e_lfanew:e_lfanew+4]
    assert sig == b'PE\x00\x00', "Not a valid PE"
    coff_start = e_lfanew + 4
    num_sections = struct.unpack_from('<H', data, coff_start + 2)[0]
    opt_start = coff_start + 20
    opt_magic = struct.unpack_from('<H', data, opt_start)[0]
    assert opt_magic == 0x20B, "Not PE32+"
    image_base = struct.unpack_from('<Q', data, opt_start + 24)[0]
    section_start = opt_start + 240  # PE32+ optional header is 240 bytes

    sections = {}
    for i in range(num_sections):
        off = section_start + i * 40
        name = data[off:off+8].rstrip(b'\x00').decode('ascii', errors='replace')
        vsize = struct.unpack_from('<I', data, off + 8)[0]
        rva = struct.unpack_from('<I', data, off + 12)[0]
        raw_size = struct.unpack_from('<I', data, off + 16)[0]
        raw_ptr = struct.unpack_from('<I', data, off + 20)[0]
        sections[name] = (rva, vsize, raw_ptr, raw_size)
        print(f"  [{name:8s}] RVA=0x{rva:08X} VSize=0x{vsize:08X} Raw=0x{raw_ptr:08X} RawSize=0x{raw_size:08X}")

    return image_base, sections

def rva_to_offset(sections, rva):
    for name, (sec_rva, vsize, raw_ptr, raw_size) in sections.items():
        if sec_rva <= rva < sec_rva + vsize:
            return raw_ptr + (rva - sec_rva)
    return None

def read_at_rva(data, sections, rva, size):
    off = rva_to_offset(sections, rva)
    if off is None or off + size > len(data):
        return None
    return data[off:off+size]

def find_all(data, pattern, start=0, end=None):
    results = []
    if end is None:
        end = len(data)
    pos = start
    while pos < end:
        idx = data.find(pattern, pos, end)
        if idx == -1:
            break
        results.append(idx)
        pos = idx + 1
    return results

def offset_to_rva(sections, file_offset):
    for name, (sec_rva, vsize, raw_ptr, raw_size) in sections.items():
        if raw_ptr <= file_offset < raw_ptr + raw_size:
            return sec_rva + (file_offset - raw_ptr)
    return None

def find_string_rvas(data, sections, text, section_name=None):
    encoded = text.encode('utf-8')
    results = []
    if section_name and section_name in sections:
        rva, vsize, raw_ptr, raw_size = sections[section_name]
        hits = find_all(data, encoded, raw_ptr, raw_ptr + raw_size)
        for h in hits:
            r = offset_to_rva(sections, h)
            if r:
                results.append(r)
    else:
        hits = find_all(data, encoded)
        for h in hits:
            r = offset_to_rva(sections, h)
            if r:
                results.append(r)
    return results

def find_rip_relative_refs(text_data, text_file_start, target_rva, text_rva=TEXT_RVA):
    """Find LEA reg,[rip+disp32] instructions referencing target_rva in .text."""
    results = []
    for i in range(len(text_data) - 7):
        # REX.W LEA: 48 8D xx or 4C 8D xx where modrm & 0xC7 == 0x05
        b0 = text_data[i]
        if b0 not in (0x48, 0x4C):
            continue
        if text_data[i+1] != 0x8D:
            continue
        modrm = text_data[i+2]
        if (modrm & 0xC7) != 0x05:
            continue
        disp = struct.unpack_from('<i', text_data, i+3)[0]
        instr_rva = text_rva + i
        rip = instr_rva + 7  # instruction is 7 bytes
        effective = rip + disp
        if effective == target_rva:
            results.append(instr_rva)
    return results

def walk_back_to_prologue(text_data, offset_in_text, max_back=512):
    prologues = [
        bytes([0x48, 0x89, 0x5C, 0x24]),  # mov [rsp+xx], rbx
        bytes([0x48, 0x8B, 0xC4]),          # mov rax, rsp
        bytes([0x40, 0x53]),                # push rbx
        bytes([0x40, 0x55]),                # push rbp
        bytes([0x40, 0x56]),                # push rsi
        bytes([0x40, 0x57]),                # push rdi
        bytes([0x48, 0x83, 0xEC]),          # sub rsp, imm8
        bytes([0x48, 0x81, 0xEC]),          # sub rsp, imm32
        bytes([0x41, 0x54]),                # push r12
        bytes([0x41, 0x55]),                # push r13
        bytes([0x41, 0x56]),                # push r14
        bytes([0x41, 0x57]),                # push r15
        bytes([0x55]),                       # push rbp
        bytes([0x53]),                       # push rbx
        bytes([0x56]),                       # push rsi
        bytes([0x57]),                       # push rdi
    ]

    for back in range(0, min(max_back, offset_in_text)):
        pos = offset_in_text - back
        if pos < 0:
            break
        # Check boundary: byte before should be CC, C3, 00, or 90
        if pos > 0 and text_data[pos-1] not in (0xCC, 0xC3, 0x00, 0x90):
            continue
        for pro in prologues:
            if text_data[pos:pos+len(pro)] == pro:
                return pos
    return None

def dump_hex(data, count):
    return ', '.join(f'0x{b:02X}' for b in data[:count])

def main():
    parser = argparse.ArgumentParser(description='Static atlas.h FILL extractor')
    parser.add_argument('--exe', required=True, help='Path to decrypted RobloxPlayerBeta exe')
    parser.add_argument('--out', default=None, help='Output file')
    args = parser.parse_args()

    print(f"[*] Loading {args.exe}...")
    with open(args.exe, 'rb') as f:
        data = f.read()
    print(f"[+] Loaded {len(data)} bytes ({len(data)/1024/1024:.1f} MB)")

    image_base, sections = parse_pe(data)
    print(f"[+] Image base: 0x{image_base:X}")

    results = {}

    # === 1. kEpNew from tempest stub ===
    print("\n=== Tempest Stub (kEpNew) ===")
    tempest = read_at_rva(data, sections, TEMPEST_RVA, 0x100)
    if tempest:
        # Look for: 48 B8 xx xx xx xx xx xx xx xx (mov rax, imm64) or
        # jmp patterns, push/ret patterns
        for i in range(0, min(len(tempest)-10, 0x80)):
            if tempest[i] == 0x48 and tempest[i+1] == 0xB8:
                target = struct.unpack_from('<Q', tempest, i+2)[0]
                rva = target - image_base
                print(f"[+] kEpNew = 0x{rva:08X} (mov rax, 0x{target:X} at tempest+0x{i:X})")
                results['kEpNew'] = rva
                break
            # E9 rel32 (jmp)
            if tempest[i] == 0xE9:
                rel = struct.unpack_from('<i', tempest, i+1)[0]
                target_rva = TEMPEST_RVA + i + 5 + rel
                print(f"[+] kEpNew = 0x{target_rva:08X} (jmp rel32 at tempest+0x{i:X})")
                results['kEpNew'] = target_rva
                break
        if 'kEpNew' not in results:
            print(f"[*] Tempest first 32 bytes: {dump_hex(tempest, 32)}")

    # Also check EP at 0x0A07C004 (kEpOrig)
    ep_orig = read_at_rva(data, sections, 0x0A07C004, 32)
    if ep_orig:
        print(f"[*] kEpOrig bytes: {dump_hex(ep_orig, 32)}")

    # === 2. Get .text section data ===
    text_sec = sections.get('.text')
    if not text_sec:
        print("[!] No .text section found")
        sys.exit(1)
    text_rva, text_vsize, text_raw, text_rawsize = text_sec
    text_data = data[text_raw:text_raw + text_rawsize]
    print(f"\n[+] .text: {len(text_data)} bytes loaded")

    # === 3. String-based function finding ===
    print("\n=== String Xref Search ===")

    targets = {
        'kScanner': ['yr_rules_scan_mem', 'yr_scanner_scan_mem'],
        'kTattletale': ['tattletale'],
        'kTraySpawn': ['--processid', 'RobloxCrashHandler'],
        'kTrayClose': ['tray_close', 'TerminateProcess'],
        'kPng': ['.png', 'libpng'],
        'kIdJson': ['identityToken', 'SecurityToken'],
        'kHyperionStart': ['hyperion_start', 'byfron_start'],
        'kHookWake': ['hook_wake', 'NtProtectVirtualMemory'],
    }

    for target_name, search_terms in targets.items():
        for term in search_terms:
            rvas = find_string_rvas(data, sections, term, '.rdata')
            if not rvas:
                rvas = find_string_rvas(data, sections, term)
            if rvas:
                print(f"\n  String '{term}': {len(rvas)} hits")
                for str_rva in rvas[:5]:
                    xrefs = find_rip_relative_refs(text_data, text_raw, str_rva)
                    for xref_rva in xrefs[:3]:
                        offset_in_text = xref_rva - text_rva
                        pro = walk_back_to_prologue(text_data, offset_in_text)
                        if pro is not None:
                            func_rva = text_rva + pro
                            print(f"    [{target_name}] xref 0x{xref_rva:08X} -> func 0x{func_rva:08X}")
                            if target_name not in results:
                                results[target_name] = func_rva

    # === 4. Byte pattern searches ===
    print("\n=== Byte Pattern Search ===")

    # Fault prolog: EB 05 B8 01 00 00 00
    fault_prolog = bytes([0xEB, 0x05, 0xB8, 0x01, 0x00, 0x00, 0x00])
    fault_hits = find_all(text_data, fault_prolog)
    fault_rvas = [text_rva + h for h in fault_hits]
    print(f"[+] Fault prolog (kFaultProlog): {len(fault_rvas)} sites")
    results['fault_sites'] = fault_rvas

    # Identity signature: 48 89 5C 24 20 55 56 57 41 56 41 57 48 8D 6C 24
    id_sig = bytes([0x48, 0x89, 0x5C, 0x24, 0x20, 0x55, 0x56, 0x57,
                    0x41, 0x56, 0x41, 0x57, 0x48, 0x8D, 0x6C, 0x24])
    id_hits = find_all(text_data, id_sig)
    id_rvas = [text_rva + h for h in id_hits]
    print(f"[+] Identity signature: {len(id_rvas)} matches")
    for r in id_rvas[:5]:
        print(f"    0x{r:08X}")

    # === 5. TLS Directory ===
    print("\n=== TLS Directory ===")
    # Read from PE header
    e_lfanew = struct.unpack_from('<I', data, 0x3C)[0]
    opt_start = e_lfanew + 4 + 20
    dd_start = opt_start + 0x70
    tls_rva = struct.unpack_from('<I', data, dd_start + 9*8)[0]
    tls_size = struct.unpack_from('<I', data, dd_start + 9*8 + 4)[0]
    print(f"[*] TLS directory: RVA=0x{tls_rva:X} Size=0x{tls_size:X}")

    if tls_rva and tls_size:
        tls_dir = read_at_rva(data, sections, tls_rva, 40)
        if tls_dir:
            cb_va = struct.unpack_from('<Q', tls_dir, 24)[0]
            print(f"[*] AddressOfCallBacks VA=0x{cb_va:X}")
            if cb_va:
                cb_rva = cb_va - image_base
                cb_data = read_at_rva(data, sections, cb_rva, 64)
                if cb_data:
                    tls_callbacks = []
                    for i in range(8):
                        val = struct.unpack_from('<Q', cb_data, i*8)[0]
                        if val == 0:
                            break
                        rva = val - image_base
                        tls_callbacks.append(rva)
                        print(f"[+] kTls[{i}] = 0x{rva:08X}")
                    results['kTls'] = tls_callbacks

    # === 6. Read original bytes at found addresses ===
    print("\n=== Patch Original Bytes ===")
    patch_defs = {
        'kScanner': ('kScannerOld', 24),
        'kTattletale': ('kTattletaleOld', 10),
        'kPng': ('kPngOld', 7),
        'kTraySpawn': ('kTraySpawnOld', 6),
        'kTrayClose': ('kTrayCloseOld', 6),
        'kMux': ('kMuxOld', 6),
        'kHyperionInit': ('kHyperionInitOld', 6),
    }

    # Also read known addresses
    known = {
        'kMux': 0x00751AB0,
        'kHyperionInit': 0x053C45B0,
        'kLua': 0x02137460,
    }
    for name, rva in known.items():
        if name not in results:
            results[name] = rva

    for addr_name, (patch_name, size) in patch_defs.items():
        rva = results.get(addr_name)
        if rva and isinstance(rva, int):
            original = read_at_rva(data, sections, rva, size)
            if original:
                results[patch_name] = original
                print(f"[+] {patch_name}[{size}] @ 0x{rva:08X} = {{{dump_hex(original, size)}}}")

    # kLuaOld
    lua_bytes = read_at_rva(data, sections, 0x02137460, 24)
    if lua_bytes:
        results['kLuaOld'] = lua_bytes
        print(f"[+] kLuaOld[24] = {{{dump_hex(lua_bytes, 24)}}}")

    # === 7. kEpNew original bytes ===
    if 'kEpNew' in results:
        ep_bytes = read_at_rva(data, sections, results['kEpNew'], 24)
        if ep_bytes:
            results['kEpNewOld'] = ep_bytes
            print(f"[+] kEpNewOld[24] @ 0x{results['kEpNew']:08X} = {{{dump_hex(ep_bytes, 24)}}}")

    # === 8. YARA internals — search for E8 calls near kScanner ===
    if 'kScanner' in results and isinstance(results['kScanner'], int):
        scanner_rva = results['kScanner']
        scanner_off = scanner_rva - text_rva
        # Read 2KB of scanner function body
        scanner_body = text_data[scanner_off:scanner_off+0x800]
        print(f"\n=== YARA Internals (from kScanner @ 0x{scanner_rva:08X}) ===")
        # Find E8 (call rel32) instructions
        calls = []
        for i in range(len(scanner_body) - 5):
            if scanner_body[i] == 0xE8:
                rel = struct.unpack_from('<i', scanner_body, i+1)[0]
                target = scanner_rva + i + 5 + rel
                if text_rva <= target < text_rva + text_vsize:
                    calls.append((scanner_rva + i, target))
        print(f"[*] {len(calls)} E8 calls in scanner body:")
        for call_site, target in calls[:20]:
            print(f"    call 0x{call_site:08X} -> 0x{target:08X}")
        if len(calls) >= 2:
            results['kYaraCoreCall'] = calls[0][0]
            results['kYaraNextCall'] = calls[1][0] if len(calls) > 1 else 0
            # Read original call bytes
            for i, (name, size) in enumerate([('kYaraCoreCallOld', 5), ('kYaraNextCallOld', 5)]):
                if i < len(calls):
                    off = calls[i][0] - text_rva
                    orig = text_data[off:off+size]
                    results[name] = orig
                    print(f"[+] {name}[{size}] = {{{dump_hex(orig, size)}}}")

    # === 9. Output ===
    print("\n" + "="*60)
    print("=== ATLAS.H FILL VALUES ===")
    print("="*60)

    out = []
    out.append("// atlas_fills.h - auto-generated by static_atlas_dumper.py")
    out.append(f"// Source: decrypted exe, {len(data)} bytes")
    out.append("")

    # Scalar values
    scalar_names = ['kEpNew', 'kMux', 'kProxy', 'kPng', 'kIdJson', 'kTraySpawn', 'kTrayClose',
                    'kScanner', 'kHyperionInit', 'kHyperionStart', 'kHookWake',
                    'kUnarmedRep', 'kKill1', 'kKill2', 'kTattletale',
                    'kYaraCoreCall', 'kYaraNextCall', 'kYaraTablesLea',
                    'kQosSizeCall', 'kQosFetchCall', 'kQosMemStatus', 'kQosMemStatusDetail',
                    'kQosStubSize', 'kQosStubFetch']

    for name in scalar_names:
        val = results.get(name)
        if val is not None and isinstance(val, int):
            out.append(f"inline constexpr std::uint32_t {name} = 0x{val:08X}u;")

    # TLS callbacks
    if 'kTls' in results and results['kTls']:
        out.append("")
        out.append("inline constexpr std::uint32_t kTls[] = {")
        for t in results['kTls']:
            out.append(f"    0x{t:08X}u,")
        out.append("};")

    # Patch byte arrays
    out.append("")
    byte_arrays = ['kLuaOld', 'kEpNewOld', 'kScannerOld', 'kTattletaleOld', 'kPngOld',
                   'kTraySpawnOld', 'kTrayCloseOld', 'kMuxOld', 'kHyperionInitOld',
                   'kYaraCoreCallOld', 'kYaraNextCallOld']
    for name in byte_arrays:
        val = results.get(name)
        if val is not None and isinstance(val, bytes):
            out.append(f"inline constexpr unsigned char {name}[{len(val)}] = {{{dump_hex(val, len(val))}}};")

    # Fault sites
    if 'fault_sites' in results:
        out.append("")
        out.append(f"// {len(results['fault_sites'])} fault prolog sites (candidates for kSvc[].Ret):")
        for i, s in enumerate(results['fault_sites']):
            out.append(f"//   [{i}] 0x{s:08X}")

    output = '\n'.join(out)
    print(output)

    if args.out:
        with open(args.out, 'w') as f:
            f.write(output + '\n')
        print(f"\n[+] Written to {args.out}")

    found = sum(1 for n in scalar_names if n in results and isinstance(results.get(n), int))
    print(f"\n[*] Summary: {found}/{len(scalar_names)} scalar values, "
          f"{len(results.get('kTls', []))} TLS callbacks, "
          f"{len([n for n in byte_arrays if n in results])} patch byte arrays")

if __name__ == '__main__':
    main()
