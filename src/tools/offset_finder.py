#!/usr/bin/env python3
"""offset_finder.py — runtime offset extractor for FemExec + MistModule.

Attaches to a live RobloxPlayerBeta.exe process (or reads a flat memory dump)
and extracts ALL FILL offsets for atlas.h and Update.hpp by:
  1. Reading .rdata (cleartext) for known string addresses
  2. Reading decrypted .text from the live process
  3. Scanning .text for RIP-relative LEA/MOV instructions referencing those strings
  4. Walking back from each xref to find the function prologue
  5. Classifying functions by their string context

Usage:
  python -I offset_finder.py --pid <PID>
  python -I offset_finder.py --pid <PID> --out offsets.h
  python -I offset_finder.py --dump <flat_text.bin> --exe <RobloxPlayerBeta.exe>
  python -I offset_finder.py --vault <vault.fem> --exe <RobloxPlayerBeta.exe>

Requires: pefile (pip install pefile)
The --pid mode requires running as the same user as Roblox (or admin).
"""

import argparse
import ctypes
import ctypes.wintypes
import os
import struct
import sys
import textwrap
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

# ---------------------------------------------------------------------------
# Windows API (for --pid mode)
# ---------------------------------------------------------------------------

PROCESS_VM_READ = 0x0010
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
MEM_COMMIT = 0x1000
PAGE_NOACCESS = 0x01
PAGE_GUARD = 0x100
TH32CS_SNAPMODULE = 0x00000008
TH32CS_SNAPMODULE32 = 0x00000010
MAX_MODULE_NAME32 = 255
MAX_PATH = 260

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)


class MODULEENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", ctypes.wintypes.DWORD),
        ("th32ModuleID", ctypes.wintypes.DWORD),
        ("th32ProcessID", ctypes.wintypes.DWORD),
        ("GlbcntUsage", ctypes.wintypes.DWORD),
        ("ProccntUsage", ctypes.wintypes.DWORD),
        ("modBaseAddr", ctypes.c_void_p),
        ("modBaseSize", ctypes.wintypes.DWORD),
        ("hModule", ctypes.c_void_p),
        ("szModule", ctypes.c_wchar * (MAX_MODULE_NAME32 + 1)),
        ("szExePath", ctypes.c_wchar * MAX_PATH),
    ]


class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_void_p),
        ("AllocationBase", ctypes.c_void_p),
        ("AllocationProtect", ctypes.wintypes.DWORD),
        ("RegionSize", ctypes.c_size_t),
        ("State", ctypes.wintypes.DWORD),
        ("Protect", ctypes.wintypes.DWORD),
        ("Type", ctypes.wintypes.DWORD),
    ]


def open_process(pid: int):
    h = kernel32.OpenProcess(
        PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, pid
    )
    if not h:
        h = kernel32.OpenProcess(
            PROCESS_VM_READ | PROCESS_QUERY_LIMITED_INFORMATION, False, pid
        )
    if not h:
        raise OSError(f"OpenProcess failed for PID {pid}: error {ctypes.get_last_error()}")
    return h


def read_process_memory(handle, address: int, size: int) -> bytes:
    buf = ctypes.create_string_buffer(size)
    read = ctypes.c_size_t(0)
    ok = kernel32.ReadProcessMemory(
        handle, ctypes.c_void_p(address), buf, size, ctypes.byref(read)
    )
    if not ok:
        return b"\x00" * size
    return buf.raw[: read.value] + b"\x00" * (size - read.value)


def get_module_base(pid: int, name: str = "RobloxPlayerBeta.exe"):
    snap = kernel32.CreateToolhelp32Snapshot(
        TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid
    )
    if snap == ctypes.c_void_p(-1).value or snap == -1:
        raise OSError(f"CreateToolhelp32Snapshot failed: {ctypes.get_last_error()}")
    try:
        me = MODULEENTRY32W()
        me.dwSize = ctypes.sizeof(MODULEENTRY32W)
        if not kernel32.Module32FirstW(snap, ctypes.byref(me)):
            raise OSError("Module32FirstW failed")
        while True:
            if me.szModule.lower() == name.lower():
                return me.modBaseAddr, me.modBaseSize
            if not kernel32.Module32NextW(snap, ctypes.byref(me)):
                break
    finally:
        kernel32.CloseHandle(snap)
    raise FileNotFoundError(f"Module '{name}' not found in PID {pid}")


# ---------------------------------------------------------------------------
# PE parsing helpers
# ---------------------------------------------------------------------------

def parse_sections(exe_path: str):
    """Parse PE sections from the exe file on disk."""
    import pefile
    pe = pefile.PE(exe_path, fast_load=True)
    sections = {}
    for s in pe.sections:
        name = s.Name.rstrip(b"\x00").decode("ascii", errors="replace")
        sections[name] = {
            "va": s.VirtualAddress,
            "vsize": s.Misc_VirtualSize,
            "raw_offset": s.PointerToRawData,
            "raw_size": s.SizeOfRawData,
        }
    image_size = pe.OPTIONAL_HEADER.SizeOfImage
    pe.close()
    return sections, image_size


def read_section_from_file(exe_path: str, section_name: str) -> tuple:
    """Read a section's raw data from the PE file. Returns (va, data)."""
    import pefile
    pe = pefile.PE(exe_path, fast_load=True)
    for s in pe.sections:
        name = s.Name.rstrip(b"\x00").decode("ascii", errors="replace")
        if name == section_name:
            data = pe.get_data(s.VirtualAddress, s.Misc_VirtualSize)
            va = s.VirtualAddress
            pe.close()
            return va, data
    pe.close()
    raise ValueError(f"Section '{section_name}' not found")


# ---------------------------------------------------------------------------
# Vault reader
# ---------------------------------------------------------------------------

VAULT_MAGIC = 0x564D4546  # 'FEMV'

@dataclass
class VaultHead:
    magic: int
    version: int
    text_rva: int
    text_size: int
    rt_rva: int
    rt_count: int
    map_bytes: int
    flags: int


def read_vault(path: str):
    """Read a forage vault file. Returns (head, text_data, rt_data, page_bitmap)."""
    with open(path, "rb") as f:
        raw = f.read()
    if len(raw) < 32:
        raise ValueError("Vault file too small")
    fields = struct.unpack_from("<IIIIIIII", raw, 0)
    head = VaultHead(*fields)
    if head.magic != VAULT_MAGIC:
        raise ValueError(f"Bad vault magic: 0x{head.magic:08X} (expected 0x{VAULT_MAGIC:08X})")

    off = 32
    text = raw[off : off + head.text_size]
    off += head.text_size
    rt_size = head.rt_count * 12
    rt = raw[off : off + rt_size]
    off += rt_size
    bitmap = raw[off : off + head.map_bytes]
    return head, text, rt, bitmap


# ---------------------------------------------------------------------------
# x86-64 instruction scanning
# ---------------------------------------------------------------------------

@dataclass
class XrefHit:
    """A cross-reference from code to a data address."""
    code_rva: int          # RVA of the instruction
    target_rva: int        # RVA of the referenced data
    instruction_len: int   # bytes of the instruction
    insn_type: str         # 'lea', 'mov', 'call'
    raw_bytes: bytes       # the instruction bytes


def scan_rip_relative_refs(text_data: bytes, text_rva: int,
                           target_rvas: set, progress: bool = True) -> list:
    """Scan .text for RIP-relative LEA/MOV/CALL instructions targeting specific RVAs.

    Returns a list of XrefHit objects.
    """
    hits = []
    text_len = len(text_data)
    target_set = set(target_rvas)

    if progress:
        print(f"  scanning {text_len:,} bytes of .text for {len(target_set)} target RVAs...")

    # Scan for all 4-byte windows that could be RIP-relative displacements
    # For each position i in .text, check if bytes [i:i+4] interpreted as int32
    # plus (text_rva + i + 4 + prefix_len) equals a target RVA.
    #
    # Strategy: for each potential instruction at position p:
    #   LEA r64, [rip+disp32]:  REX.W(48/4C) 8D ModRM(05/0D/15/1D/25/2D/35/3D) disp32
    #     instruction length = 7, disp at offset 3
    #     target = text_rva + p + 7 + disp32
    #   MOV r64, [rip+disp32]:  REX.W(48/4C) 8B ModRM(05/0D/15/1D/25/2D/35/3D) disp32
    #     instruction length = 7, disp at offset 3
    #   CALL [rip+disp32]:      FF 15 disp32
    #     instruction length = 6, disp at offset 2
    #   LEA r32, [rip+disp32]:  8D ModRM(05/0D/15/1D/25/2D/35/3D) disp32
    #     instruction length = 6, disp at offset 2 (no REX)

    # Pre-build a dict for fast lookup: target_rva -> set of (target_rva)
    # We'll check each candidate displacement

    checked = 0
    total_check = text_len - 7

    # Pattern 1: REX.W + 8D/8B + ModRM(xx 05) — LEA/MOV r64, [rip+disp32]
    rex_bytes = {0x48, 0x4C}
    modrm_rip = {0x05, 0x0D, 0x15, 0x1D, 0x25, 0x2D, 0x35, 0x3D}
    opcode_lea = 0x8D
    opcode_mov_load = 0x8B

    for p in range(text_len - 7):
        b0 = text_data[p]

        # Pattern 1: REX + 8D/8B + ModRM
        if b0 in rex_bytes:
            b1 = text_data[p + 1]
            if b1 == opcode_lea or b1 == opcode_mov_load:
                b2 = text_data[p + 2]
                if b2 in modrm_rip:
                    disp = struct.unpack_from("<i", text_data, p + 3)[0]
                    target = (text_rva + p + 7 + disp) & 0xFFFFFFFF
                    if target in target_set:
                        itype = "lea" if b1 == opcode_lea else "mov"
                        hits.append(XrefHit(
                            code_rva=text_rva + p,
                            target_rva=target,
                            instruction_len=7,
                            insn_type=itype,
                            raw_bytes=bytes(text_data[p:p+7]),
                        ))

        # Pattern 2: FF 15 — CALL [rip+disp32] (indirect call through pointer)
        elif b0 == 0xFF and p + 6 <= text_len:
            b1 = text_data[p + 1]
            if b1 == 0x15:
                disp = struct.unpack_from("<i", text_data, p + 2)[0]
                target = (text_rva + p + 6 + disp) & 0xFFFFFFFF
                if target in target_set:
                    hits.append(XrefHit(
                        code_rva=text_rva + p,
                        target_rva=target,
                        instruction_len=6,
                        insn_type="call_ind",
                        raw_bytes=bytes(text_data[p:p+6]),
                    ))

        # Pattern 3: 8D + ModRM (no REX — 32-bit LEA, still RIP-relative in x64)
        elif b0 == opcode_lea and p + 6 <= text_len:
            b1 = text_data[p + 1]
            if b1 in modrm_rip:
                disp = struct.unpack_from("<i", text_data, p + 2)[0]
                target = (text_rva + p + 6 + disp) & 0xFFFFFFFF
                if target in target_set:
                    hits.append(XrefHit(
                        code_rva=text_rva + p,
                        target_rva=target,
                        instruction_len=6,
                        insn_type="lea32",
                        raw_bytes=bytes(text_data[p:p+6]),
                    ))

        # Pattern 4: E8 — direct CALL rel32
        elif b0 == 0xE8 and p + 5 <= text_len:
            disp = struct.unpack_from("<i", text_data, p + 1)[0]
            target = (text_rva + p + 5 + disp) & 0xFFFFFFFF
            if target in target_set:
                hits.append(XrefHit(
                    code_rva=text_rva + p,
                    target_rva=target,
                    instruction_len=5,
                    insn_type="call",
                    raw_bytes=bytes(text_data[p:p+5]),
                ))

        if progress and p % 0x1000000 == 0 and p > 0:
            pct = p * 100 // text_len
            print(f"    {pct}% ({len(hits)} hits so far)...")

    if progress:
        print(f"  scan complete: {len(hits)} xref hits")
    return hits


def find_function_start(text_data: bytes, text_rva: int, code_rva: int,
                        max_search: int = 0x400) -> Optional[int]:
    """Walk backwards from code_rva to find the most likely function prologue.

    Common x64 prologues:
      push rbx / sub rsp, XX
      push rbp / mov rbp, rsp (rare in MSVC x64)
      sub rsp, XX (leaf with stack)
      mov [rsp+XX], rbx (save nonvolatile)
      48 89 5C 24 XX — mov [rsp+XX], rbx
      40 53           — push rbx (with REX)
      53              — push rbx
      55              — push rbp
      56              — push rsi
      57              — push rdi
      41 5X           — push r8-r15
      48 83 EC XX     — sub rsp, imm8
      48 81 EC XX     — sub rsp, imm32
      CC              — int3 padding (function boundary marker)

    Returns the RVA of the function start, or None.
    """
    offset_in_text = code_rva - text_rva
    if offset_in_text < 0:
        return None

    # Search backwards for int3 padding (CC bytes) which mark function boundaries
    start = max(0, offset_in_text - max_search)
    best_candidate = None

    for i in range(offset_in_text - 1, start - 1, -1):
        b = text_data[i]

        # CC (int3) followed by a non-CC byte = function boundary
        if b == 0xCC and i + 1 < len(text_data) and text_data[i + 1] != 0xCC:
            candidate_rva = text_rva + i + 1
            # Verify: the byte after CC should look like a prologue
            nb = text_data[i + 1]
            if nb in (0x40, 0x41, 0x48, 0x4C, 0x53, 0x55, 0x56, 0x57):
                return candidate_rva
            # Also accept if we see sub rsp
            if i + 5 < len(text_data):
                if text_data[i+1] == 0x48 and text_data[i+2] == 0x83 and text_data[i+3] == 0xEC:
                    return candidate_rva
                if text_data[i+1] == 0x48 and text_data[i+2] == 0x89:
                    return candidate_rva
            best_candidate = candidate_rva

    return best_candidate


# ---------------------------------------------------------------------------
# String table (known strings and their search targets)
# ---------------------------------------------------------------------------

# Map: string content -> what offset(s) it helps identify
# We'll search for these strings in .rdata and use their xrefs to find functions
STRING_TARGETS = {
    # Update.hpp offsets
    b"ScriptContext\x00": ["ScriptContextResume", "GetLuaStateForInstance"],
    b"print\x00": ["Print"],
    b"task\x00": ["TaskDefer"],
    b"RunService\x00": ["RunService_related"],
    b"RenderStepped\x00": ["RenderStepped_related"],
    b"GameLoaded\x00": ["GameLoaded_related"],
    b"PlaceId\x00": ["PlaceId_related"],
    b"getfenv\x00": ["Lua_gate"],
    b"setfenv\x00": ["Lua_gate"],
    b"loadstring\x00": ["loadstring_related"],
    b"WriteLock\x00": ["WriteLock_related"],
    b"getidentity\x00": ["GetIdentity"],
    b"getthreadidentity\x00": ["GetIdentity"],

    # Luau internals
    b"attempt to yield across a C-call boundary\x00": ["luaD_throw_related"],
    b"cannot resume dead coroutine\x00": ["ScriptContextResume_candidate"],

    # TaskScheduler
    b"TaskScheduler\x00": ["TaskSchedulerPointer"],
    b"Heartbeat\x00": ["TaskScheduler_related"],
    b"WaitingHybridScriptsJob\x00": ["TaskScheduler_job"],

    # DataModel
    b"DataModel\x00": ["FakeDataModelPointer"],
    b"game\x00": ["DataModel_related"],

    # Instance bridge
    b"Instance\x00": ["InstanceBridge_Push"],

    # Capabilities
    b"ThreadCapabilities\x00": ["GetCapabilities"],

    # Signals
    b"TouchInterest\x00": ["FireTouchInterest"],
    b"ClickDetector\x00": ["FireMouseClick"],
    b"ProximityPrompt\x00": ["FireProximityPrompt"],

    # Hyperion/security (atlas.h)
    b"RobloxPlayerBeta.dll\x00": ["Hyperion_dll_ref"],
    b"yr_scanner_scan_mem\x00": ["YARA_scanner"],
    b"yr_rules_foreach\x00": ["YARA_rules"],
}

# Additional patterns to search: specific byte sequences
BYTE_PATTERNS = {
    # The identity signature from atlas.h
    "kIdSig": bytes([
        0x48, 0x89, 0x5C, 0x24, 0x20, 0x55, 0x56, 0x57,
        0x41, 0x56, 0x41, 0x57, 0x48, 0x8D, 0x6C, 0x24,
    ]),
    # Luau VM execute has a characteristic switch-dispatch pattern
    # (search for the opcode table reference instead)
}


# ---------------------------------------------------------------------------
# Main offset finding logic
# ---------------------------------------------------------------------------

@dataclass
class FoundOffset:
    name: str
    rva: int
    confidence: str  # 'high', 'medium', 'low'
    source: str      # how it was found
    xref_rvas: list = field(default_factory=list)


def find_string_rvas(data: bytes, data_rva: int, strings: dict) -> dict:
    """Find RVAs of known strings in a data section.
    Returns {string_bytes: [list of RVAs where it appears]}.
    """
    results = {}
    for s in strings:
        rvas = []
        search_start = 0
        while True:
            idx = data.find(s, search_start)
            if idx == -1:
                break
            rvas.append(data_rva + idx)
            search_start = idx + 1
        if rvas:
            results[s] = rvas
    return results


def find_opcode_table(rdata: bytes, rdata_rva: int) -> Optional[int]:
    """Find the 256-byte opcode permutation table in .rdata."""
    for off in range(0, len(rdata) - 256):
        chunk = rdata[off:off + 256]
        values = set(chunk)
        if len(values) == 256:
            # Check it's not sequential
            identity_count = sum(1 for i, b in enumerate(chunk) if b == i)
            if identity_count < 10:
                return rdata_rva + off
    return None


def find_byte_pattern(text_data: bytes, text_rva: int, pattern: bytes) -> list:
    """Find all occurrences of a byte pattern in .text."""
    hits = []
    start = 0
    while True:
        idx = text_data.find(pattern, start)
        if idx == -1:
            break
        hits.append(text_rva + idx)
        start = idx + 1
    return hits


def classify_xrefs(xref_hits: list, string_rva_map: dict) -> dict:
    """Group xref hits by the string they reference and classify them.

    Returns: {offset_name: [list of candidate RVAs]}
    """
    # Invert: target_rva -> [(string_bytes, offset_names)]
    target_to_names = {}
    for s_bytes, rvas in string_rva_map.items():
        names = STRING_TARGETS.get(s_bytes, [])
        for rva in rvas:
            if rva not in target_to_names:
                target_to_names[rva] = []
            target_to_names[rva].extend(names)

    # Group xrefs by offset name
    candidates = defaultdict(list)
    for hit in xref_hits:
        names = target_to_names.get(hit.target_rva, [])
        for name in names:
            candidates[name].append(hit)

    return dict(candidates)


def extract_offsets(text_data: bytes, text_rva: int, text_size: int,
                    rdata: bytes, rdata_rva: int,
                    sections: dict = None) -> list:
    """Main extraction pipeline. Returns list of FoundOffset."""

    found = []

    # Step 1: Find all target strings in .rdata
    print("[1/5] Searching .rdata for target strings...")
    string_rva_map = find_string_rvas(rdata, rdata_rva, STRING_TARGETS)
    print(f"  found {sum(len(v) for v in string_rva_map.values())} string instances "
          f"across {len(string_rva_map)} unique strings")

    for s, rvas in sorted(string_rva_map.items(), key=lambda x: x[0]):
        name = s.rstrip(b"\x00").decode("ascii", errors="replace")
        print(f"  '{name}': {len(rvas)} occurrence(s) — first at RVA 0x{rvas[0]:08X}")

    # Step 2: Collect all target RVAs for the scan
    all_target_rvas = set()
    for rvas in string_rva_map.values():
        all_target_rvas.update(rvas)

    # Also add known data RVAs we want xrefs to (globals in .data/.rdata)
    # The opcode table is in .rdata — find it
    print("\n[2/5] Finding opcode lookup table in .rdata...")
    opcode_rva = find_opcode_table(rdata, rdata_rva)
    if opcode_rva:
        print(f"  opcode table at RVA 0x{opcode_rva:08X}")
        all_target_rvas.add(opcode_rva)
        found.append(FoundOffset(
            "OpcodeLookupTable", opcode_rva, "high",
            "256-byte permutation table in .rdata (0% identity)"
        ))
    else:
        print("  WARNING: opcode table not found!")

    # Step 3: Scan .text for xrefs to all targets
    print(f"\n[3/5] Scanning .text for cross-references to {len(all_target_rvas)} targets...")
    xref_hits = scan_rip_relative_refs(text_data, text_rva, all_target_rvas)

    # Step 4: Classify xrefs
    print(f"\n[4/5] Classifying {len(xref_hits)} xref hits...")
    classified = classify_xrefs(xref_hits, string_rva_map)

    for name, hits in sorted(classified.items()):
        # Find function starts for each hit
        func_rvas = set()
        for hit in hits:
            fn = find_function_start(text_data, text_rva, hit.code_rva)
            if fn:
                func_rvas.add(fn)
            else:
                func_rvas.add(hit.code_rva)

        print(f"  {name}: {len(hits)} xref(s) in {len(func_rvas)} function(s)")
        for rva in sorted(func_rvas):
            print(f"    function at RVA 0x{rva:08X}")

    # Step 5: Build the final offset map
    print(f"\n[5/5] Building offset map...")

    # --- Specific offset identification ---

    # Print function: xrefs from "print" string
    if "Print" in classified:
        funcs = set()
        for hit in classified["Print"]:
            fn = find_function_start(text_data, text_rva, hit.code_rva)
            if fn:
                funcs.add(fn)
        if funcs:
            # The print handler is typically the smallest function referencing "print"
            # or the one closest to other Luau functions
            for rva in sorted(funcs):
                found.append(FoundOffset("Print", rva, "medium",
                    f"function referencing 'print' string",
                    xref_rvas=sorted(funcs)))

    # ScriptContextResume: xrefs from "ScriptContext" string
    if "ScriptContextResume" in classified:
        funcs = set()
        for hit in classified["ScriptContextResume"]:
            fn = find_function_start(text_data, text_rva, hit.code_rva)
            if fn:
                funcs.add(fn)
        for rva in sorted(funcs):
            found.append(FoundOffset("ScriptContextResume", rva, "medium",
                f"function referencing 'ScriptContext'",
                xref_rvas=sorted(funcs)))

    # GetLuaStateForInstance
    if "GetLuaStateForInstance" in classified:
        funcs = set()
        for hit in classified["GetLuaStateForInstance"]:
            fn = find_function_start(text_data, text_rva, hit.code_rva)
            if fn:
                funcs.add(fn)
        for rva in sorted(funcs):
            found.append(FoundOffset("GetLuaStateForInstance", rva, "low",
                f"function near ScriptContext refs",
                xref_rvas=sorted(funcs)))

    # TaskSchedulerPointer
    if "TaskSchedulerPointer" in classified:
        funcs = set()
        for hit in classified["TaskSchedulerPointer"]:
            fn = find_function_start(text_data, text_rva, hit.code_rva)
            if fn:
                funcs.add(fn)
        for rva in sorted(funcs):
            found.append(FoundOffset("TaskSchedulerPointer_ref", rva, "low",
                f"function referencing 'TaskScheduler'",
                xref_rvas=sorted(funcs)))

    # FakeDataModelPointer
    if "FakeDataModelPointer" in classified:
        funcs = set()
        for hit in classified["FakeDataModelPointer"]:
            fn = find_function_start(text_data, text_rva, hit.code_rva)
            if fn:
                funcs.add(fn)
        for rva in sorted(funcs):
            found.append(FoundOffset("FakeDataModelPointer_ref", rva, "low",
                f"function referencing 'DataModel'",
                xref_rvas=sorted(funcs)))

    # GetIdentity
    if "GetIdentity" in classified:
        funcs = set()
        for hit in classified["GetIdentity"]:
            fn = find_function_start(text_data, text_rva, hit.code_rva)
            if fn:
                funcs.add(fn)
        for rva in sorted(funcs):
            found.append(FoundOffset("GetIdentity", rva, "medium",
                f"function referencing 'getidentity'/'getthreadidentity'",
                xref_rvas=sorted(funcs)))

    # GetCapabilities
    if "GetCapabilities" in classified:
        funcs = set()
        for hit in classified["GetCapabilities"]:
            fn = find_function_start(text_data, text_rva, hit.code_rva)
            if fn:
                funcs.add(fn)
        for rva in sorted(funcs):
            found.append(FoundOffset("GetCapabilities", rva, "low",
                f"function referencing 'ThreadCapabilities'",
                xref_rvas=sorted(funcs)))

    # FireTouchInterest
    if "FireTouchInterest" in classified:
        funcs = set()
        for hit in classified["FireTouchInterest"]:
            fn = find_function_start(text_data, text_rva, hit.code_rva)
            if fn:
                funcs.add(fn)
        for rva in sorted(funcs):
            found.append(FoundOffset("FireTouchInterest", rva, "low",
                f"function referencing 'TouchInterest'",
                xref_rvas=sorted(funcs)))

    # FireMouseClick
    if "FireMouseClick" in classified:
        funcs = set()
        for hit in classified["FireMouseClick"]:
            fn = find_function_start(text_data, text_rva, hit.code_rva)
            if fn:
                funcs.add(fn)
        for rva in sorted(funcs):
            found.append(FoundOffset("FireMouseClick", rva, "low",
                f"function referencing 'ClickDetector'",
                xref_rvas=sorted(funcs)))

    # FireProximityPrompt
    if "FireProximityPrompt" in classified:
        funcs = set()
        for hit in classified["FireProximityPrompt"]:
            fn = find_function_start(text_data, text_rva, hit.code_rva)
            if fn:
                funcs.add(fn)
        for rva in sorted(funcs):
            found.append(FoundOffset("FireProximityPrompt", rva, "low",
                f"function referencing 'ProximityPrompt'",
                xref_rvas=sorted(funcs)))

    # YARA scanner (atlas.h)
    if "YARA_scanner" in classified:
        funcs = set()
        for hit in classified["YARA_scanner"]:
            fn = find_function_start(text_data, text_rva, hit.code_rva)
            if fn:
                funcs.add(fn)
        for rva in sorted(funcs):
            found.append(FoundOffset("kScanner", rva, "medium",
                f"function referencing 'yr_scanner_scan_mem'",
                xref_rvas=sorted(funcs)))

    # Lua gate (atlas.h kLua) — near getfenv/setfenv
    if "Lua_gate" in classified:
        funcs = set()
        for hit in classified["Lua_gate"]:
            fn = find_function_start(text_data, text_rva, hit.code_rva)
            if fn:
                funcs.add(fn)
        for rva in sorted(funcs):
            found.append(FoundOffset("kLua_candidate", rva, "low",
                f"function referencing 'getfenv'/'setfenv'",
                xref_rvas=sorted(funcs)))

    # Opcode table xrefs — these are where the BytecodeEncoder reads from
    opcode_xrefs = [h for h in xref_hits if h.target_rva == opcode_rva] if opcode_rva else []
    if opcode_xrefs:
        funcs = set()
        for hit in opcode_xrefs:
            fn = find_function_start(text_data, text_rva, hit.code_rva)
            if fn:
                funcs.add(fn)
        for rva in sorted(funcs):
            found.append(FoundOffset("LuaVMLoad_or_Execute", rva, "medium",
                f"function referencing opcode table",
                xref_rvas=[h.code_rva for h in opcode_xrefs]))

    # Step 5b: Byte pattern search
    print("\n  Searching for byte patterns...")
    for name, pattern in BYTE_PATTERNS.items():
        hits = find_byte_pattern(text_data, text_rva, pattern)
        if hits:
            print(f"  {name}: {len(hits)} hit(s) — first at RVA 0x{hits[0]:08X}")
            found.append(FoundOffset(name, hits[0], "high",
                f"byte pattern match ({len(pattern)} bytes)",
                xref_rvas=hits))

    # Step 5c: Extract patch site original bytes for confirmed addresses
    # (Once we have kScanner, kTattletale, etc., read their first N bytes)
    print("\n  Extracting original bytes at found patch sites...")
    for fo in found:
        if fo.name in ("kScanner", "kLua_candidate", "kTattletale"):
            off_in_text = fo.rva - text_rva
            if 0 <= off_in_text < len(text_data) - 24:
                orig = text_data[off_in_text : off_in_text + 24]
                if any(b != 0 for b in orig):  # not all zeros (encrypted)
                    fo.source += f"\n    first 24 bytes: {orig.hex()}"

    return found


# ---------------------------------------------------------------------------
# Output formatting
# ---------------------------------------------------------------------------

def format_atlas_h(offsets: list) -> str:
    """Format found offsets as atlas.h-ready values."""
    lines = ["// --- offset_finder.py results ---",
             "// Confidence: high = pattern-matched, medium = string xref, low = needs manual verification",
             ""]

    atlas_names = {"kScanner", "kLua_candidate", "kIdSig", "OpcodeLookupTable"}
    for fo in sorted(offsets, key=lambda x: x.rva):
        if fo.name in atlas_names or fo.name.startswith("k"):
            lines.append(f"// {fo.name} = 0x{fo.rva:08X}  [{fo.confidence}] {fo.source.split(chr(10))[0]}")
            if fo.xref_rvas and len(fo.xref_rvas) > 1:
                lines.append(f"//   alternatives: {', '.join(f'0x{r:08X}' for r in fo.xref_rvas[:5])}")
    return "\n".join(lines)


def format_update_hpp(offsets: list) -> str:
    """Format found offsets as Update.hpp-ready values."""
    lines = ["// --- offset_finder.py results for Update.hpp ---",
             "// Each entry may have multiple candidates — verify in disassembler",
             ""]

    update_names = {
        "Print", "ScriptContextResume", "GetLuaStateForInstance", "LuaVMLoad_or_Execute",
        "TaskDefer", "GetIdentity", "GetCapabilities", "FireTouchInterest",
        "FireMouseClick", "FireProximityPrompt", "TaskSchedulerPointer_ref",
        "FakeDataModelPointer_ref",
    }

    for fo in sorted(offsets, key=lambda x: x.rva):
        if fo.name in update_names or not fo.name.startswith("k"):
            lines.append(f"// {fo.name} = rebase(0x{fo.rva:08X})  [{fo.confidence}] {fo.source.split(chr(10))[0]}")
            if fo.xref_rvas and len(fo.xref_rvas) > 1:
                lines.append(f"//   candidates: {', '.join(f'0x{r:08X}' for r in fo.xref_rvas[:8])}")
    return "\n".join(lines)


def format_full_report(offsets: list) -> str:
    """Full human-readable report."""
    lines = [
        "=" * 72,
        "  OFFSET FINDER RESULTS",
        "  Generated by offset_finder.py",
        "=" * 72,
        "",
    ]

    by_confidence = defaultdict(list)
    for fo in offsets:
        by_confidence[fo.confidence].append(fo)

    for level in ("high", "medium", "low"):
        group = by_confidence.get(level, [])
        if not group:
            continue
        lines.append(f"--- {level.upper()} CONFIDENCE ({len(group)} offsets) ---")
        lines.append("")
        for fo in sorted(group, key=lambda x: x.name):
            lines.append(f"  {fo.name}")
            lines.append(f"    RVA:    0x{fo.rva:08X}")
            lines.append(f"    Source: {fo.source}")
            if fo.xref_rvas and len(fo.xref_rvas) > 1:
                lines.append(f"    All candidates: {', '.join(f'0x{r:08X}' for r in fo.xref_rvas[:10])}")
            lines.append("")

    lines.append("=" * 72)
    lines.append(f"  Total: {len(offsets)} offsets found")
    lines.append(f"  High: {len(by_confidence.get('high', []))}, "
                 f"Medium: {len(by_confidence.get('medium', []))}, "
                 f"Low: {len(by_confidence.get('low', []))}")
    lines.append("")
    lines.append("  NOTE: 'medium' and 'low' confidence offsets have multiple candidates.")
    lines.append("  Load the binary in Ghidra/IDA and verify each one by checking:")
    lines.append("    - Function signature matches the expected type")
    lines.append("    - Callers make sense for the purpose")
    lines.append("    - Struct offsets used inside match known layouts")
    lines.append("=" * 72)

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Entry points for different modes
# ---------------------------------------------------------------------------

def run_live(pid: int, exe_path: Optional[str] = None):
    """Extract offsets from a live Roblox process."""
    print(f"Attaching to PID {pid}...")
    base, size = get_module_base(pid)
    print(f"  RobloxPlayerBeta.exe at 0x{base:016X} ({size:,} bytes)")

    h = open_process(pid)
    try:
        # Read PE headers to find sections
        header_data = read_process_memory(h, base, 0x1000)
        dos = struct.unpack_from("<H", header_data, 0)[0]
        if dos != 0x5A4D:
            raise ValueError("Bad DOS signature in process memory")
        e_lfanew = struct.unpack_from("<I", header_data, 0x3C)[0]
        num_sections = struct.unpack_from("<H", header_data, e_lfanew + 6)[0]
        opt_size = struct.unpack_from("<H", header_data, e_lfanew + 20)[0]
        sect_start = e_lfanew + 24 + opt_size

        sections = {}
        for i in range(num_sections):
            off = sect_start + i * 40
            name = header_data[off:off+8].rstrip(b"\x00").decode("ascii", errors="replace")
            vsize = struct.unpack_from("<I", header_data, off + 8)[0]
            va = struct.unpack_from("<I", header_data, off + 12)[0]
            sections[name] = {"va": va, "vsize": vsize}

        # Find .text and .rdata
        text_info = sections.get(".text")
        rdata_info = sections.get(".rdata")
        if not text_info or not rdata_info:
            raise ValueError(f"Missing sections. Found: {list(sections.keys())}")

        text_rva = text_info["va"]
        # Page-round text size to .rodata boundary
        rodata_info = sections.get(".rodata")
        if rodata_info:
            text_size = rodata_info["va"] - text_rva
        else:
            text_size = text_info["vsize"]
        # Round up to page
        text_size = (text_size + 0xFFF) & ~0xFFF

        rdata_rva = rdata_info["va"]
        rdata_size = rdata_info["vsize"]

        print(f"\n  .text:  RVA 0x{text_rva:08X}, size 0x{text_size:08X} ({text_size:,} bytes)")
        print(f"  .rdata: RVA 0x{rdata_rva:08X}, size 0x{rdata_size:08X} ({rdata_size:,} bytes)")

        # Read sections from process memory using VirtualQueryEx to skip NOACCESS pages
        print(f"\n  Reading .text from process ({text_size / 1048576:.1f} MB)...")
        print("  Using VirtualQueryEx to map page protections...")
        text_data = bytearray(b"\x00" * text_size)
        text_start = base + text_rva
        text_end_addr = text_start + text_size

        mbi = MEMORY_BASIC_INFORMATION()
        addr = text_start
        readable_bytes = 0
        total_regions = 0
        readable_regions = 0

        while addr < text_end_addr:
            ret = kernel32.VirtualQueryEx(
                h, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)
            )
            if ret == 0:
                break
            total_regions += 1
            region_start = mbi.BaseAddress
            region_end = region_start + mbi.RegionSize
            prot = mbi.Protect & 0xFF

            # Only read committed, non-NOACCESS, non-GUARD pages
            if (mbi.State == MEM_COMMIT
                and prot != PAGE_NOACCESS
                and not (mbi.Protect & PAGE_GUARD)):
                # Clip to .text bounds
                read_start = max(region_start, text_start)
                read_end = min(region_end, text_end_addr)
                read_size = read_end - read_start
                if read_size > 0:
                    chunk = read_process_memory(h, read_start, read_size)
                    offset_in_text = read_start - text_start
                    text_data[offset_in_text : offset_in_text + read_size] = chunk
                    readable_bytes += read_size
                    readable_regions += 1

            addr = region_end

        text_data = bytes(text_data)

        total_pages = text_size // 0x1000
        readable_pages = readable_bytes // 0x1000
        pct = readable_pages * 100 // total_pages if total_pages else 0
        print(f"  {total_regions} memory regions in .text, {readable_regions} readable")
        print(f"  .text coverage: {pct}% ({readable_pages}/{total_pages} pages readable, {readable_bytes / 1048576:.1f} MB)")

        if pct < 10:
            print(f"\n  WARNING: Only {pct}% of .text is readable!")
            print("  Play a game for a few minutes first so more pages get decrypted.")
            print("  Then re-run this tool.")

        print(f"\n  Reading .rdata ({rdata_size / 1048576:.1f} MB)...")
        rdata_data = read_process_memory(h, base + rdata_rva, rdata_size)

    finally:
        kernel32.CloseHandle(h)

    return text_data, text_rva, text_size, rdata_data, rdata_rva


def run_vault(vault_path: str, exe_path: str):
    """Extract offsets from a forage vault + on-disk exe."""
    print(f"Reading vault: {vault_path}")
    head, text_data, rt_data, bitmap = read_vault(vault_path)
    print(f"  vault: text_rva=0x{head.text_rva:08X} text_size=0x{head.text_size:08X} "
          f"rt_count={head.rt_count}")

    # Check coverage
    total_pages = (head.text_size + 0xFFF) >> 12
    decrypted = sum(bin(b).count("1") for b in bitmap)
    print(f"  coverage: {decrypted}/{total_pages} pages ({decrypted * 100 // total_pages}%)")

    # Read .rdata from the exe file (cleartext on disk)
    print(f"\nReading .rdata from: {exe_path}")
    rdata_rva, rdata_data = read_section_from_file(exe_path, ".rdata")
    print(f"  .rdata: RVA 0x{rdata_rva:08X}, {len(rdata_data):,} bytes")

    return bytes(text_data), head.text_rva, head.text_size, bytes(rdata_data), rdata_rva


def run_dump(dump_path: str, exe_path: str):
    """Extract offsets from a flat memory dump + on-disk exe."""
    print(f"Reading dump: {dump_path}")
    with open(dump_path, "rb") as f:
        dump_data = f.read()
    print(f"  dump size: {len(dump_data):,} bytes")

    sections, image_size = parse_sections(exe_path)
    text_info = sections.get(".text")
    if not text_info:
        raise ValueError("No .text section in exe")

    text_rva = text_info["va"]
    # Determine text size from dump or section info
    rodata_info = sections.get(".rodata")
    if rodata_info:
        text_size = rodata_info["va"] - text_rva
    else:
        text_size = text_info["vsize"]
    text_size = (text_size + 0xFFF) & ~0xFFF

    # The dump is assumed to be the full image starting at VA 0
    if len(dump_data) >= text_rva + text_size:
        text_data = dump_data[text_rva : text_rva + text_size]
    else:
        # Dump might be just the .text section
        text_data = dump_data[:text_size]

    # Read .rdata from the exe file
    print(f"\nReading .rdata from: {exe_path}")
    rdata_rva, rdata_data = read_section_from_file(exe_path, ".rdata")
    print(f"  .rdata: RVA 0x{rdata_rva:08X}, {len(rdata_data):,} bytes")

    return bytes(text_data), text_rva, text_size, bytes(rdata_data), rdata_rva


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="Extract FILL offsets for FemExec atlas.h and MistModule Update.hpp",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""\
            Examples:
              python -I offset_finder.py --pid 12345
              python -I offset_finder.py --pid 12345 --out offsets_report.txt
              python -I offset_finder.py --vault vault.fem --exe RobloxPlayerBeta.exe
              python -I offset_finder.py --dump image.bin --exe RobloxPlayerBeta.exe
        """),
    )
    parser.add_argument("--pid", type=int, help="PID of running RobloxPlayerBeta.exe")
    parser.add_argument("--vault", type=str, help="Path to forage vault.fem file")
    parser.add_argument("--dump", type=str, help="Path to flat memory dump")
    parser.add_argument("--exe", type=str, help="Path to RobloxPlayerBeta.exe on disk (for .rdata)")
    parser.add_argument("--out", type=str, help="Write report to file (default: stdout)")

    args = parser.parse_args()

    if not args.pid and not args.vault and not args.dump:
        parser.error("One of --pid, --vault, or --dump is required")

    if (args.vault or args.dump) and not args.exe:
        parser.error("--exe is required with --vault or --dump")

    print("=" * 60)
    print("  OpenExec Offset Finder")
    print("  For atlas.h + Update.hpp FILL values")
    print("=" * 60)
    print()

    # Get the data
    if args.pid:
        text_data, text_rva, text_size, rdata_data, rdata_rva = run_live(args.pid)
    elif args.vault:
        text_data, text_rva, text_size, rdata_data, rdata_rva = run_vault(args.vault, args.exe)
    else:
        text_data, text_rva, text_size, rdata_data, rdata_rva = run_dump(args.dump, args.exe)

    # Run extraction
    print("\n" + "=" * 60)
    print("  EXTRACTION")
    print("=" * 60 + "\n")

    offsets = extract_offsets(text_data, text_rva, text_size, rdata_data, rdata_rva)

    # Format output
    report = format_full_report(offsets)
    atlas_section = format_atlas_h(offsets)
    update_section = format_update_hpp(offsets)

    full_output = "\n\n".join([report, atlas_section, update_section])

    if args.out:
        Path(args.out).write_text(full_output, encoding="utf-8")
        print(f"\nReport written to: {args.out}")
    else:
        print("\n" + full_output)

    # Summary
    print(f"\n{'=' * 60}")
    print(f"  SUMMARY: {len(offsets)} offsets extracted")
    print(f"  High confidence: {sum(1 for o in offsets if o.confidence == 'high')}")
    print(f"  Medium confidence: {sum(1 for o in offsets if o.confidence == 'medium')}")
    print(f"  Low confidence: {sum(1 for o in offsets if o.confidence == 'low')}")
    print(f"\n  NOTE: Medium/low confidence offsets have multiple candidates.")
    print(f"  Verify in a disassembler before pasting into atlas.h / Update.hpp.")
    print(f"{'=' * 60}")


if __name__ == "__main__":
    main()
