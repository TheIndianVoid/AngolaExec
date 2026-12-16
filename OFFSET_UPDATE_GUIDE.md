# Offset Update Guide — OpenExec

When Roblox pushes a new version, every hardcoded offset in both projects breaks.
This guide walks through the full update process.

---

## What Needs Updating

### 1. FemExec Emulator — `FemExec/FemExec/atlas/atlas.h`

All offsets are build-locked to a specific Roblox version string (e.g. `version-a6be0dc9d0dd480e`).

**Key offsets to update:**
- `kImageSize` — PE optional header SizeOfImage
- `kEpOrig` — AddressOfEntryPoint (tempest stub)
- `kEpNew` — real client WinMain
- `kTextRva`, `kTextSize`, `kTextPages`, `kTextMap` — .text section geometry
- `kRuntime`, `kRtCount` — .pdata (exception directory) location and count
- Patch sites: `kPng`, `kLua`, `kTray*`, `kIdJson`, `kProxy`, `kMux`
- YARA kills: `kYaraCoreCall`, `kYaraNextCall`
- QoS gates: `kQosSizeCall`, `kQosFetchCall`, `kQosMemStatus`
- TLS callbacks: `kTls[]` array
- Hyperion functions: `kScanner`, `kHyperionInit`, `kHyperionStart`
- Identity hook: `kIdJson`, `kIdPro`, `kIdSig`
- Challenge service rules: `kSvc[]` array
- Patch byte arrays for each site

### 2. FemExec Emulator — `FemExec/FemExec/atlas/atlas_imports.h`

The full IAT table (~48KB). Every import slot RVA changes per build.

### 3. MistModule Executor — `module/src/Roblox/Update/Update.hpp`

All module offsets use `rebase(x)` where x is an RVA from the exe base.

**Key offsets to update:**
- `Print`, `OpcodeLookupTable` — Luau internals
- `ScriptContextResume`, `GetLuaStateForInstance` — script execution
- `LuaVMLoad`, `luaD_throw` — VM functions
- `TaskDefer`, `GetCurrentThreadId` — scheduler
- `FakeDataModelPointer` — DataModel access chain
- Structure offsets: `Children`, `GameLoaded`, `PlaceId`, `ScriptContext`
- `ExtraSpace::RequireBypass`, `ScriptContextToResume`
- `Actor::WriteLock`, `Parent`

### 4. Vault Resource

The vault contains the decrypted .text section of the target Roblox build.
Must be rebuilt for every version.

---

## Update Workflow

### Step 1: Identify the New Version

Roblox versions live in:
```
%LOCALAPPDATA%\Roblox\Versions\
```
Each folder is named `version-<hash>`. Find the latest one containing `RobloxPlayerBeta.exe`.

### Step 2: Dump Offsets with IDA/Ghidra

Load `RobloxPlayerBeta.exe` in IDA Pro or Ghidra.

**PE Header values** (from PE headers):
```
SizeOfImage           → kImageSize
AddressOfEntryPoint   → kEpOrig
.text VirtualAddress  → kTextRva
.text VirtualSize     → kTextSize (page-align up)
.pdata VirtualAddress → kRuntime (exception directory)
.pdata entries        → kRtCount (size / 12)
```

**Finding kEpNew (real WinMain):**
The tempest entry stub at kEpOrig eventually calls the real main.
In IDA: follow the entry stub chain until you reach the actual WinMainCRTStartup.

**Finding patch sites:**
Search for known byte patterns from the current atlas.h.
Each patch site has a signature in the `kPatchXxx` arrays — search for those patterns
in the new binary and record the new RVAs.

**Finding YARA kills:**
Search for the YARA scanner function pattern. The core call and next call are
nearby. Pattern: the function that calls `yr_rules_scan_mem`.

**Finding module offsets (Update.hpp):**
- `Print`: search for the string "print" in .rdata, find xref to the registration
- `OpcodeLookupTable`: large table of byte values (256 entries), xref from luau_load
- `ScriptContextResume`: search string "ScriptContext", find the resume method
- `GetLuaStateForInstance`: takes ScriptContext + identity, returns lua_State*
- `FakeDataModelPointer`: global pointer, xref from DataModel access chain
- `TaskDefer`: search string "task.defer"

### Step 3: Build the Vault

Use the `forage` tool to harvest the decrypted .text section.

**Method A — Live harvest (recommended):**
```
1. Start Roblox normally (with the ORIGINAL DLL, not ours)
2. Let it load into a game
3. Run:  forage.exe live <pid> vault.fem
4. Play the game (move around, open menus, trigger different code paths)
5. Run:  forage.exe live <pid> vault.fem --merge vault.fem
6. Repeat steps 4-5 until coverage hits 100%
7. Check:  forage.exe cover vault.fem
```

**Method B — From a full dump:**
```
If you have a fully decrypted flat image:
forage.exe file <decrypted.bin> vault.fem
```

**Method C — From a reference payload:**
```
If you have [text][u64 count][pdata] layout:
forage.exe ref <payload.bin> vault.fem
```

### Step 4: Compress and Embed the Vault

The vault.fem file must be 7z-compressed and embedded as a Windows resource:

```
1. Compress:  7z a -t7z -mx=9 vault.7z vault.fem
2. Add to FemExec as RCDATA resource named "VAULT"
   In the .rc file: VAULT RCDATA "vault.7z"
3. Rebuild FemExec
```

### Step 5: Update atlas_imports.h

This is the largest file. Use a script to dump the import directory:

```python
# dump_imports.py — extract IAT for atlas_imports.h
import pefile
pe = pefile.PE("RobloxPlayerBeta.exe")
for entry in pe.DIRECTORY_ENTRY_IMPORT:
    for imp in entry.imports:
        rva = imp.address - pe.OPTIONAL_HEADER.ImageBase
        name = imp.name.decode() if imp.name else f"#{imp.ordinal}"
        print(f'    {{0x{rva:08X}, "{entry.dll.decode()}", "{name}"}},')
```

### Step 6: Update forage.cpp Constants

If the .text geometry changed, update forage.cpp:
- `kTextRva`, `kTextSize`, `kRtRva`, `kRtCount`

### Step 7: Verify

Build everything and test:
```
1. Build the solution (Release|x64)
2. Run the launcher to deploy
3. Start Roblox — it should load through the emulator
4. The module should attach after DataModel stabilizes
5. Test script execution via the IPC interface
```

---

## Quick Reference — File Locations

| What | Where |
|------|-------|
| Emulator offsets | `FemExec/FemExec/atlas/atlas.h` |
| Emulator imports | `FemExec/FemExec/atlas/atlas_imports.h` |
| Emulator patches | `FemExec/FemExec/fang/muzzle.cpp` (patch bytes may need updating) |
| Module offsets | `MistModule-main/module/src/Roblox/Update/Update.hpp` |
| Vault builder | `FemExec/tools/forage/forage.cpp` (geometry constants) |
| Launcher | `launcher/launcher.cpp` |
| Drawing lib | `MistModule-main/drawlib.lua` → deployed to `%LOCALAPPDATA%\mist\bin\` |
| IPC interface | Scripts go to `%LOCALAPPDATA%\mist\bin\exec.lua` + `exec.flag` |
| Workspace | `%LOCALAPPDATA%\mist\Workspace\` |
| AutoExec | `%LOCALAPPDATA%\mist\AutoExec\` (runs on attach) |

---

## Tooling Needed

- **IDA Pro / Ghidra** — for offset dumping
- **Python + pefile** — for IAT extraction
- **Visual Studio 2022** — build (v143 or v145 toolset)
- **7-Zip** — vault compression
- **forage.exe** — vault harvesting from live process
