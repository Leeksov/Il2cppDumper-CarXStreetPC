# CarX Street — Il2Cpp Reverse Engineering Guide

> **Game:** CarX Street (Unity, IL2CPP scripting backend)
> **Platform:** Windows x64
> **Unity:** 6000.0.58f2
> **Metadata version:** 31
> **Il2Cpp version:** 31
> **Status:** ✅ Complete dump without errors + DummyDll (167 assemblies)

---

## Table of contents

1. [Game file structure](#1-game-file-structure)
2. [The problem: nonstandard global-metadata.dat](#2-the-problem-nonstandard-global-metadatadat)
3. [TOC encryption architecture](#3-toc-encryption-architecture)
4. [Step-by-step decryption](#4-step-by-step-decryption)
5. [Mapping TOC sections to a standard header](#5-mapping-toc-sections-to-a-standard-header)
6. [Nonstandard structure sizes](#6-nonstandard-structure-sizes)
7. [Reading the TOC with IDA Pro](#7-reading-the-toc-with-ida-pro)
8. [Errors and fixes: chronology](#8-errors-and-fixes-chronology)
9. [Quick start: reproduce the process](#9-quick-start-reproduce-the-process)
10. [Addresses in GameAssembly.dll](#10-addresses-in-gameassemblydll)
11. [Structure reference (v31)](#11-structure-reference-v31)
12. [Diagnosing new game updates](#12-diagnosing-new-game-updates)

---

## 1. Game file structure

```
CarX Street\
├── GameAssembly.dll            ← Il2Cpp native binary (PE64, ~200 MB)
└── CarX Street_Data\
    └── il2cpp_data\
        └── Metadata\
            └── global-metadata.dat   ← Encrypted metadata file
```

Standard Il2CppDumper expects `global-metadata.dat` to start with the magic value `0xFAB11BAF`.
In CarX Street, the file starts **differently**: the TOC is encrypted with XXTEA, and the string pools are XOR encoded.

---

## 2. The problem: nonstandard global-metadata.dat

### How the game loads metadata

Function `sub_180810040` in `GameAssembly.dll`:

1. **Reads bytes `[4:636]`** as an XXTEA-encrypted block (158 DWORDs × 4 = 632 bytes)
2. **Decrypts with XXTEA** using the key `"25afcedb240984a0"` and a nonstandard key schedule
3. **Post-processes** the decrypted block:
   - `swap(dec[0], dec[627])`
   - `dec[9] ^= 0x27`
   - `dec[5] ^= 0x59`
4. Obtains the **TOC** (Table of Contents): 157 DWORD values, each an offset relative to `BASE = 484`
5. **XOR-decodes two string sections:**
   - String pool (metadata names):   `byte[i] ^= (13 - i) & 0xFF`
   - StringLiteralData (strings used by code): `byte[i] ^= (i + 95)  & 0xFF`
6. All other sections are stored **without additional encryption**

### File structure

```
Offset 0    : ??? (4 bytes, not part of the TOC)
Offset 4    : XXTEA-encrypted TOC block (632 bytes = 158 DWORDs)
Offset 636  : padding/other data
Offset 484  : BASE — all data sections begin here
              TOC[i] = offset_of_section_i = file_address - 484
```

---

## 3. TOC encryption architecture

### XXTEA (nonstandard key schedule)

Standard XXTEA uses the key as 4 × uint32. The game uses a **nonstandard byte permutation**:

```python
key_bytes = bytearray('25afcedb240984a0', 'ascii')
k = [
    key_bytes[0] | (key_bytes[1] << 8) | (key_bytes[2] << 16) | (key_bytes[6] << 24),  # ← [6], not [3]!
    key_bytes[4] | (key_bytes[5] << 8) | (key_bytes[6] << 16) | (key_bytes[7] << 24),
    key_bytes[8] | (key_bytes[9] << 8) | (key_bytes[10] << 16) | (key_bytes[11] << 24),
    key_bytes[12] | (key_bytes[13] << 8) | (key_bytes[14] << 16) | (key_bytes[15] << 24),
]
```

Note that `k[0]` uses `key_bytes[6]` instead of `key_bytes[3]`; this differs from standard XXTEA.

### Initial `s` value for XXTEA decryption

```python
n = 158  # number of DWORDs
s = (-1253254570 - 1640531527 * (52 // n)) & 0xFFFFFFFF
# Standard XXTEA: s = (6 + 52//n) * DELTA, where DELTA = 0x9E3779B9
# Here, -1253254570 = -(rounds * DELTA), corresponding to the reverse pass
```

### Post-processing (function sub_180810040)

Three operations follow XXTEA decryption:

```python
dec[0], dec[627] = dec[627], dec[0]   # swap the first and last bytes
dec[9] ^= 0x27                         # XOR byte 9
dec[5] ^= 0x59                         # XOR byte 5
```

### Validating the decrypted data

The last DWORD of the decrypted block (`dec[628:632]`) must be in the range **625–628** (the actual TOC length in bytes).
Otherwise, the key or algorithm is wrong.

---

## 4. Step-by-step decryption

```python
import struct

BASE = 484  # data starts at offset 484 in the original file

def decrypt_toc(raw_file):
    MASK = 0xFFFFFFFF
    key_bytes = bytearray('25afcedb240984a0', 'ascii')
    k = [
        key_bytes[0] | (key_bytes[1] << 8) | (key_bytes[2] << 16) | (key_bytes[6] << 24),
        key_bytes[4] | (key_bytes[5] << 8) | (key_bytes[6] << 16) | (key_bytes[7] << 24),
        key_bytes[8] | (key_bytes[9] << 8) | (key_bytes[10] << 16) | (key_bytes[11] << 24),
        key_bytes[12] | (key_bytes[13] << 8) | (key_bytes[14] << 16) | (key_bytes[15] << 24),
    ]
    enc = raw_file[4:636]
    v = [struct.unpack('<I', enc[i:i+4])[0] for i in range(0, 632, 4)]
    n = len(v)  # = 158
    s = (-1253254570 - 1640531527 * (52 // n)) & MASK
    y = v[0]
    while s:
        e = (s >> 2) & 3
        for p in range(n - 1, 0, -1):
            z = v[p - 1]
            v[p] = (v[p] - (((y ^ s) + (k[p & 3 ^ e] ^ z)) ^ ((4 * y ^ (z >> 5)) + ((y >> 3) ^ (16 * z))))) & MASK
            y = v[p]
        z = v[n - 1]
        v[0] = (v[0] - (((y ^ s) + (k[0 ^ e] ^ z)) ^ ((4 * y ^ (z >> 5)) + ((y >> 3) ^ (16 * z))))) & MASK
        y = v[0]
        s = (s + 1640531527) & MASK  # next round

    dec = bytearray(b''.join(struct.pack('<I', x) for x in v))
    # Post-processing
    dec[0], dec[627] = dec[627], dec[0]
    dec[9] ^= 0x27
    dec[5] ^= 0x59
    return dec  # 632 bytes = 158 DWORDs = TOC

# Read a section: TOC[byte_off] -> offset from BASE
def toc_val(toc, byte_offset):
    return struct.unpack_from('<I', toc, byte_offset)[0]

# Section file address:
# file_address = toc_val(toc, byte_offset) + BASE
```

### XOR decoding of string pools

```python
# Metadata strings (nameIndex → type, method, and other names)
str_body_off = toc_val(toc, 432)          # offset from BASE
str_size     = toc_val(toc, 304)          # 876,700 bytes
for i in range(str_size):
    body[str_body_off + i] ^= (13 - i) & 0xFF

# String literals (string values in code)
sld_body_off = toc_val(toc, 0)            # offset from BASE
sld_size     = toc_val(toc, 508)          # 3,757,784 bytes
for i in range(sld_size):
    body[sld_body_off + i] ^= (i + 95) & 0xFF
```

---

## 5. Mapping TOC sections to a standard header

This **main table** is the result of many hours of analysis in IDA Pro.
Each row gives `(Section, TOC_byte_offset, Size, Stride_bytes, Evidence source)`.

| Section | TOC byte off | Size | Stride | Evidence |
|--------|:---:|---:|:---:|---|
| `stringLiteral` | 524 | `TOC[40]` | 8 | direct read |
| `stringLiteralData` | 432 | `TOC[304]` = 876 700 | 1 | XOR Region A |
| `string` | 0 | `TOC[508]` = 3 757 784 | 1 | XOR Region B |
| **`events`** | **492** | **67 104** (2796×24) | **24** | tokens 0x14000001+ |
| `properties` | 468 | `TOC[88]` = 625 660 | 20 | `sub_18080F9A0` |
| `methods` | 144 | `TOC[536]` | 36 | direct read |
| `parameters` | 360 | `TOC[320]` | 12 | direct read |
| `fields` | 308 | 1 546 776 (`TOC[20]-TOC[308]`) | 12 | `sub_18080F8B0` |
| `genericParameters` | 20 | auto | 16 | `sub_18080EBF0` |
| `genericParameterConstraints` | 168 | 14 384 (3596×4) | 4 | `sub_18080EBA0` |
| `genericContainers` | 68 | 84 800 (5300×16) | 16 | `TOC[460]-TOC[68]` |
| `nestedTypes` | 460 | 42 980 (10745×4) | 4 | `sub_18080F510/F550` |
| `interfaces` | 484 | 61 552 (15388×4) | 4 | `sub_18080ECC0` |
| `vtableMethods` | 28 | auto | 8 | direct read |
| `interfaceOffsets` | 248 | 90 084 (7507×12) | 12 | `sub_18080E810` |
| `typeDefinitions` | 156 | `TOC[384]` | 88 | direct read |
| `images` | 96 | `TOC[396]` | 40 | direct read |
| `assemblies` | 596 | 10 688 (167×64) | 64 | direct read |
| `exportedTypeDefinitions` | 76 | auto | 4 | direct read |

> **String pool note:**
> The string pool consists of **two adjacent regions**, both starting at `TOC[432]`:
> - Region A (876 700 B): string literal data (`stringLiteralData`)
> - Region B (3 757 784 B): null-terminated metadata names (`string`)
> The header's `stringOffset` equals the base of Region A because `nameIndex` is an offset from the start of Region A.

### Why use VERSION=31 instead of 29?

Version 31 adds the `returnParameterToken` field (+4 bytes) to `Il2CppMethodDefinition`:

```
v27: methodIndex(4) + invoker_index(4) + token(4) + flags(2) + iflags(2) + slot(2) + parameterCount(2) = 20 bytes
v31: + returnType(4) + parameterStart(4) + genericContainerIndex(4) + returnParameterToken(4) + ... = 36 bytes
```

Using VERSION=29 gives the wrong stride (32 bytes), shifts every offset, and causes an out-of-bounds read of returnType.

---

## 6. Nonstandard structure sizes

This is **critical**: Il2CppDumper assumes standard structure sizes by default.
The game has **nonstandard** structure sizes:

| Structure | Expected (v29) | Actual | Difference |
|-----------|:---:|:---:|---|
| `Il2CppTypeDefinition` | 80 bytes | **88 bytes** | +8: two additional fields |
| `Il2CppMethodDefinition` | 32 bytes | **36 bytes** | +4: `returnParameterToken` |
| `Il2CppFieldDefinition` | 12 bytes | 12 bytes | standard |
| `Il2CppParameterDef` | 12 bytes | **16 bytes** | +4 |
| `Il2CppPropertyDefinition` | 12 bytes | **20 bytes** | +8: native five-field format |
| `Il2CppEventDefinition` | 20 bytes | 24 bytes | +4: token field (v19+) |
| `Il2CppGenericContainer` | 12 bytes | **16 bytes** | +4 |
| `Il2CppGenericParameter` | 16 bytes | **16 bytes** | `constraintsStart` and `constraintsCount` are **short** (2 bytes each) |
| `Il2CppImageDefinition` | 32 bytes | **40 bytes** | +8 |
| `Il2CppAssemblyDefinition` | 64 bytes | 64 bytes | standard |
| `Il2CppInterfaceOffsetPair` | 8 bytes | **12 bytes** | +4 |

### Il2CppGenericParameter: an important pitfall

```csharp
// In MetadataClass.cs:
public class Il2CppGenericParameter {
    public int ownerIndex;           // +0
    public int nameIndex;            // +4
    public short constraintsStart;   // +8  ← SHORT, not int!
    public short constraintsCount;   // +10 ← SHORT, not int!
    public short num;                // +12
    public short flags;              // +14
}  // total: 16 bytes
```

Reading `constraintsStart` as int32 produces invalid data when accessing `genericParameterConstraints`.

### Il2CppTypeDefinition: complete layout (88 bytes)

```
+0   nameIndex              (int, 4)
+4   namespaceIndex         (int, 4)
+8   byvalTypeIndex         (int, 4)
+12  declaringTypeIndex     (int, 4)
+16  parentIndex            (int, 4)
+20  elementTypeIndex       (int, 4)
+24  genericContainerIndex  (int, 4)
+28  flags                  (uint, 4)
+32  fieldStart             (int, 4)
+36  methodStart            (int, 4)
+40  eventStart             (int, 4)   ← accessor: sub_18080F?? via TOC[492]
+44  propertyStart          (int, 4)   ← accessor: sub_18080F9A0 via TOC[468]
+48  nestedTypesStart       (int, 4)   ← accessor: sub_18080F510 via TOC[460]
+52  vtableStart            (int, 4)
+56  interfacesStart        (int, 4)   ← accessor: sub_18080ECC0 via TOC[484]
+60  interfaceOffsetsStart  (int, 4)   ← accessor: sub_18080E810 via TOC[248]
+64  methodCount            (short, 2)
+66  propertyCount          (short, 2)
+68  fieldCount             (short, 2)
+70  eventCount             (short, 2)
+72  nestedTypeCount        (short, 2)
+74  vtableCount            (short, 2)
+76  interfacesCount        (short, 2)
+78  interfaceOffsetsCount  (short, 2)
+80  bitfield               (uint, 4)
+84  bitfield2              (uint, 4)
= 88 bytes (no token field, unlike some builds)
```

---

## 7. Reading the TOC with IDA Pro

### Section access pattern in the game code

All accessor functions follow the same pattern:

```c
// Common pattern:
section_base = qword_1875109A8           // base address of metadata in memory
             + *(int *)(qword_187510A10 + TOC_BYTE_OFFSET)  // section offset from TOC
             + 484;                       // BASE constant

// Element i:
element_ptr = section_base + stride * (start_index + i);
```

### Finding the accessor function for section X

1. Determine the offset of the `xStart` field in `Il2CppTypeDefinition`.
   - eventStart = +40, propertyStart = +44, nestedTypesStart = +48, and so on.

2. In IDA, find a function that:
   - Reads `[TypeDef_ptr + offset]` (for example, `*(_DWORD *)(a2 + 40)` for eventStart)
   - Multiplies by the section stride (24 for events, 20 for properties, and so on)
   - Adds `qword_1875109A8 + *(int *)(qword_187510A10 + X) + 484`

3. `X` in the last expression is the section's **TOC byte offset**.

### Known accessor functions

| Function | Section | TOC byte off | Stride |
|---------|--------|:---:|:---:|
| `sub_18080F9A0` | properties | 468 | 20 |
| `sub_18080F8B0` | fields | 308 | 12 |
| `sub_18080F510` | nestedTypes (count) | 460 | 4 |
| `sub_18080F550` | nestedTypes (iterate) | 460 | 4 |
| `sub_18080ECC0` | interfaces | 484 | 4 |
| `sub_18080EBA0` | genericParameterConstraints | 168 | 4 |
| `sub_18080EBF0` | genericParameters | 20 | 16 |
| `sub_18080E810` | interfaceOffsets | 248 | 12 |
| `sub_18080F720` | genericContainers | 68 | 16 |

### Finding the correct section size

If IDA does not show an explicit size:

```python
# Method 1: difference between two adjacent TOC values
size = TOC[next_section_byte_off] - TOC[this_section_byte_off]

# Method 2: scan TOC values for a pair (A, B) where B - A = required_size
target_size = expected_count * stride
for boff, val in toc_entries:
    if val + target_size in toc_values:
        print(f"TOC[{boff}] is likely the section, size confirmed = {target_size}")

# Method 3: validate data using section-specific Il2Cpp tokens:
# events:     tokens start with 0x14000001
# methods:    tokens start with 0x06000001
# fields:     tokens start with 0x04000001
# properties: tokens start with 0x17000001
# types:      tokens start with 0x02000001
```

---

## 8. Errors and fixes: chronology

### Error 1: 6,025 errors in dump.cs — `properties`

**Symptom:** `IndexOutOfRangeException` in `Il2CppDecompiler.cs:214` (`metadata.propertyDefs[i]`)

**Cause:** The `properties` section was mapped to the wrong TOC offset with the wrong size (8,080 entries instead of 31,283). Its stride was also 12 bytes instead of the native 20.

**IDA diagnosis:** `sub_18080F9A0` showed:
- `*(int *)(qword_187510A10 + 468)` = offset → TOC byte offset = **468**
- stride = **20** (not `24LL * propertyStart`; five fields × 4 = 20)
- size from `*(int *)(qword_187510A10 + 88)` → TOC byte offset for size = **88**

**Fix in `convert_metadata.py`:**
```python
('properties', 468, 88, 20),  # previously: ('properties', 200, 328, 12)
```

### Error 2: 86 errors — `fields`

**Symptom:** Errors for TypeDef indices 32,293 and higher.

**Cause:** The `fields` section contained only 128,515 entries but required at least 128,898. `compute_section_size` selected the wrong "nearest next" TOC offset.

**Diagnosis:** IDA (`sub_18080F8B0`) and TOC analysis:
```
size = TOC[20] - TOC[308] = 19134344 - 17587568 = 1546776 bytes = 128898 × 12
```

**Fix:**
```python
('fields', 308, 1546776, 12),  # explicit size instead of automatic calculation
```

### Error 3: 45 errors — `genericContainers`

**Symptom:** `/* ERROR TypeDefIndex N: Index was outside the bounds of the array. */` inside method declarations.

**Cause:** The error was not at line 27 of dump.cs but in `Il2CppDecompiler.cs:308`: `metadata.genericContainers[methodDef.genericContainerIndex]`. Indices reached 5,299, while the section held only 5,013 entries.

**Diagnosis:**
```
TOC[460] - TOC[68] = 19372472 - 19287672 = 84800 bytes = 5300 entries × 16
```

**Fix:**
```python
('genericContainers', 68, 84800, 16),  # explicit size
```

### Error 4: DummyDll crash — `nestedTypes`

**Symptom:** `IndexOutOfRangeException` in `DummyAssemblyGenerator.cs:109` (`metadata.typeDefs[nestedIndex]`). Values in `nestedTypeIndices` were negative or extremely large.

**Cause:** `nestedTypes` was incorrectly mapped to `TOC[76]`. The correct offset is `TOC[460]`.

**IDA diagnosis:** `sub_18080F510/F550` uses `*(int *)(qword_187510A10 + 460)`.
Cross-check: `TOC[460]` gives exactly 10,745 entries × 4 = 42,980 bytes.

**Related fixes:**
- `interfaces`: `TOC[168]` → `TOC[484]` (61,552 bytes = 15,388 × 4)
- `fieldRefs`: `TOC[168]` → `None` (not needed for DummyDll)
- `exportedTypeDefinitions`: `TOC[76]`

### Error 5: DummyDll crash — `genericParameterConstraints`

**Symptom:** Crash in `DummyAssemblyGenerator.cs:666`:
`il2Cpp.types[metadata.constraintIndices[param.constraintsStart + i]]`

**Cause 1:** `constraintIndices` was incorrectly mapped to `TOC[472]`.
**Cause 2 (critical):** `Il2CppGenericParameter.constraintsStart` and `constraintsCount` are **short** (2 bytes), but were read as int. Their values were therefore wrong even before array access.

**IDA diagnosis:** `sub_18080EBA0` uses `*(int *)(qword_187510A10 + 168)`.
Size calculation: TypeDef data requires 3,596 entries → 3,596 × 4 = **14,384 bytes**.

**Fix:**
```python
('genericParameterConstraints', 168, 14384, 4),  # TOC[168], not TOC[472]
```

### Error 6: DummyDll crash — `events`

**Symptom:** Crash in `DummyAssemblyGenerator.cs:362` (`metadata.eventDefs[i]`).
The `events` section had `off=0, size=0`.

**Diagnosis:**
1. TypeDef data: 860 types with events, maximum `eventStart + eventCount = 2796`
2. Required: **2796 × 24 = 67104 bytes**
3. TOC scan: the only `(TOC[492], TOC[?])` pair with a difference of 67104
4. Token check: tokens start with `0x14000001, 0x14000002...` ✅

**Fix:**
```python
('events', 492, 67104, 24),
```

---

## 9. Quick start: reproduce the process

### Step 1: Prerequisites

```
- Python 3.8+
- .NET 6.0 SDK
- Il2CppDumper (modified version; see below)
- IDA Pro (optional, for diagnosis)
```

### Step 2: Copy the game files

```
global-metadata.dat    ← from CarX Street_Data\il2cpp_data\Metadata\
GameAssembly.dll       ← from the game root
```

### Step 3: Decrypt the metadata

```bash
# Place convert_metadata.py beside global-metadata.dat
python convert_metadata.py

# Result: global-metadata-decrypted.dat
# Expected output:
#   Validation OK (last DWORD = 627)
#   events: 4,865,872 / 67,104
#   properties: 31,283 entries × 20 bytes = 625,660 bytes
```

### Step 4: Build the modified Il2CppDumper

```bash
cd Il2CppDumper\Il2CppDumper
dotnet build -c Release --framework net6.0
```

> **Why is the modification needed?** Standard Il2CppDumper does not know about the 88-byte `Il2CppTypeDefinition` and 36-byte `Il2CppMethodDefinition`. A fork supporting these sizes is required.

### Step 5: Run the dump

```bash
dotnet run --project Il2CppDumper\Il2CppDumper --framework net6.0 -- \
    GameAssembly.dll \
    global-metadata-decrypted.dat \
    dump_output
```

### Expected result

```
Initializing metadata...
Metadata Version: 31
Initializing il2cpp file...
Il2Cpp Version: 31
Searching...
CodeRegistration : 185872fd0
MetadataRegistration : 18692a6f0
Dumping...
Done!
Generate struct...
WARNING: Struct generation failed (non-fatal): ...   ← expected
Generate dummy dll...
Done!
```

**Output files:**
```
dump_output\
├── dump.cs                  ← 1,611,863 lines, 0 errors
├── dump_output\DummyDll\
│   ├── Assembly-CSharp.dll  ← 8.2 MB (main game assembly)
│   ├── mscorlib.dll
│   ├── UnityEngine.*.dll
│   └── ... (167 DLL files total)
├── script.py                ← for IDA
└── ghidra.py
```

---

## 10. Addresses in GameAssembly.dll

> Applies to the analyzed version (Unity 6000.0.58f2)

| Symbol | Address |
|--------|-------|
| `CodeRegistration` | `0x185872FD0` |
| `MetadataRegistration` | `0x18692A6F0` |
| `g_MetadataRegistration.typesCount` | `0x18692A718` (offset +48 from base) |
| `g_MetadataRegistration.typesCount value` | `101 396` |
| TOC decryption function | `sub_180810040` |
| properties accessor | `sub_18080F9A0` |
| fields accessor | `sub_18080F8B0` |
| nestedTypes accessor | `sub_18080F510` / `sub_18080F550` |
| interfaces accessor | `sub_18080ECC0` |
| interfaceOffsets accessor | `sub_18080E810` |
| genericParameters accessor | `sub_18080EBF0` |
| genericParameterConstraints accessor | `sub_18080EBA0` |
| genericContainers accessor | `sub_18080F720` |

### Global runtime variables

```
qword_1875109A8   ← base address of all metadata in memory
qword_187510A10   ← pointer to the decrypted TOC (in memory)
qword_187510A08   ← CodeRegistration pointer
```

---

## 11. Structure reference (v31)

### Il2CppGlobalMetadataHeader (standard, after conversion)

```c
struct Il2CppGlobalMetadataHeader {
    uint32_t sanity;                // 0xFAB11BAF
    int32_t  version;               // 31
    // 31 (offset, size) pairs:
    uint32_t stringLiteralOffset;   uint32_t stringLiteralCount;
    uint32_t stringLiteralDataOffset; uint32_t stringLiteralDataSize;
    uint32_t stringOffset;          uint32_t stringSize;
    uint32_t eventsOffset;          uint32_t eventsCount;      // Il2CppEventDefinition
    uint32_t propertiesOffset;      uint32_t propertiesCount;  // Il2CppPropertyDefinition
    uint32_t methodsOffset;         uint32_t methodsCount;     // Il2CppMethodDefinition
    // ... (see MetadataClass.cs for the full list)
    uint32_t typeDefinitionsOffset; uint32_t typeDefinitionsCount;
    // ...
};
```

### Il2CppPropertyDefinition (native 20-byte format)

```c
struct Il2CppPropertyDefinition {
    uint32_t nameIndex;   // index in the string pool
    int32_t  get;         // local get method index (relative to typeDefinition.methodStart)
    int32_t  set;         // local set method index
    uint32_t attrs;       // PropertyAttributes
    uint32_t token;       // 0x17xxxxxx
};  // 20 bytes
```

### Il2CppEventDefinition (24 bytes, v19+)

```c
struct Il2CppEventDefinition {
    uint32_t nameIndex;   // index in the string pool
    int32_t  typeIndex;   // index in the types table
    int32_t  add;         // add method index
    int32_t  remove;      // remove method index
    int32_t  raise;       // raise method index (-1 if absent)
    uint32_t token;       // 0x14xxxxxx
};  // 24 bytes
```

---

## 12. Diagnosing new game updates

Some mappings may change when the game updates. Use this checklist for a quick diagnosis:

### Step 1: Check TOC validation

```python
last_dword = struct.unpack_from('<I', toc, 628)[0]
# Should be 625–628. Otherwise, the XXTEA key has changed.
```

If the key changed, locate the metadata-loading function in IDA (usually called from `il2cpp_set_config`), then find the key string and post-processing steps.

### Step 2: Check structure sizes

```python
# Run the dumper and inspect the first class in dump.cs:
# If methods, fields, or properties appear in the wrong place, the stride changed.
# Check sizeof(Il2CppTypeDefinition) in IDA:
#   -> find the function that increments ptr by N while iterating over TypeDefs.
```

### Step 3: Find changed TOC offsets

If `IndexOutOfRangeException` errors appear after conversion:

1. Run the dumper in **Debug** mode for a full stack trace.
2. Identify the section causing the out-of-bounds access.
3. Find its accessor in IDA (pattern: `qword_1875109A8 + *(int *)(qword_187510A10 + X)`).
4. Update the TOC byte offset in `convert_metadata.py`.

### Step 4: Check the sizes of problematic sections

```python
# Use TypeDef data to calculate the required size:
max_end = max(typedef.xStart + typedef.xCount for all typedefs)
needed_bytes = max_end * stride
print(f"Need {max_end} entries = {needed_bytes} bytes")
```

Then find the TOC entry whose difference from the next entry equals `needed_bytes`.

### Step 5: Validate with tokens

Il2Cpp tokens have fixed high-byte values, making them a strong validation method:

| Section | Token prefix |
|--------|:---:|
| `typeDefinitions` | `0x02` |
| `fields` | `0x04` |
| `methods` | `0x06` |
| `properties` | `0x17` |
| `events` | `0x14` |
| `parameters` | `0x08` |

```python
# Check the token field in the first N records.
# For events (offset +20 from the start of the record):
token = struct.unpack_from('<I', data, event_offset + 20)[0]
assert (token >> 24) == 0x14, f"Bad token {token:#010x}"
```

---

## Authors

The analysis used:
- **IDA Pro** — decompilation of accessor functions to identify TOC mappings
- **Python scripts** — validation using TypeDef data and tokens
- **Il2CppDumper** — iterative testing (ultimately 0 errors)

---

*Last updated: 2026-03-14*
*Game version: CarX Street, Unity 6000.0.58f2, Il2Cpp v31*
