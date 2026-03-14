"""
convert_metadata.py
===================
Converts CarX Street's custom-encrypted global-metadata.dat
into a standard IL2CPP GlobalMetadataHeader file that Il2CppDumper can read.

Confirmed section mappings (from IDA accessor function analysis):
  TOC entry (byte offset) -> section name -> file offset = TOC_val + 484

Struct sizes confirmed:
  Il2CppTypeDefinition   = 88 bytes  (32505 types)
  Il2CppMethodDefinition = 36 bytes  (192574 methods, v31 layout with returnParameterToken)
  Il2CppFieldDefinition  = 12 bytes
  Il2CppParameterDef     = 16 bytes
  Il2CppImageDefinition  = 40 bytes  (167 images)
  Il2CppAssemblyDef      = 64 bytes
  Il2CppInterfaceOffset  = 12 bytes
  Il2CppStringLiteral    = 8 bytes   (28292 entries)
  Il2CppPropertyDef      = 12 bytes  (8080 entries)
  vtableMethods          = 8 bytes
  interfaces/nested/vtableIdx = 4 bytes each
"""

import struct
import os
import sys

# ─────────────────────────────────────────────────────────────────────────────
# 1.  XXTEA Decryption  (exact game variant)
# ─────────────────────────────────────────────────────────────────────────────
MASK = 0xFFFFFFFF

def _decrypt_toc(raw_file):
    key_bytes = bytearray('25afcedb240984a0', 'ascii')
    k = [
        key_bytes[0] | (key_bytes[1] << 8) | (key_bytes[2] << 16) | (key_bytes[6] << 24),
        key_bytes[4] | (key_bytes[5] << 8) | (key_bytes[6] << 16) | (key_bytes[7] << 24),
        key_bytes[8] | (key_bytes[9] << 8) | (key_bytes[10] << 16) | (key_bytes[11] << 24),
        key_bytes[12] | (key_bytes[13] << 8) | (key_bytes[14] << 16) | (key_bytes[15] << 24),
    ]
    enc = raw_file[4:636]
    v = [struct.unpack('<I', enc[i:i+4])[0] for i in range(0, 632, 4)]
    n = len(v)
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
        s = (s + 1640531527) & MASK

    dec = bytearray(b''.join(struct.pack('<I', x) for x in v))
    # Post-processing (from sub_180810040)
    dec[0], dec[627] = dec[627], dec[0]
    dec[9] ^= 0x27
    dec[5] ^= 0x59
    return dec


# ─────────────────────────────────────────────────────────────────────────────
# 2.  TOC reader helper
# ─────────────────────────────────────────────────────────────────────────────
BASE = 484  # all TOC offsets are relative to file_base + 484

def toc_u32(toc, byte_offset):
    return struct.unpack_from('<I', toc, byte_offset)[0]

def toc_i32(toc, byte_offset):
    return struct.unpack_from('<i', toc, byte_offset)[0]


# ─────────────────────────────────────────────────────────────────────────────
# 3.  Build standard Il2CppGlobalMetadataHeader  (v29-compatible layout)
#
#  We write version=29.  Section offsets in the new file =
#      HEADER_SIZE + TOC_val
#  because we copy original[484:] right after the header.
#
#  For sections whose SIZE is unknown we compute it as
#      (next_known_section_start - current_section_start)
#  using the sorted file-offset table.  Where that's impossible we leave 0.
# ─────────────────────────────────────────────────────────────────────────────

SANITY  = 0xFAB11BAF
VERSION = 31

# Standard v29 Il2CppGlobalMetadataHeader field order (from MetadataClass.cs).
# Fields marked [Version(Max=24.1)] rgctxEntries,
#               [Version(Max=24.5)] metadataUsageLists/Pairs,
#               [Version(Max=27.2)] attributesInfo/Types
# are ALL SKIPPED for v29.  Fields [Version(Min=29)] attributeData/Range ARE included.
#
# Each entry: (name, toc_off_for_OFFSET, toc_size_spec, stride)
#   toc_size_spec: byte-offset in decrypted TOC  →  size = TOC[toc_size_spec]
#                  integer > 1000                →  literal byte count
#                  None                          →  compute from next TOC offset
#   stride: element size in bytes (used to round computed sizes), or None
#
# NOTE: VERSION=31 because Il2CppMethodDefinition is 36 bytes (has returnParameterToken field).
#       v29 would give 32-byte structs → misaligned token reads → GetMethodPointer OOB crash.
SECTIONS = [
    # ── base fields (same for all versions ≥ 16) ──────────────────────────────
    # ── In this game the "string pool" used by nameIndex spans TWO adjacent regions: ──
    #   Region A (876 700 B, XOR key 13-i):  raw string-literal byte data  → stringLiteralData
    #   Region B (3 757 784 B, XOR key i+95): null-term metadata names     → extends the same block
    # Both regions start at TOC[432] in the file; nameIndex values ≥ 876 700 live in Region B.
    # header.stringLiteralDataOffset = same base (TOC[432]) because dataIndex is offset from 0 within Region A.
    # header.stringOffset            = same base (TOC[432]) because nameIndex resolves via that base.
    # header.stringLiteralDataSize   = 876 700  (size of Region A only)
    # header.stringSize              = 876 700 + 3 757 784  (combined pool)
    ('stringLiteral',              524,    40,   8  ),   # 28292 * 8 = 226336 bytes  (Il2CppStringLiteral table)
    ('stringLiteralData',          432,   304,   1  ),   # Region A: raw literal bytes,    base=TOC[432], size=TOC[304]=876700
    ('string',                       0,   508,   1  ),   # Region B: null-term metadata names, base=TOC[0],   size=TOC[508]=3757784
    ('events',                     492, 67104,  24  ),   # 2796 * 24 = 67104 bytes (TOC[492], tokens 0x14000001+)
    ('properties',                 468,    88,  20  ),   # 31283 * 20 = 625660 bytes (TOC[468]=offset, TOC[88]=size, native 20-byte format)
    ('methods',                    144,   536,  36  ),   # 192574 * 36 = 6932664 bytes
    ('parameterDefaultValues',    None,  None,  None),
    ('fieldDefaultValues',        None,  None,  None),
    ('fieldAndParameterDefaultValueData', None, None, None),
    ('fieldMarshaledSizes',       None,  None,  None),
    ('parameters',                 360,   320,  12  ),   # 2621844 B / 218487 entries (TOC[360]=offset, TOC[320]=size)
    ('fields',                     308, 1546776, 12  ),   # 128898 * 12 = 1546776 bytes (TOC[308] to TOC[20])
    ('genericParameters',           20,  None,  16  ),   # TOC[20]=offset (sub_18080EBF0), 16B stride
    ('genericParameterConstraints', 168, 14384,   4  ),   # 3596 * 4 = 14384 bytes (TOC[168], confirmed via sub_18080EBA0)
    ('genericContainers',           68, 84800,  16  ),   # 5300 * 16 = 84800 bytes (TOC[68] to TOC[460])
    ('nestedTypes',                460, 42980,   4  ),   # 10745 * 4 = 42980 bytes (TOC[460], confirmed via sub_18080F510/F550)
    ('interfaces',                 484, 61552,   4  ),   # 15388 * 4 = 61552 bytes (TOC[484], confirmed via sub_18080ECC0)
    ('vtableMethods',               28,  None,   8  ),   # 8B stride
    ('interfaceOffsets',           248,  90084, 12  ),   # 7507 * 12 = 90084 (explicit)
    ('typeDefinitions',            156,   384,  88  ),   # 32505 * 88 = 2860440 bytes
    # [rgctxEntries – Max=24.1 – SKIPPED for v29]
    ('images',                      96,   396,  40  ),   # 167 * 40 = 6680 bytes
    ('assemblies',                 596,  10688, 64  ),   # 167 * 64 = 10688 (explicit)
    # [metadataUsageLists  – Max=24.5 – SKIPPED for v29]
    # [metadataUsagePairs  – Max=24.5 – SKIPPED for v29]
    ('fieldRefs',                  None, None,   4  ),   # not used by DummyDll; skip
    ('referencedAssemblies',      None,  None,  None),
    # [attributesInfo      – Max=27.2 – SKIPPED for v29]
    # [attributeTypes      – Max=27.2 – SKIPPED for v29]
    # ── v29-only fields ───────────────────────────────────────────────────────
    ('attributeData',             None,  None,  None),   # TOC offset unknown; set to 0
    ('attributeDataRange',        None,  None,  None),   # TOC offset unknown; set to 0
    # ── v22+ fields ───────────────────────────────────────────────────────────
    ('unresolvedVirtualCallParameterTypes',  None, None, None),
    ('unresolvedVirtualCallParameterRanges', None, None, None),
    # ── v23+ fields ───────────────────────────────────────────────────────────
    ('windowsRuntimeTypeNames',   None,  None,  None),
    # ── v27+ fields ───────────────────────────────────────────────────────────
    ('windowsRuntimeStrings',     None,  None,  None),
    # ── v24+ fields ───────────────────────────────────────────────────────────
    ('exportedTypeDefinitions',     76,  None,   4  ),   # 4B indices (TOC[76])
]
# 31 section pairs  →  header = 8 + 31*8 = 256 bytes  (matches v29 Il2CppGlobalMetadataHeader)

# Standard v29 GlobalMetadataHeader:
#   uint32 sanity
#   int32  version
#   then len(SECTIONS) pairs of (int32 offset, int32 count_or_size)
HEADER_SIZE = 4 + 4 + len(SECTIONS) * 8   # = 8 + 31*8 = 256 bytes


def _all_valid_toc_offsets(toc, raw_file):
    """Return sorted list of all TOC values that are valid section offsets."""
    fsz = len(raw_file)
    seen = set()
    result = []
    for i in range(157):
        v = toc_u32(toc, i * 4)
        foff = v + BASE
        if v > 0 and foff < fsz and v not in seen:
            seen.add(v)
            result.append(v)
    result.sort()
    return result


def compute_section_size(toc, raw_file, toc_offset_field, name, _cache={}):
    """
    Compute section byte-size as:  next_valid_section_start - this_section_start
    Uses ALL 157 TOC entries as potential section starts.
    Falls back to 0 if offset unknown.
    """
    if toc_offset_field is None:
        return 0
    base_val = toc_u32(toc, toc_offset_field)
    if base_val == 0:
        return 0

    if 'all' not in _cache:
        _cache['all'] = _all_valid_toc_offsets(toc, raw_file)
    all_offsets = _cache['all']

    # Find the smallest TOC value > base_val
    for v in all_offsets:
        if v > base_val:
            return v - base_val

    return len(raw_file) - BASE - base_val


def build_header(toc, raw_file):
    hdr = bytearray(HEADER_SIZE)
    struct.pack_into('<I', hdr, 0, SANITY)
    struct.pack_into('<i', hdr, 4, VERSION)
    pos = 8

    fsz = len(raw_file)
    for name, toc_off, toc_sz_off, stride in SECTIONS:
        # --- offset ---
        if toc_off is None:
            file_off_in_new = 0
        else:
            toc_val = toc_u32(toc, toc_off)
            if toc_val == 0 or BASE + toc_val >= fsz:
                file_off_in_new = 0
            else:
                file_off_in_new = HEADER_SIZE + toc_val

        # --- size (in bytes) ---
        if isinstance(toc_sz_off, tuple):
            # Sum of multiple TOC size fields (e.g. combined pool: (304, 508))
            sz = sum(toc_u32(toc, x) for x in toc_sz_off)
        elif isinstance(toc_sz_off, int) and toc_sz_off > 1000:
            # Explicit literal size (hardcoded)
            sz = toc_sz_off
        elif toc_sz_off is not None:
            # Known size stored in TOC as a raw value (byte offset in TOC)
            sz = toc_u32(toc, toc_sz_off)
        elif toc_off is not None:
            sz = compute_section_size(toc, raw_file, toc_off, name)
            # Round down to nearest multiple of element stride (removes padding)
            if stride and stride > 1 and sz > 0:
                sz = (sz // stride) * stride
        else:
            sz = 0

        struct.pack_into('<i', hdr, pos,     file_off_in_new)
        struct.pack_into('<i', hdr, pos + 4, sz)
        pos += 8

    return hdr


# ─────────────────────────────────────────────────────────────────────────────
# 4.  Main
# ─────────────────────────────────────────────────────────────────────────────

def main():
    src = 'global-metadata.dat'
    dst = 'global-metadata-decrypted.dat'

    if not os.path.exists(src):
        sys.exit(f'[ERROR] {src} not found — run from the game data directory')

    print(f'[*] Reading {src} ...')
    with open(src, 'rb') as f:
        raw = f.read()
    print(f'    File size: {len(raw):,} bytes')

    print('[*] Decrypting TOC (XXTEA) ...')
    toc = _decrypt_toc(raw)
    print(f'    TOC size: {len(toc)} bytes  ({len(toc)//4} DWORDs)')

    # Quick validation (last DWORD of the 158-DWORD decrypted block = actual byte length)
    last_dword = struct.unpack_from('<I', toc, 628)[0]
    if not (625 <= last_dword <= 628):
        print(f'[!] Warning: last DWORD = {last_dword} (expected 625-628); decryption may be wrong')
    else:
        print(f'    Validation OK (last DWORD = {last_dword})')

    print('[*] Building standard IL2CPP GlobalMetadataHeader ...')
    header = build_header(toc, raw)
    print(f'    Header size: {len(header)} bytes')

    # Print section table
    print()
    print(f'  {"Section":<42} {"FileOff":>12} {"ByteSize":>12}')
    print('  ' + '-' * 70)
    pos = 8
    for name, toc_off, toc_sz, stride in SECTIONS:
        off = struct.unpack_from('<i', header, pos)[0]
        sz  = struct.unpack_from('<i', header, pos + 4)[0]
        status = ''
        if off == 0:
            status = '(unknown)'
        elif off + sz > HEADER_SIZE + len(raw) - BASE:
            status = '(OOB!)'
        print(f'  {name:<42} {off:>12,} {sz:>12,}  {status}')
        pos += 8

    # Body = raw[484:], made mutable for in-place XOR decoding
    body = bytearray(raw[BASE:])

    # ── XOR-decode obfuscated sections ────────────────────────────────────────
    # The game decodes these two sections in memory (sub_180810040):
    #   1. string table  (metadata string pool):  each byte[i] ^= (13 - i) & 0xFF
    #   2. stringLitData (string literal blob):   each byte[i] ^= (i + 95) & 0xFF
    print('[*] XOR-decoding string sections ...')

    def _xor_region(data, off, size, key_fn):
        # Build 256-byte repeating key, tile it to `size`, then XOR via big-int (fast C path)
        key256 = bytes([key_fn(i) & 0xFF for i in range(256)])
        full_key = (key256 * ((size // 256) + 1))[:size]
        seg_int = int.from_bytes(data[off:off + size], 'little')
        key_int = int.from_bytes(full_key, 'little')
        data[off:off + size] = (seg_int ^ key_int).to_bytes(size, 'little')

    str_off  = toc_u32(toc, 432)  # string pool body-offset
    str_sz   = toc_u32(toc, 304)  # 876,700 bytes
    _xor_region(body, str_off, str_sz, lambda i: (13 - i))
    print(f'    string pool   : {str_sz:,} bytes @ body+{str_off:,}')

    sld_off  = toc_u32(toc,   0)  # stringLiteralData body-offset
    sld_sz   = toc_u32(toc, 508)  # 3,757,784 bytes
    _xor_region(body, sld_off, sld_sz, lambda i: (i + 95))
    print(f'    stringLitData : {sld_sz:,} bytes @ body+{sld_off:,}')

    # Properties section: game native format is already 20 bytes {nameIndex(4), get(4), set(4), attrs(4), token(4)}
    # at TOC[468] with size TOC[88]=625660 (31283 entries). get/set are LOCAL method indices.
    # Header is already set correctly from build_header() via SECTIONS entry.
    prop_body_off = toc_u32(toc, 468)
    prop_sz       = toc_u32(toc, 88)
    prop_count    = prop_sz // 20
    print(f'[*] Properties: {prop_count:,} entries × 20 bytes = {prop_sz:,} bytes @ body+{prop_body_off:,}')

    print()
    print(f'[*] Writing {dst} ...')
    with open(dst, 'wb') as f:
        f.write(header)
        f.write(body)
    total = len(header) + len(body)
    print(f'    Written: {total:,} bytes')
    print()
    print('[+] Done!  Now run Il2CppDumper with:')
    print(f'    Il2CppDumper.exe  GameAssembly.dll  {dst}')
    print()
    print('NOTE: If Il2CppDumper reports wrong struct sizes, you may need to')
    print('  use a fork that supports 88-byte TypeDefinitions.')
    print('  Confirmed struct sizes in this binary:')
    print('    Il2CppTypeDefinition  = 88 bytes  (32505 types)')
    print('    Il2CppMethodDef       = 36 bytes  (192574 methods)')
    print('    Il2CppFieldDef        = 12 bytes')
    print('    Il2CppParameterDef    = 16 bytes')
    print('    Il2CppImageDef        = 40 bytes  (167 images)')


if __name__ == '__main__':
    main()
