"""
print_toc.py
============
Diagnostic tool: decrypts the TOC from global-metadata.dat and prints all entries
with confirmed section labels. Useful for diagnosing problems after game updates.

Usage:
    python print_toc.py [global-metadata.dat]

Output:
    - Full TOC table with confirmed section names
    - Summary of all section offsets and sizes
    - Validation of known values
"""

import struct
import sys
import os

# ─────────────────────────────────────────────────────────────────────────────
# XXTEA Decryption (same as convert_metadata.py)
# ─────────────────────────────────────────────────────────────────────────────
MASK = 0xFFFFFFFF
BASE = 484  # all TOC offsets are relative to file_base + 484


def decrypt_toc(raw_file):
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
    dec[0], dec[627] = dec[627], dec[0]
    dec[9] ^= 0x27
    dec[5] ^= 0x59
    return dec


# ─────────────────────────────────────────────────────────────────────────────
# CONFIRMED TOC MAPPINGS (from IDA accessor analysis + token verification)
# Format: byte_offset_in_toc -> (role, section_name, stride, note)
#
#   role = 'OFFSET' : this TOC entry stores the section's start offset (from BASE)
#          'SIZE'   : this TOC entry stores the section's byte size
#          'BOTH'   : offset confirmed, size is explicit (hardcoded)
# ─────────────────────────────────────────────────────────────────────────────
CONFIRMED = {
    # ── String data ──────────────────────────────────────────────────────────
      0: ('OFFSET', 'stringLiteralData',          1,   'XOR key=(i+95);  Region B base'),
     40: ('SIZE',   'stringLiteral (count×8)',     8,   'TOC[40] = size of Il2CppStringLiteral table'),
    304: ('SIZE',   'stringLiteralData',           1,   'TOC[304] = 876700 bytes (Region A size)'),
    432: ('OFFSET', 'string / stringLiteralData',  1,   'XOR key=(13-i);  both Regions start here'),
    508: ('SIZE',   'string (combined)',            1,   'TOC[508] = 3757784 bytes = Region A+B'),
    524: ('OFFSET', 'stringLiteral table',         8,   '28292 × 8 = 226336 bytes'),

    # ── Methods & Parameters ─────────────────────────────────────────────────
    144: ('OFFSET', 'methods',                    36,   '192574 × 36 = 6932664 bytes'),
    360: ('OFFSET', 'parameters',                 12,   '218487 × 12 bytes'),
    320: ('SIZE',   'parameters',                 12,   'TOC[320] = parameters byte size'),
    536: ('SIZE',   'methods',                    36,   'TOC[536] = methods byte size'),

    # ── Fields & Properties & Events ─────────────────────────────────────────
    308: ('OFFSET', 'fields',                     12,   '128898 × 12 = 1546776 bytes; size = TOC[20]-TOC[308]'),
     20: ('OFFSET', 'genericParameters',          16,   'ALSO used as upper-bound for fields size'),
    468: ('OFFSET', 'properties',                 20,   '31283 × 20 = 625660 bytes; IDA: sub_18080F9A0'),
     88: ('SIZE',   'properties',                 20,   'TOC[88] = 625660 bytes'),
    492: ('OFFSET', 'events',                     24,   '2796 × 24 = 67104 bytes; tokens 0x14000001+'),

    # ── Type Definitions & Images ─────────────────────────────────────────────
    156: ('OFFSET', 'typeDefinitions',            88,   '32505 × 88 = 2860440 bytes'),
    384: ('SIZE',   'typeDefinitions',            88,   'TOC[384] = 2860440 bytes'),
     96: ('OFFSET', 'images',                     40,   '167 × 40 = 6680 bytes'),
    396: ('SIZE',   'images',                     40,   'TOC[396] = 6680 bytes'),
    596: ('OFFSET', 'assemblies',                 64,   '167 × 64 = 10688 bytes'),

    # ── Generics ─────────────────────────────────────────────────────────────
     68: ('OFFSET', 'genericContainers',          16,   '5300 × 16 = 84800 bytes; size = TOC[460]-TOC[68]'),
    168: ('OFFSET', 'genericParameterConstraints', 4,   '3596 × 4 = 14384 bytes; IDA: sub_18080EBA0'),

    # ── Vtable / Interfaces / Nested ─────────────────────────────────────────
     28: ('OFFSET', 'vtableMethods',               8,   '8 bytes per entry'),
    248: ('OFFSET', 'interfaceOffsets',            12,   '7507 × 12 = 90084 bytes; IDA: sub_18080E810'),
    460: ('OFFSET', 'nestedTypes',                 4,   '10745 × 4 = 42980 bytes; IDA: sub_18080F510/F550'),
    484: ('OFFSET', 'interfaces',                  4,   '15388 × 4 = 61552 bytes; IDA: sub_18080ECC0'),

    # ── Misc ─────────────────────────────────────────────────────────────────
     76: ('OFFSET', 'exportedTypeDefinitions',     4,   '4 bytes per index'),
}


def toc_val(toc, byte_offset):
    if byte_offset + 4 > len(toc):
        return 0
    return struct.unpack_from('<I', toc, byte_offset)[0]


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else 'global-metadata.dat'
    if not os.path.exists(path):
        sys.exit(f'[ERROR] File not found: {path}')

    print(f'[*] Reading {path} ...')
    with open(path, 'rb') as f:
        raw = f.read()
    print(f'    File size: {len(raw):,} bytes')

    print('[*] Decrypting TOC (XXTEA) ...')
    toc = decrypt_toc(raw)

    # Validate
    last_dword = toc_val(toc, 628)
    if 625 <= last_dword <= 628:
        print(f'    Validation OK (last DWORD = {last_dword})')
    else:
        print(f'    [!] WARNING: last DWORD = {last_dword} (expected 625-628)')
        print('        XXTEA key or post-processing may have changed!')

    print()
    print('=' * 90)
    print(f'  {"ByteOff":>7}  {"TOC Value":>12}  {"FileOffset":>12}  {"Valid":>5}  Role/Section')
    print('=' * 90)

    fsz = len(raw)
    for i in range(157):
        boff = i * 4
        val = toc_val(toc, boff)
        foff = val + BASE
        valid = 'OK' if 0 < val and foff < fsz else '---'

        confirmed = CONFIRMED.get(boff)
        if confirmed:
            role, section, stride, note = confirmed
            label = f'[{role}] {section}  (stride={stride}B)  <- {note}'
            print(f'  [{boff:3d}]     {val:12,}  {foff:12,}  {valid:>5}  {label}')
        elif valid == 'OK':
            # Unconfirmed but valid entry — print with ? marker
            print(f'  [{boff:3d}]     {val:12,}  {foff:12,}  {valid:>5}  [?] unconfirmed')
        # Skip invalid/zero entries unless you want full listing

    print('=' * 90)
    print()

    # ── Summary: confirmed section offsets & computed sizes ──────────────────
    print('CONFIRMED SECTIONS SUMMARY:')
    print(f'  {"Section":<40}  {"FileOffset":>12}  {"ByteSize":>12}  {"Count":>8}')
    print('  ' + '-' * 80)

    confirmed_offsets = {
        name: (toc_val(toc, boff) + BASE, stride)
        for boff, (role, name, stride, _) in CONFIRMED.items()
        if role in ('OFFSET', 'BOTH') and toc_val(toc, boff) > 0
    }
    confirmed_sizes = {
        name: toc_val(toc, boff)
        for boff, (role, name, stride, _) in CONFIRMED.items()
        if role == 'SIZE'
    }

    # Compute size of fields from TOC[20] - TOC[308]
    fields_size = toc_val(toc, 20) - toc_val(toc, 308)

    for section, (foff, stride) in sorted(confirmed_offsets.items(), key=lambda x: x[1][0]):
        sz = confirmed_sizes.get(section, None)
        if sz is None and section == 'fields':
            sz = fields_size
        count_str = f'{sz // stride:,}' if sz and stride > 1 else '?'
        sz_str = f'{sz:,}' if sz else '(auto)'
        print(f'  {section:<40}  {foff:>12,}  {sz_str:>12}  {count_str:>8}')

    print()

    # ── Quick check: first event tokens ─────────────────────────────────────
    events_boff = 492
    events_val = toc_val(toc, events_boff)
    if events_val > 0:
        events_file_off = events_val + BASE
        print(f'Events token check (first 3 entries @ file+{events_file_off}):')
        for i in range(3):
            off = events_file_off + i * 24
            if off + 24 <= fsz:
                name_idx, type_idx, add, remove, raise_, token = struct.unpack_from('<IiiiII', raw, off)
                print(f'  [{i}] nameIdx={name_idx}, typeIdx={type_idx}, add={add}, token={token:#010x}')
                if (token >> 24) != 0x14:
                    print(f'       [!] WARNING: expected token prefix 0x14, got {token >> 24:#04x}')

    print()
    print('[+] Done. If TOC values differ from README — update SECTIONS in convert_metadata.py.')


if __name__ == '__main__':
    main()
