#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import io, sys
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
import re, struct, base64

DLL = "GameAssembly.dll"

with open(DLL, 'rb') as f:
    b = f.read()

print(f"[*] File: {len(b):,} bytes")

# ── 1. global-metadata / decrypt strings ─────────────────────────────────────
print("\n=== 'global-metadata' / 'decrypt' / 'key' strings ===")
for pat in [b'global-metadata', b'GlobalMetadata', b'global_metadata',
            b'metadata.dat', b'il2cpp_custom_decrypt', b'BundleDecrypt',
            b'AES', b'aes_key', b'encryption_key', b'decryptKey']:
    pos = 0
    cnt = 0
    while True:
        idx = b.find(pat, pos)
        if idx == -1: break
        s = b[idx:idx+80]
        clean = ''.join(chr(c) if 32 <= c < 127 else '.' for c in s[:60])
        if cnt < 5:
            print(f"  '{pat.decode()}' @ 0x{idx:08X}: {clean}")
        cnt += 1
        pos = idx + 1
    if cnt > 5:
        print(f"  ... {cnt-5} more occurrences of '{pat.decode()}'")

# ── 2. Hex strings (potential AES keys in hexadecimal) ───────────────────────
print("\n=== 32-character hex strings (AES-128 keys as hex) ===")
hex32 = re.compile(rb'[0-9a-fA-F]{32}(?![0-9a-fA-F])')
found_hex = []
for m in hex32.finditer(b):
    s = m.group().decode()
    if len(set(s)) >= 8:  # entropy filter
        found_hex.append((m.start(), s))
print(f"  Found: {len(found_hex)}")
for off, s in found_hex[:20]:
    print(f"  0x{off:08X}: {s}")

# ── 3. Base64 strings of length 24–44 (AES-128/256 keys as base64) ────────────
print("\n=== Base64 strings (24–44 characters) ===")
b64_pat = re.compile(rb'(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,44}={0,2}(?![A-Za-z0-9+/=])')
found_b64 = []
for m in b64_pat.finditer(b):
    s = m.group().decode()
    if len(set(s)) >= 10:
        try:
            decoded = base64.b64decode(s + '==')
            if len(decoded) in (16, 24, 32):
                found_b64.append((m.start(), s, decoded.hex()))
        except Exception:
            pass
print(f"  Found with decoded length of 16/24/32 bytes: {len(found_b64)}")
for off, s, h in found_b64[:20]:
    print(f"  0x{off:08X}: \"{s}\" -> {h}")

# ── 4. UTF-16LE 'global-metadata' strings ────────────────────────────────────
print("\n=== UTF-16LE 'global-metadata' strings ===")
pat16 = 'global-metadata'.encode('utf-16-le')
pos = 0
cnt = 0
while True:
    idx = b.find(pat16, pos)
    if idx == -1: break
    # Extract the full string.
    end = idx
    while end + 1 < len(b) and (b[end] != 0 or b[end+1] != 0):
        end += 2
    try:
        s = b[idx:end].decode('utf-16-le', 'replace')
    except:
        s = '?'
    print(f"  UTF-16 @ 0x{idx:08X}: \"{s}\"")
    cnt += 1
    pos = idx + 1
if cnt == 0:
    print("  Not found")

# ── 5. Inspect the first 512 DLL bytes for hidden data ───────────────────────
print("\n=== First 512 DLL bytes (before the PE sections) ===")
for i in range(0, min(512, len(b)), 16):
    row = b[i:i+16]
    h = ' '.join(f'{x:02X}' for x in row)
    a = ''.join(chr(x) if 32 <= x < 127 else '.' for x in row)
    print(f"  {i:04X}: {h:<48}  {a}")
