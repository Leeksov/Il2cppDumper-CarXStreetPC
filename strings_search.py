#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import io, sys
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
import re, struct, base64

DLL = "GameAssembly.dll"

with open(DLL, 'rb') as f:
    b = f.read()

print(f"[*] Файл: {len(b):,} байт")

# ── 1. Строки global-metadata / decrypt ─────────────────────────────────────
print("\n=== Строки 'global-metadata' / 'decrypt' / 'key' ===")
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
        print(f"  ... ещё {cnt-5} вхождений '{pat.decode()}'")

# ── 2. Hex-строки (потенциальные AES-ключи в виде hex) ──────────────────────
print("\n=== Hex-строки длиной 32 символа (AES-128 key as hex) ===")
hex32 = re.compile(rb'[0-9a-fA-F]{32}(?![0-9a-fA-F])')
found_hex = []
for m in hex32.finditer(b):
    s = m.group().decode()
    if len(set(s)) >= 8:  # энтропийный фильтр
        found_hex.append((m.start(), s))
print(f"  Найдено: {len(found_hex)}")
for off, s in found_hex[:20]:
    print(f"  0x{off:08X}: {s}")

# ── 3. Base64-строки длиной 24..44 (AES-128/256 key as base64) ──────────────
print("\n=== Base64-строки (24-44 символа) ===")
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
print(f"  Найдено с длиной 16/24/32 байт после декодирования: {len(found_b64)}")
for off, s, h in found_b64[:20]:
    print(f"  0x{off:08X}: \"{s}\" -> {h}")

# ── 4. UTF-16LE строки 'global-metadata' ────────────────────────────────────
print("\n=== UTF-16LE строки 'global-metadata' ===")
pat16 = 'global-metadata'.encode('utf-16-le')
pos = 0
cnt = 0
while True:
    idx = b.find(pat16, pos)
    if idx == -1: break
    # Извлечь всю строку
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
    print("  Не найдено")

# ── 5. Проверяем первые 512 байт DLL на предмет скрытых данных ──────────────
print("\n=== Первые 512 байт DLL (до PE-секций) ===")
for i in range(0, min(512, len(b)), 16):
    row = b[i:i+16]
    h = ' '.join(f'{x:02X}' for x in row)
    a = ''.join(chr(x) if 32 <= x < 127 else '.' for x in row)
    print(f"  {i:04X}: {h:<48}  {a}")
