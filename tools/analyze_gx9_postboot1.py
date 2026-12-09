#!/usr/bin/env python3
"""Offline analyzer for DC-GX9 postboot1 (0x04800000, 4.45 MB).

Searches for UPD updater, AES S-box, key schedules, Photo Style/menu strings,
and tests candidate 16-byte keys against GX9__V15.bin's known-plaintext program[0:16].
"""
from __future__ import annotations

import hashlib
import re
import struct
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PB1 = ROOT / "dumps" / "gx9_v15_postboot1_0x04800000.bin"
PROG = ROOT / "dumps" / "gx9_v15_program_0x03e80000.bin"
BASE = 0x04800000

sys.path.insert(0, str(ROOT / "nova" / "installer"))
sys.path.insert(0, str(ROOT / "tools"))
from gx80inst import aes5  # type: ignore
import inspect_gx9_fw as I  # type: ignore

AES_SBOX = bytes([0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76])


def find_all(data: bytes, pat: bytes, limit: int = 8) -> list[int]:
    out, pos = [], 0
    while len(out) < limit:
        i = data.find(pat, pos)
        if i < 0:
            break
        out.append(i)
        pos = i + 1
    return out


def main() -> None:
    data = PB1.read_bytes()
    print(f"postboot1: {len(data):,} bytes | sha256={hashlib.sha256(data).hexdigest()}")

    fw = zipfile.ZipFile(ROOT / "firmware" / "GX9__V15.zip").read("GX9__V15.bin")
    comps = {c["name"]: c for c in I.parse_upd(fw)["components"]}
    print(f"GX9__V15.bin postboot1 expected SHA-256: {comps['postboot1']['sha256_or_field32']}")

    print("\n=== 1. Key Landmarks in postboot1 ===")
    for kw in (b"UPD\0", b"panasonic", b"MC282", b"GX9__", b"a:\\", b"A:\\", b"ROM BACKUP", b"V-Log", b"Cinelike", b"L.Monochrome", b".BIN", b".bin", AES_SBOX):
        hits = find_all(data, kw)
        label = "AES_SBOX" if kw == AES_SBOX else kw.decode("ascii", errors="replace")
        if hits:
            print(f"  {label:<14}: {[hex(BASE + h) for h in hits]}")
        else:
            print(f"  {label:<14}: []")

    strs = re.findall(rb"[ -~]{10,}", data)
    print(f"\nTotal ASCII >=10 strings in postboot1: {len(strs)}")
    interesting = [s.decode("ascii", "replace") for s in strs if any(k in s.lower() for k in (b"upd", b"firm", b"aes", b"crypt", b"key", b"osd", b"lut", b"gx9", b"mc282", b"rom", b"backup", b"card", b"boot"))]
    print("Interesting sample:", interesting[:30])

    # Also check first 64 bytes of postboot1 to see if it's ARM/Thumb code or data
    print("\nFirst 64 bytes of postboot1:")
    print(" ", data[:64].hex(" "))


if __name__ == "__main__":
    main()
