#!/usr/bin/env python3
"""Offline analyzer for the dumped GX9 plaintext program (0x03e80000, 9.89 MB).

Searches for firmware identity, version strings, UPD updater routines, Photo Style / LUT strings,
AES S-box / crypto tables, and compares against GX9__V15.bin metadata.
"""
from __future__ import annotations

import hashlib
import re
import struct
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DUMP = ROOT / "dumps" / "gx9_v15_program_0x03e80000.bin"
BASE = 0x03E80000

AES_SBOX_PREFIX = bytes([0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76])
P256_P_LE = bytes.fromhex("ffffffffffffffffffffffff00000000000000000000000001000000ffffffff")
P256_P_BE = bytes.fromhex("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff")


def find_all(data: bytes, needle: bytes, limit: int = 10) -> list[int]:
    out = []
    pos = 0
    while len(out) < limit:
        idx = data.find(needle, pos)
        if idx < 0:
            break
        out.append(idx)
        pos = idx + 1
    return out


def main() -> None:
    data = DUMP.read_bytes()
    print(f"Dump: {DUMP.name} | size={len(data):,} | sha256={hashlib.sha256(data).hexdigest()}")

    # Check if raw dump matches GX9__V15.bin program sha256 directly
    fw_zip = ROOT / "firmware" / "GX9__V15.zip"
    if fw_zip.exists():
        import sys
        sys.path.insert(0, str(ROOT / "tools"))
        import inspect_gx9_fw as I
        fw = zipfile.ZipFile(fw_zip).read("GX9__V15.bin")
        prog_comp = [c for c in I.parse_upd(fw)["components"] if c["name"] == "program"][0]
        print(f"GX9__V15.bin program expected SHA-256: {prog_comp['sha256_or_field32']}")
        print(f"Exact match (note: RAM has live .data writes): {hashlib.sha256(data).hexdigest() == prog_comp['sha256_or_field32']}")

    print("\n=== Key String Landmarks ===")
    keywords = [
        b"MC282",
        b"DC-GX9",
        b"GX9__",
        b"panasonic",
        b"UPD\0",
        b"ROM BACKUP",
        b"V-Log",
        b"Cinelike",
        b"L.Monochrome",
        b"GX9__V",
        b"Ver.",
        b"postboot1",
        b"ThreadX",
        b"uiTSK",
    ]
    for kw in keywords:
        hits = find_all(data, kw, limit=5)
        if hits:
            previews = []
            for h in hits[:3]:
                snip = data[max(0, h - 8) : min(len(data), h + 32)]
                txt = "".join(chr(b) if 32 <= b <= 126 else "." for b in snip)
                previews.append(f"0x{BASE + h:08x} ({txt!r})")
            print(f"  {kw.decode('ascii', errors='replace'):<14}: {len(hits)}+ hits -> {', '.join(previews)}")
        else:
            print(f"  {kw.decode('ascii', errors='replace'):<14}: 0 hits")

    print("\n=== Crypto Landmarks ===")
    for name, pat in [("AES S-box", AES_SBOX_PREFIX), ("P-256 prime LE", P256_P_LE), ("P-256 prime BE", P256_P_BE)]:
        hits = find_all(data, pat, limit=5)
        print(f"  {name:<16}: {[hex(BASE + h) for h in hits]}")

    # Look for version-like strings near MC282
    print("\n=== Context around MC282 ===")
    for h in find_all(data, b"MC282", limit=5):
        snip = data[max(0, h - 32) : min(len(data), h + 64)]
        txt = "".join(chr(b) if 32 <= b <= 126 else "." for b in snip)
        print(f"  0x{BASE + h:08x}: {txt}")


if __name__ == "__main__":
    main()
