#!/usr/bin/env python3
"""Offline DC-GX9 v1.5 (GX9__V15.bin) component decoder.

Uses the 16-byte 5-round AES-128-CBC key at offset 0x8d0284 (0x04750284) of our own
local RAM dump `gx9_v15_program_0x03e80000.bin` (verifying its SHA-256 fingerprint
527bb069... without printing the key) and NOVA's pure-Python `aes5.cbc()` to decode
components of `GX9__V15.bin` and verify every plaintext SHA-256 against the UPD directory.
"""
from __future__ import annotations

import argparse
import hashlib
import struct
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "nova" / "installer"))
from gx80inst import aes5  # type: ignore

KEY_OFFSET = 0x8D0284
KEY_SHA256 = "527bb069f7940900d77f3878a71e9c8bc9a4ac39145a505a4b6fda83c331ac9b"
RTOS_NAMES = {
    "loader1", "loader2", "loader3", "program",
    "postboot1", "postboot2", "postboot3", "postboot4", "postboot5",
    "osdover", "osddata", "focus_selec", "eep_fix", "dtb", "zboot",
}


def parse_upd_directory(fw: bytes) -> list[dict]:
    assert fw[:4] == b"UPD\x00", "Not a Panasonic UPD container"
    count = struct.unpack_from("<I", fw, 0x2E8)[0]
    entries = []
    for i in range(count):
        at = 0x2EC + i * 0x5C
        name_raw, relative, size, dest, flags, sha_raw, iv, _ = struct.unpack_from(
            "<12s4I32s16s16s", fw, at
        )
        name = name_raw.split(b"\x00", 1)[0].decode("ascii", errors="replace")
        entries.append({
            "name": name,
            "offset": 512 + relative,
            "size": size,
            "dest": dest,
            "flags": flags,
            "sha256": sha_raw.hex(),
            "iv": iv,
        })
    return entries


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--all", action="store_true", help="Decode all 35 components (default: RTOS + DTB/zboot)")
    args = ap.parse_args()

    ram_path = ROOT / "dumps" / "gx9_v15_program_0x03e80000.bin"
    fw_path = ROOT / "firmware" / "GX9__V15.bin"
    fw_zip = ROOT / "firmware" / "GX9__V15.zip"
    out_dir = ROOT / "firmware" / "decoded_v15"
    out_dir.mkdir(parents=True, exist_ok=True)

    ram = ram_path.read_bytes()
    key = None
    key_off = -1
    for off in range(KEY_OFFSET - 0x2000, min(len(ram) - 16, KEY_OFFSET + 0x2000)):
        cand = ram[off : off + 16]
        if hashlib.sha256(cand).hexdigest() == KEY_SHA256:
            key = cand
            key_off = off
            break
    assert key is not None, "Key fingerprint not found near 0x8d0284"
    print(f"Located v1.5 key at program+0x{key_off:x} (0x{0x03e80000+key_off:08x}), SHA-256 verified.")
    assert aes5.selftest(), "aes5 selftest failed"

    if fw_path.exists():
        fw = fw_path.read_bytes()
    else:
        with zipfile.ZipFile(fw_zip, "r") as zf:
            fw = zf.read("GX9__V15.bin")
    entries = parse_upd_directory(fw)
    print(f"Parsed {len(entries)} UPD entries from {fw_path.name} (key fingerprint verified).")

    ok = 0
    skipped = 0
    for e in entries:
        name = e["name"]
        size = e["size"]
        if size == 0:
            continue
        if not args.all and name not in RTOS_NAMES:
            skipped += 1
            continue
        raw = fw[e["offset"] : e["offset"] + size]
        if e["flags"] == 3:
            # 5-round AES-128-CBC with component IV from UPD directory
            pt = aes5.cbc(raw, key, e["iv"], encrypt=False, rounds=5)
            if hashlib.sha256(pt).hexdigest() != e["sha256"]:
                pt = aes5.cbc(raw, key, b"\x00" * 16, encrypt=False, rounds=5)
        else:
            pt = raw
        got_sha = hashlib.sha256(pt).hexdigest()
        match = (got_sha == e["sha256"])
        if not match:
            raise RuntimeError(f"SHA-256 mismatch on {name}: got {got_sha}, expected {e['sha256']}")
        (out_dir / f"{name}.bin").write_bytes(pt)
        ok += 1
        print(f"  [OK] {name:<14s} {size:10,d} B  flags={e['flags']}  sha256={got_sha[:16]}...")

    print(f"\nDecoded & SHA-256 verified {ok} components -> {out_dir} (skipped {skipped} Linux/other components; pass --all for all 35).")


if __name__ == "__main__":
    main()
