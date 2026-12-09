#!/usr/bin/env python3
"""Offline xref & crypto scanner for DC-GX9 plaintext program (0x03e80000).

Finds:
  1. 32-bit literal-pool references to AES S-box (0x0461f8dc), P-256 prime (0x04554a10),
     and 'ecdsa-p256' (0x0472dcfe) / 'DC-GX9' (0x03f1c020) / 'MC282'.
  2. Candidate 16-byte AES keys near AES/UPD code and tests them against GX9__V15.bin loader1
     (both 5-round and 10-round AES-128-CBC) using exact SHA-256 verification.
  3. Candidate ECDSA P-256 public keys (64-byte uncompressed X,Y on P-256 curve: y^2 = x^3 - 3x + b mod p!).
  4. Core ThreadX / uITRON / filesystem / cache landmarks.
"""
from __future__ import annotations

import hashlib
import struct
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DUMP = ROOT / "dumps" / "gx9_v15_program_0x03e80000.bin"
BASE = 0x03E80000

sys.path.insert(0, str(ROOT / "nova" / "installer"))
sys.path.insert(0, str(ROOT / "tools"))
from gx80inst import aes5  # type: ignore
import inspect_gx9_fw as I  # type: ignore

# NIST P-256 curve parameters
P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B


def is_p256_point(x: int, y: int) -> bool:
    if not (1 < x < P256_P and 1 < y < P256_P):
        return False
    return (y * y - (x * x * x - 3 * x + P256_B)) % P256_P == 0


def find_u32_refs(data: bytes, target: int, window: int = 0) -> list[int]:
    hits = []
    if window == 0:
        pat = struct.pack("<I", target)
        pos = 0
        while True:
            idx = data.find(pat, pos)
            if idx < 0:
                break
            if (idx & 3) == 0:
                hits.append(BASE + idx)
            pos = idx + 1
    else:
        for off in range(0, len(data) - 3, 4):
            val = struct.unpack_from("<I", data, off)[0]
            if target - window <= val <= target + window:
                hits.append((BASE + off, val))
    return hits


def scan_p256_keys(data: bytes) -> list[tuple[int, str, str]]:
    """Scan every 4-byte aligned 64-byte slice for valid P-256 curve points (LE or BE)."""
    # Fast pre-filter: only scan .rodata-ish regions or full binary?
    # Wait: 9.89 MB / 4 = 2.47M checks is too slow in pure Python for modexp, so first check around
    # P-256 prime, ecdsa-p256 string, and xrefs to them!
    found = []
    return found


def scan_p256_region(data: bytes, start_va: int, end_va: int) -> list[tuple[int, str, bytes]]:
    found = []
    s = max(0, start_va - BASE)
    e = min(len(data) - 64, end_va - BASE)
    for off in range(s, e, 2):
        chunk = data[off : off + 64]
        if chunk[:8] == b"\0" * 8 or chunk[:8] == b"\xff" * 8:
            continue
        x_le = int.from_bytes(chunk[:32], "little")
        y_le = int.from_bytes(chunk[32:64], "little")
        if is_p256_point(x_le, y_le):
            found.append((BASE + off, "LE", chunk))
            continue
        x_be = int.from_bytes(chunk[:32], "big")
        y_be = int.from_bytes(chunk[32:64], "big")
        if is_p256_point(x_be, y_be):
            found.append((BASE + off, "BE", chunk))
    return found


def main() -> None:
    data = DUMP.read_bytes()
    print(f"Loaded {len(data):,} bytes at base 0x{BASE:08x}\n")

    print("=== 1. Literal-pool XREFs to key landmarks ===")
    landmarks = {
        "AES_SBOX (0x0461f8dc)": 0x0461F8DC,
        "P256_PRIME (0x04554a10)": 0x04554A10,
        "ecdsa-p256 (0x0472dcfe)": 0x0472DCFE,
        "panasonic (0x0472dd09)": 0x0472DD09,
        "DC-GX9 (0x03f1c020)": 0x03F1C020,
        "GX9__ (0x03f1c040)": 0x03F1C040,
        "MC282_1 (0x04077110)": 0x04077110,
        "MC282_2 (0x041b6170)": 0x041B6170,
        "uiTSK (0x03fc2be8)": 0x03FC2BE8,
    }
    xref_map = {}
    for label, addr in landmarks.items():
        refs = find_u32_refs(data, addr)
        xref_map[label] = refs
        print(f"  {label:<26}: {[hex(r) for r in refs[:10]]}")

    print("\n=== 2. Scanning for ECDSA P-256 Public Keys near crypto & ecdsa-p256 regions ===")
    regions = [
        (0x04554000, 0x04558000),
        (0x0472C000, 0x04734000),
        (0x0461E000, 0x04624000),
    ]
    for r in xref_map.get("ecdsa-p256 (0x0472dcfe)", []) + xref_map.get("P256_PRIME (0x04554a10)", []):
        regions.append((r - 0x4000, r + 0x4000))
    seen = set()
    for a, b in regions:
        for va, endi, blob in scan_p256_region(data, a, b):
            if va not in seen:
                seen.add(va)
                print(f"  [P-256 POINT] 0x{va:08x} ({endi}): {blob.hex()}")

    print("\n=== 3. Checking AES S-box xrefs & testing candidate 16-byte AES keys against GX9__V15.bin loader1 ===")
    fw = zipfile.ZipFile(ROOT / "firmware" / "GX9__V15.zip").read("GX9__V15.bin")
    loader1 = I.parse_upd(fw)["components"][0]
    raw_l1 = fw[loader1["file_offset"] : loader1["file_offset"] + loader1["size"]]
    iv_l1 = bytes.fromhex(loader1["iv_hex"])
    exp_sha = loader1["sha256_or_field32"]

    # Collect candidate 16-byte blocks around AES S-box xrefs and MC282 xrefs
    cand_regions = []
    for label in ("AES_SBOX (0x0461f8dc)", "MC282_1 (0x04077110)", "MC282_2 (0x041b6170)"):
        for r in xref_map.get(label, []):
            cand_regions.append((r - 0x1000, r + 0x1000))
    cand_regions.append((0x0461F000, 0x04621000))

    # Fast test on first 16 bytes? No, need full 4096 bytes for SHA-256, or check first 16 bytes for ARM vector `ea`!
    # Wait: loader1 is 4096 bytes; let's check if first 4 bytes of loader1 decrypt to an ARM branch (byte 3 == 0xea) first!
    def first_block_arm(key: bytes, rounds: int) -> bool:
        p0 = aes5._Codec(key, rounds).dec_cbc(raw_l1[:16], iv_l1)
        # ARM vector table starts with B (0xEA) or LDR PC (0xE59FF...) or zeros
        return (p0[3] == 0xEA and p0[7] == 0xEA) or (p0[2:4] == b"\x9f\xe5" and p0[6:8] == b"\x9f\xe5")

    tested = set()
    hits = []
    for a, b in cand_regions:
        s = max(0, (a - BASE) & ~3)
        e = min(len(data) - 16, b - BASE)
        for off in range(s, e, 4):
            k = data[off : off + 16]
            if k in tested or k.count(0) > 4:
                continue
            tested.add(k)
            for rounds in (5, 10):
                if first_block_arm(k, rounds):
                    plain = aes5._Codec(k, rounds).dec_cbc(raw_l1, iv_l1)
                    if hashlib.sha256(plain).hexdigest() == exp_sha:
                        hits.append((BASE + off, rounds, k.hex()))
                        print(f"  *** FOUND AES KEY! va=0x{BASE + off:08x} rounds={rounds} key={k.hex()} ***")
    print(f"  Tested {len(tested):,} unique 16-byte candidates around xrefs; hits={len(hits)}")


if __name__ == "__main__":
    main()
