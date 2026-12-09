#!/usr/bin/env python3
"""Trace callers of the AES routine around 0x0402bf6c and test referenced 16-byte keys
against GX9__V15.bin's known-plaintext `program` block 0 (pt0 = dump[0:16]).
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


def decode_thumb_bl(hw1: int, hw2: int, pc: int) -> int | None:
    if (hw1 & 0xF800) != 0xF000 or (hw2 & 0xD000) != 0xD000:
        return None
    s = (hw1 >> 10) & 1
    imm10 = hw1 & 0x3FF
    j1 = (hw2 >> 13) & 1
    j2 = (hw2 >> 11) & 1
    imm11 = hw2 & 0x7FF
    i1 = 1 - (j1 ^ s)
    i2 = 1 - (j2 ^ s)
    imm = (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm11 << 1)
    if s:
        imm -= 1 << 25
    return (pc + 4 + imm) & 0xFFFFFFFF


def find_bl_callers(data: bytes, lo: int, hi: int) -> list[tuple[int, int]]:
    hits = []
    n = len(data) - 3
    for off in range(0, n, 2):
        hw1, hw2 = struct.unpack_from("<HH", data, off)
        if (hw1 & 0xF800) == 0xF000 and (hw2 & 0xD000) == 0xD000:
            tgt = decode_thumb_bl(hw1, hw2, BASE + off)
            if tgt is not None and lo <= tgt <= hi:
                hits.append((BASE + off, tgt))
    return hits


def main() -> None:
    data = DUMP.read_bytes()
    fw = zipfile.ZipFile(ROOT / "firmware" / "GX9__V15.zip").read("GX9__V15.bin")
    pc = [c for c in I.parse_upd(fw)["components"] if c["name"] == "program"][0]
    ct0 = fw[pc["file_offset"] : pc["file_offset"] + 16]
    iv = bytes.fromhex(pc["iv_hex"])
    pt0 = data[:16]

    # 1. Find callers to AES functions around 0x0402b800..0x0402c800
    callers = find_bl_callers(data, 0x0402B800, 0x0402C800)
    print(f"Found {len(callers)} BL callers into 0x0402b800..0x0402c800:")
    by_tgt: dict[int, list[int]] = {}
    for c, t in callers:
        by_tgt.setdefault(t, []).append(c)
    for t, cs in sorted(by_tgt.items()):
        if len(cs) <= 20:
            print(f"  target 0x{t:08x} <- {[hex(x) for x in cs[:8]]}")

    # 2. Collect all 32-bit pointers in literal pools near those callers (within +-0x400)
    ptrs = set()
    for c, _ in callers:
        s = max(0, (c - 0x400 - BASE) & ~3)
        e = min(len(data) - 4, (c + 0x400 - BASE) & ~3)
        for off in range(s, e, 4):
            v = struct.unpack_from("<I", data, off)[0]
            if BASE <= v < BASE + len(data) - 16:
                ptrs.add(v)

    # Also add pointers near 0x04622c44 (ECDSA pubkey table) callers!
    ecdsa_refs = []
    pat = struct.pack("<I", 0x04622C44)
    pos = 0
    while True:
        idx = data.find(pat, pos)
        if idx < 0:
            break
        ecdsa_refs.append(BASE + idx)
        pos = idx + 1
    print(f"ECDSA pubkey struct (0x04622c44) refs: {[hex(x) for x in ecdsa_refs]}")

    print(f"Testing {len(ptrs)} pointer targets (+-64B) against program pt0 (rounds 5 & 10)...")
    tested = set()
    for p in sorted(ptrs):
        base_off = p - BASE
        for delta in range(-16, 65, 4):
            off = base_off + delta
            if off < 0 or off + 16 > len(data):
                continue
            k = data[off : off + 16]
            if k in tested or k.count(0) > 6:
                continue
            tested.add(k)
            for rounds in (5, 10):
                if aes5._Codec(k, rounds).dec_cbc(ct0, iv) == pt0:
                    print(f"*** JACKPOT! FOUND GX9 AES KEY! va=0x{BASE + off:08x} rounds={rounds} key={k.hex()} ***")
                    return
                # Also check byte-swapped 32-bit words just in case
                k_sw = b"".join(k[i : i + 4][::-1] for i in range(0, 16, 4))
                if aes5._Codec(k_sw, rounds).dec_cbc(ct0, iv) == pt0:
                    print(f"*** JACKPOT (word-swapped)! va=0x{BASE + off:08x} rounds={rounds} key={k_sw.hex()} ***")
                    return
    print(f"Tested {len(tested)} unique 16-byte candidates; no direct hit yet.")


if __name__ == "__main__":
    main()
