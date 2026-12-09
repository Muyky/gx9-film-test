#!/usr/bin/env python3
"""Phase 8 offline analysis on DC-GX9 v1.5 (program + postboot1 + postboot2):
Locate NOVA's shooting/safety state struct (ST_S / ST_S2 equivalent):
  - Xrefs to EEPROM/settings mirror Bank A (0x03ea0000) & Bank B (0x03ec0000)
  - Movie recording status (st_recording) & SD card presence (st_card_present)
  - Photo style index (st_photo_style) & live-view/UI app state (st_ui_app)
"""

import struct
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

ROOT = Path(r"d:\software\gxfilm")
DEC = ROOT / "firmware" / "decoded_v15"

PROG_BASE = 0x03E80000
PB1_BASE = 0x047F0000
PB2_BASE = 0x04C30000

prog = (ROOT / "dumps" / "gx9_v15_program_0x03e80000.bin").read_bytes()
pb1 = (DEC / "postboot1.bin").read_bytes()
pb2 = (DEC / "postboot2.bin").read_bytes()
md_t = Cs(CS_ARCH_ARM, CS_MODE_THUMB)


def find_u32(buf: bytes, base: int, val: int) -> list[int]:
    pat = struct.pack("<I", val)
    out, pos = [], 0
    while True:
        idx = buf.find(pat, pos)
        if idx < 0:
            break
        out.append(base + idx)
        pos = idx + 1
    return out


print("=== 1. Xrefs to GX9 Settings/EEPROM Mirror (0x03ea0000 / 0x03ec0000) ===")
for val, name in [(0x03EA0000, "EEPROM_BANK_A"), (0x03EC0000, "EEPROM_BANK_B"), (0x03EB5AA0, "PANA_A")]:
    for tag, buf, base in [("prog", prog, PROG_BASE), ("pb1", pb1, PB1_BASE), ("pb2", pb2, PB2_BASE)]:
        refs = find_u32(buf, base, val)
        if refs:
            print(f"  {name} (0x{val:08x}) in {tag}: {[hex(x) for x in refs[:10]]}")

print("\n=== 2. Search Movie Recording / Card Detect / LiveView / PhotoStyle strings in pb1 & pb2 ===")
for kw in [b"CARD_DETECT", b"SD_DETECT", b"MEDIA_STATUS", b"REC_STATUS", b"MOV_REC", b"MOVIE_REC", b"PHOTO_STYLE", b"FILM_MODE", b"LIVE_VIEW", b"PLAYBACK"]:
    hits = []
    for tag, buf, base in [("prog", prog, PROG_BASE), ("pb1", pb1, PB1_BASE), ("pb2", pb2, PB2_BASE)]:
        pos = 0
        while True:
            idx = buf.find(kw, pos)
            if idx < 0:
                break
            s0 = buf.rfind(b"\x00", max(0, idx - 20), idx) + 1
            s1 = buf.find(b"\x00", idx, idx + 56)
            if s1 > s0:
                txt = buf[s0:s1].decode("ascii", errors="ignore")
                if len(txt) >= 5 and all(32 <= ord(c) < 127 or c in "\r\n\t" for c in txt):
                    hits.append((tag, hex(base + s0), txt.strip()))
            pos = idx + len(kw)
            if len(hits) >= 6:
                break
    if hits:
        print(f"  '{kw.decode()}':")
        for h in hits[:5]:
            print(f"    {h}")

print("\n=== 3. Check 0x0403e9da (GX9_CHROMA_SAT_SCALER) literal pool to find working settings struct! ===")
# 0x0403e9da: ldr r1, [pc, #0x2c8] -> ((0x0403e9da + 4) & ~3) + 0x2c8 = 0x0403eca4? Wait: let's check exact pc+0x2c8!
lit_addr = ((0x0403E9DA + 4) & ~3) + 0x2C8
val = struct.unpack_from("<I", prog, lit_addr - PROG_BASE)[0]
print(f"  0x0403e9da lit @ 0x{lit_addr:08x} -> 0x{val:08x} (reads byte at +0x3b0 = user chroma sat factor!)")
# Also check references to that settings struct base!
for tag, buf, base in [("prog", prog, PROG_BASE), ("pb1", pb1, PB1_BASE), ("pb2", pb2, PB2_BASE)]:
    refs = find_u32(buf, base, val)
    if refs:
        print(f"  refs to 0x{val:08x} in {tag}: {len(refs)} -> {[hex(x) for x in refs[:10]]}")
