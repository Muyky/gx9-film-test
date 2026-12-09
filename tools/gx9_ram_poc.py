#!/usr/bin/env python3
"""
DC-GX9 (MC282, firmware v1.5 / 0x0151) Guarded Volatile RAM-Only PoC Tool
ZERO FLASH WRITES. ZERO EEPROM WRITES. Battery pull / power-off restores 100% stock firmware.

Subcommands (progressive safety stages):
  --check        100% read-only: verify DC-GX9 v1.5 identity, hook fingerprints & 0xFF slack
  --stage-a      2-byte volatile RAM smoke test @ 0x04780000 (write 0x5a5a -> readback -> restore 0xffff)
  --stage-a-osd  Zero-code visual test: draw 128x16 gold bar into uncached OSD0 (0x19a2c800)
  --load         Stage C: upload gx9_ldr.bin @ 0x04780000, verify SHA-256, arm cold bootstrap @ 0x041b5ca0
  --status       Read-only: inspect live g_ldr runtime state struct from camera RAM
  --revert       Restore GX9_COLD_SITE (0x041b5ca0) to 0xf920f7ff if not yet triggered
"""
from __future__ import annotations

import argparse
import ctypes as C
import hashlib
import os
import struct
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NOVA_PROJ = ROOT / "nova" / "installer" / "project"
if str(NOVA_PROJ) not in sys.path:
    sys.path.insert(0, str(NOVA_PROJ))

ELF_PATH = ROOT / "poc" / "gx9_ldr.elf"
BIN_PATH = ROOT / "poc" / "gx9_ldr.bin"

# Verified DC-GX9 v1.5 addresses (sdk/gx9.h)
MODEL_STR_ADDR  = 0x03F1C020
VER_WORD_ADDR   = 0x03F60002
KEY_SITE        = 0x041B5C2C
KEY_SITE_ORIG   = 0xFA90F7FF
COLD_SITE       = 0x041B5CA0
COLD_SITE_ORIG  = 0xF920F7FF
HUD_SITE        = 0x047F9E0C
HUD_SITE_ORIG   = 0xF85BF044
LUT_SITE        = 0x0403F31E
LUT_SITE_ORIG   = 0xFB37F7FF
ISP_SITE        = 0x0403F042
ISP_SITE_ORIG   = 0xFA6BF001
GRAIN_SITE      = 0x041E0B84
GRAIN_SITE_ORIG = 0xFA07F7FF
GRAIN_BLD_SITE  = 0x0403B9FA
GRAIN_BLD_ORIG  = 0xF878F000
KEY_PUB_SITE    = 0x041B4EE4
KEY_PUB_ORIG    = 0xB085B530
PREFLIGHT_SITES = [
    ("GX9_KEY_SITE",      KEY_SITE,       KEY_SITE_ORIG),
    ("GX9_COLD_SITE",     COLD_SITE,      COLD_SITE_ORIG),
    ("GX9_HUD_SITE",      HUD_SITE,       HUD_SITE_ORIG),
    ("GX9_LUT_SITE",      LUT_SITE,       LUT_SITE_ORIG),
    ("GX9_ISP_SITE",      ISP_SITE,       ISP_SITE_ORIG),
    ("GX9_KEY_PUB",       KEY_PUB_SITE,   KEY_PUB_ORIG),
    ("GX9_GRAIN_SITE",    GRAIN_SITE,     GRAIN_SITE_ORIG),
    ("GX9_GRAIN_CHK0",    0x040FA398,     0xF9C8F002),
    ("GX9_GRAIN_CHK1",    0x040FAF2A,     0xFBFFF001),
    ("GX9_GRAIN_CHK2",    0x040FB114,     0xFB0AF001),
    ("GX9_GRAIN_CHK3",    0x040FB22A,     0xFA7FF001),
    ("GX9_GRAIN_CHK4",    0x040FB4DC,     0xF926F001),
    ("GX9_GRAIN_CHK5",    0x040FB602,     0xF893F001),
    ("GX9_GRAIN_BLD",     GRAIN_BLD_SITE, GRAIN_BLD_ORIG),
    ("GX9_GRAIN_BLUR0",   0x0403B696,     0xFB6BF000),
    ("GX9_GRAIN_BLUR1",   0x0403B7B2,     0xFADDF000),
    ("GX9_GRAIN_BLUR2",   0x0403B852,     0xFA8DF000),
    ("GX9_GRAIN_BLUR3_K", 0x0403B954,     0xFA0CF000),
    ("GX9_GRAIN_BLUR4",   0x0403B9D4,     0xF9CCF000),
]
NOVA_BASE       = 0x04780000
OSD0_UNCACHED   = 0x19A2C800
OSD_STRIDE      = 5120

# Service USB 0x9b/0x9c halfword protocol (same as gx80_policy_probe.py & GX9 verified)
ACK = bytes.fromhex("0800ff01000000000000000000000000")

# Ironclad volatile RAM write allowlist (NEVER flash, NEVER EEPROM, NEVER hot 100 Hz sites!)
ALLOW_WRITE_RANGES = [
    (NOVA_BASE,     NOVA_BASE + 0x10000),      # 64 KiB inside verified 608 KiB pure-0xFF slack
    (COLD_SITE,     COLD_SITE + 4),            # 4-byte 0-Hz cold one-shot bootstrap site
    (OSD0_UNCACHED, OSD0_UNCACHED + 0x20000),  # Top rows of uncached OSD0 for Stage A visual test
]


def _ensure_libusb_dll() -> str:
    import libusb  # type: ignore

    pkg_dir = Path(libusb.__file__).parent
    arch = "x86_64" if C.sizeof(C.c_void_p) == 8 else "x86"
    dll = pkg_dir / "_platform" / "windows" / arch / "libusb-1.0.dll"
    if not dll.exists():
        matches = list(pkg_dir.rglob("*libusb*.dll"))
        if not matches:
            raise SystemExit("libusb-1.0.dll not found")
        dll = matches[0]
    os.environ["PATH"] = str(dll.parent) + os.pathsep + os.environ.get("PATH", "")
    return str(dll)


def parse_elf32_symbols(path: Path) -> dict[str, int]:
    data = path.read_bytes()
    e_shoff = struct.unpack_from("<I", data, 32)[0]
    e_shentsize, e_shnum = struct.unpack_from("<HH", data, 46)
    syms: dict[str, int] = {}
    for i in range(e_shnum):
        sh = e_shoff + i * e_shentsize
        sh_type, _, _, sh_off, sh_size, sh_link, _, _, sh_entsize = struct.unpack_from(
            "<IIIIIIIII", data, sh + 4
        )
        if sh_type == 2:
            str_sh = e_shoff + sh_link * e_shentsize
            str_off = struct.unpack_from("<I", data, str_sh + 16)[0]
            for off in range(sh_off, sh_off + sh_size, sh_entsize):
                st_name, st_value, _, _ = struct.unpack_from("<IIIB", data, off)
                if st_name:
                    end = data.find(b"\x00", str_off + st_name)
                    name = data[str_off + st_name : end].decode("ascii", "ignore")
                    if name:
                        syms[name] = st_value
    return syms


def encode_thumb2_bl(site: int, target: int) -> int:
    dst = target & ~1
    off = dst - (site + 4)
    if not (-0x1000000 <= off < 0x1000000):
        raise ValueError(f"BL target 0x{dst:08x} out of +-16 MiB range from 0x{site:08x}")
    s  = (off >> 24) & 1
    i1 = (off >> 23) & 1
    i2 = (off >> 22) & 1
    j1 = (~(i1 ^ s)) & 1
    j2 = (~(i2 ^ s)) & 1
    h1 = 0xF000 | (s << 10) | ((off >> 12) & 0x3FF)
    h2 = 0xD000 | (j1 << 13) | (j2 << 11) | ((off >> 1) & 0x7FF)
    return h1 | (h2 << 16)


def check_write_allowed(addr: int) -> None:
    if addr & 1:
        raise RuntimeError(f"Refusing unaligned halfword write @ 0x{addr:08x}")
    for lo, hi in ALLOW_WRITE_RANGES:
        if lo <= addr and addr + 2 <= hi:
            return
    raise RuntimeError(f"SAFETY STOP: address 0x{addr:08x} is outside volatile RAM allowlist!")


class GX9ServiceUSB:
    def __init__(self, delay: float = 0.015) -> None:
        dll = _ensure_libusb_dll()
        import gx80_usb_probe as P  # type: ignore

        self.P = P
        self.delay = delay
        self.usb = P.LibUSB.__new__(P.LibUSB)
        self.usb.lib = C.CDLL(dll)
        self.usb.ctx = C.c_void_p()
        self.usb.handle = C.c_void_p()
        self.usb.devices = C.POINTER(C.c_void_p)()
        self.usb.claimed = False

    def __enter__(self) -> "GX9ServiceUSB":
        self.usb.open(self.P.VID, self.P.SERVICE_PID)
        return self

    def __exit__(self, *_exc) -> None:
        self.usb.close()

    def read_page(self, addr: int) -> bytes:
        assert (addr & 0x3FF) == 0
        reply = self.usb.exchange(self.P.read_packet(addr), 1, 1030, delay=max(self.delay, 0.015))
        return self.P.check_reply(reply)

    def read_bytes(self, addr: int, n: int) -> bytes:
        out = bytearray()
        cur = addr & ~0x3FF
        end = addr + n
        while cur < end:
            out += self.read_page(cur)
            cur += 1024
        off = addr & 0x3FF
        return bytes(out[off : off + n])

    def read_u32(self, addr: int) -> int:
        return struct.unpack("<I", self.read_bytes(addr, 4))[0]

    def _word_pkt(self, addr: int, value: int | None) -> bytes:
        p = bytearray(16)
        p[0] = 8
        p[2] = 0xFF
        p[3] = 0x9B if value is None else 0x9C
        p[4:8] = addr.to_bytes(4, "little")
        if value is not None:
            p[8:10] = (value & 0xFFFF).to_bytes(2, "little")
        p[14] = sum(p[1:14]) & 0xFF
        return bytes(p)

    def _exchange_word(self, addr: int, value: int | None) -> bytes:
        self.usb.prepare(0)
        self.usb.bulk(0x01, self._word_pkt(addr, value), 16)
        time.sleep(self.delay)
        self.usb.prepare(1)
        if self.usb.bulk(0x82, None, 1) != b"\x08":
            raise RuntimeError("Unexpected USB response class for 0x9b/0x9c")
        self.usb.prepare(1)
        return self.usb.bulk(0x82, None, 16)

    def read_word(self, addr: int) -> int:
        r = self._exchange_word(addr, None)
        if r[:4] != b"\x08\x00\xff\x36":
            raise RuntimeError(f"Unexpected 0x9b reply @ 0x{addr:08x}: {r.hex()}")
        return int.from_bytes(r[4:6], "little")

    def write_word_guarded(self, addr: int, value: int) -> None:
        check_write_allowed(addr)
        r = self._exchange_word(addr, value)
        if r != ACK:
            raise RuntimeError(f"0x9c write NOT acknowledged @ 0x{addr:08x}: {r.hex()}")


def verify_camera_v15(dev: GX9ServiceUSB, require_clean_slack: bool = True) -> None:
    model = dev.read_bytes(MODEL_STR_ADDR, 8).split(b"\x00", 1)[0].decode("ascii", "replace")
    ver = struct.unpack("<H", dev.read_bytes(VER_WORD_ADDR, 2))[0]
    slack = dev.read_bytes(NOVA_BASE, 4096)
    slack_ff = all(b == 0xFF for b in slack)

    print(f"  Model           : {model} (expect DC-GX9)")
    print(f"  Version word    : 0x{ver:04x} (expect 0x0151 = v1.5)")
    mismatches = []
    for name, addr, exp in PREFLIGHT_SITES:
        got = dev.read_u32(addr)
        ok = (got == exp)
        if not ok:
            mismatches.append((name, addr, got, exp))
        print(f"  {name:16s}: 0x{got:08x} (expect 0x{exp:08x}) {'OK' if ok else 'MISMATCH!'}")
    print(f"  NOVA_BASE 4K    : {'100% 0xFF (clean)' if slack_ff else 'NON-0xFF!'}")

    if model != "DC-GX9" or ver != 0x0151:
        raise SystemExit("STOP: Camera is not DC-GX9 v1.5 (0x0151). Nothing written.")
    if mismatches:
        names = ", ".join(m[0] for m in mismatches)
        raise SystemExit(f"STOP: Hook site opcode mismatch ({names}). Nothing written.")
    if require_clean_slack and not slack_ff:
        raise SystemExit("STOP: NOVA_BASE (0x04780000) is not pure 0xFF. Nothing written.")


def main() -> int:
    ap = argparse.ArgumentParser(description="DC-GX9 v1.5 Guarded Volatile RAM PoC (Zero Flash Writes)")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--check", action="store_true", help="Read-only preflight verification")
    g.add_argument("--stage-a", action="store_true", help="2-byte volatile RAM smoke test @ 0x04780000")
    g.add_argument("--stage-a-osd", action="store_true", help="Zero-code visual gold bar on uncached OSD0")
    g.add_argument("--load", action="store_true", help="Stage C: upload gx9_ldr.bin & arm cold bootstrap")
    g.add_argument("--status", action="store_true", help="Read-only: dump live g_ldr state from RAM")
    g.add_argument("--revert", action="store_true", help="Restore GX9_COLD_SITE (0x041b5ca0) to stock")
    ap.add_argument("--delay", type=float, default=0.002, help="USB exchange delay in seconds (default 0.002)")
    args = ap.parse_args()

    syms = parse_elf32_symbols(ELF_PATH)
    ldr_bin = BIN_PATH.read_bytes()
    cold_bl = encode_thumb2_bl(COLD_SITE, syms["gx9_cold_bootstrap"])

    with GX9ServiceUSB(delay=args.delay) as dev:
        if args.check:
            print("[CHECK] Verifying DC-GX9 v1.5 identity & fingerprints (100% read-only)...")
            verify_camera_v15(dev, require_clean_slack=False)
            print(f"  Payload       : {BIN_PATH.name} ({len(ldr_bin)} B, sha256={hashlib.sha256(ldr_bin).hexdigest()[:16]}...)")
            print(f"  Cold BL patch : 0x{COLD_SITE:08x} -> 0x{cold_bl:08x} (bl 0x{syms['gx9_cold_bootstrap'] & ~1:08x})")
            print("[OK] Preflight passed.")
            return 0

        if args.stage_a:
            print("[STAGE A] 2-byte volatile RAM smoke test @ 0x04780000...")
            verify_camera_v15(dev, require_clean_slack=True)
            before = dev.read_word(NOVA_BASE)
            assert before == 0xFFFF, f"Expected 0xFFFF, got 0x{before:04x}"
            dev.write_word_guarded(NOVA_BASE, 0x5A5A)
            rb_word = dev.read_word(NOVA_BASE)
            rb_blk = struct.unpack("<H", dev.read_bytes(NOVA_BASE, 2))[0]
            print(f"  Wrote 0x5A5A -> 0x9b readback=0x{rb_word:04x}, 0x5c readback=0x{rb_blk:04x}")
            dev.write_word_guarded(NOVA_BASE, 0xFFFF)
            restored = dev.read_word(NOVA_BASE)
            print(f"  Restored 0xFFFF -> readback=0x{restored:04x}")
            assert rb_word == 0x5A5A and rb_blk == 0x5A5A and restored == 0xFFFF
            print("[PASS] Stage A smoke test succeeded! Volatile RAM write/readback verified.")
            return 0

        if args.stage_a_osd:
            print("[STAGE A-OSD] Drawing 128x16 gold test bar into uncached OSD0 (0x19a2c800)...")
            verify_camera_v15(dev, require_clean_slack=False)
            gold_lo, gold_hi = 0x40FF, 0xE0B0  # 0xE0B040FF = NOVA_RGBA(224, 176, 64, 255)
            for y in range(28, 44):
                row_addr = OSD0_UNCACHED + y * OSD_STRIDE + 40 * 4
                for x in range(128):
                    dev.write_word_guarded(row_addr + x * 4, gold_lo)
                    dev.write_word_guarded(row_addr + x * 4 + 2, gold_hi)
            print("[PASS] Gold bar written to uncached OSD0! Check camera LCD (power off to clear).")
            return 0

        if args.load:
            print("[STAGE C] Guarded volatile RAM upload + one-shot cold bootstrap...")
            verify_camera_v15(dev, require_clean_slack=False)
            padded = ldr_bin + (b"\x00" if (len(ldr_bin) & 1) else b"")
            n_words = len(padded) // 2
            cur_ram = dev.read_bytes(NOVA_BASE, len(padded))
            diff_offsets = [
                i for i in range(0, len(padded), 2)
                if cur_ram[i : i + 2] != padded[i : i + 2]
            ]
            print(f"  Smart-diff upload: {len(diff_offsets)}/{n_words} halfwords to write (delay={args.delay}s) to 0x{NOVA_BASE:08x}...")
            t0 = time.monotonic()
            for idx, i in enumerate(diff_offsets, 1):
                val = int.from_bytes(padded[i : i + 2], "little")
                dev.write_word_guarded(NOVA_BASE + i, val)
                if idx % 512 == 0:
                    print(f"    ... {idx}/{len(diff_offsets)} halfwords ({time.monotonic() - t0:.1f}s)")
            print(f"  Upload done ({len(diff_offsets)} halfwords in {time.monotonic() - t0:.1f}s). Verifying SHA-256...")
            rb = dev.read_bytes(NOVA_BASE, len(padded))
            if hashlib.sha256(rb).digest() != hashlib.sha256(padded).digest():
                raise SystemExit("STOP: SHA-256 mismatch on RAM readback! Cold site NOT armed.")
            print(f"  SHA-256 verified OK ({hashlib.sha256(rb).hexdigest()[:16]}...).")
            print(f"  Arming 0-Hz cold bootstrap @ 0x{COLD_SITE:08x} -> 0x{cold_bl:08x}...")
            dev.write_word_guarded(COLD_SITE, cold_bl & 0xFFFF)
            dev.write_word_guarded(COLD_SITE + 2, (cold_bl >> 16) & 0xFFFF)
            rb_op = dev.read_u32(COLD_SITE)
            if rb_op != cold_bl:
                raise SystemExit(f"STOP: Cold site readback mismatch (0x{rb_op:08x})!")
            print("[READY] GX9LDR armed in volatile RAM!")
            print("  1. Press ANY button ONCE (e.g. LEFT) to trigger one-shot cold bootstrap.")
            print("  2. Hold MENU (~0.6s) to open NOVA HUD; use LEFT/RIGHT or dial to switch 3D LUTs.")
            print("  3. Power off or pull battery anytime to restore 100% stock DC-GX9 v1.5.")
            return 0

        if args.status:
            g_ldr_addr = syms["g_ldr"]
            vals = struct.unpack("<25I", dev.read_bytes(g_ldr_addr, 100))
            keys = [
                "magic", "scans", "heartbeat", "open", "key_hook_ok", "hud_hook_ok",
                "active_slot", "lut_count", "lut_pushes", "hud_presents", "last_hud_fb",
                "watchdog_trips", "card_events", "task_id", "running", "raw_keys",
                "lut_enabled", "cat_count", "active_cat", "sd_reads", "sd_busy",
                "tune_mode", "tune_param", "fav_count", "cfg_saves",
            ]
            print(f"[STATUS] Live g_ldr @ 0x{g_ldr_addr:08x}:")
            for k, v in zip(keys, vals):
                print(f"  {k:16s}: 0x{v:08x} ({v})")
            v4_off = 100 + 2 * 4 + 32 * 4  # after q_head, q_tail, q_keys[32]
            v4 = struct.unpack("<5I", dev.read_bytes(g_ldr_addr + v4_off, 20))
            for k, v in zip(("isp_hook_ok", "isp_hw_mode", "tone_preset", "cube_count", "key_mute_active"), v4):
                print(f"  {k:16s}: 0x{v:08x} ({v})")
            if "g_isp" in syms:
                isp_raw = dev.read_bytes(syms["g_isp"], 28)
                en, tp, shd, sat, wrm, tnt, pushes, wb_w, tn_w, ch_w = struct.unpack("<IIbbbbIIII", isp_raw)
                print(f"[STATUS] Live g_isp @ 0x{syms['g_isp']:08x}:")
                print(f"  enabled={en} tone_preset={tp} shd={shd} sat={sat} wrm={wrm} tnt={tnt}")
                print(f"  pushes={pushes} wb_writes={wb_w} tone_writes={tn_w} chroma_writes={ch_w}")
            return 0

        if args.revert:
            cur = dev.read_u32(COLD_SITE)
            print(f"[REVERT] GX9_COLD_SITE currently 0x{cur:08x}")
            if cur != COLD_SITE_ORIG:
                dev.write_word_guarded(COLD_SITE, COLD_SITE_ORIG & 0xFFFF)
                dev.write_word_guarded(COLD_SITE + 2, (COLD_SITE_ORIG >> 16) & 0xFFFF)
                print(f"  Restored -> 0x{dev.read_u32(COLD_SITE):08x}")
            else:
                print("  Already stock (0xf920f7ff).")
            return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
