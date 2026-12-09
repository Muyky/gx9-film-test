#!/usr/bin/env python3
"""Strictly READ-ONLY USB probe & dumper for Panasonic Lumix DC-GX9 (04DA:2370).

Contains ZERO write/patch/flash commands.
  - Default (no flags): enumerate USB interface, endpoints, and descriptors only.
  - --read ADDR: read a single 1 KiB aligned page (opcode 0x5c) and print hex/ASCII preview.
  - --dump ADDR SIZE OUT: read SIZE bytes (1 KiB aligned) starting at ADDR into OUT.
"""
from __future__ import annotations

import argparse
import ctypes as C
import hashlib
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NOVA_PROJ = ROOT / "nova" / "installer" / "project"
if str(NOVA_PROJ) not in sys.path:
    sys.path.insert(0, str(NOVA_PROJ))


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


DLL_PATH = _ensure_libusb_dll()

import gx80_usb_probe as P  # type: ignore


class WinLibUSB(P.LibUSB):
    def __init__(self) -> None:
        self.lib = C.CDLL(DLL_PATH)
        self.ctx = C.c_void_p()
        self.handle = C.c_void_p()
        self.devices = C.POINTER(C.c_void_p)()
        self.claimed = False


def read_page(usb: WinLibUSB, addr: int, delay: float = 0.01) -> bytes:
    reply = usb.exchange(P.read_packet(addr), 1, 1030, delay=delay)
    return P.check_reply(reply)


def hexdump(data: bytes, base: int, limit: int = 256) -> str:
    lines = []
    for off in range(0, min(len(data), limit), 16):
        chunk = data[off : off + 16]
        hexs = " ".join(f"{b:02x}" for b in chunk)
        asc = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        lines.append(f"0x{base + off:08x}: {hexs:<47}  |{asc}|")
    return "\n".join(lines)


def main() -> None:
    ap = argparse.ArgumentParser(description="Read-only DC-GX9 (04DA:2370) USB probe & RAM reader")
    ap.add_argument("--settings", action="store_true", help="Read stored-bank identity words (area 0x20, 0x3f80..0x3f8f)")
    ap.add_argument("--read", type=lambda s: int(s, 0), default=None, help="Read 1 KiB at aligned address (hex)")
    ap.add_argument("--dump", nargs=3, metavar=("ADDR", "SIZE", "OUT"), help="Dump SIZE bytes from ADDR to OUT (supports auto-resume)")
    ap.add_argument("--delay", type=float, default=0.02, help="Delay between USB request/reply in seconds (default 0.02)")
    args = ap.parse_args()

    usb = WinLibUSB()
    try:
        usb.open(P.VID, P.SERVICE_PID)
        print(f"manufacturer    : {usb.string(1)}")
        print(f"product         : {usb.string(2)}")
        print(f"serial          : {usb.string(3)}")
        print("Connected to 04DA:2370 (read-only session)")
        if args.settings:
            raw = bytearray()
            for idx in range(0x3F80, 0x3F90):
                raw += usb.exchange_word(idx, 0x20, delay=0.02).to_bytes(2, "little")
            print(f"settings hex    : {raw.hex(' ')}")
            print(f"settings ascii  : {raw.decode('ascii', 'replace').replace(chr(0), '.')}")
        if args.read is not None:
            page = read_page(usb, args.read, delay=0.05)
            print(f"Read 1024 bytes at 0x{args.read:08x} | sha256={hashlib.sha256(page).hexdigest()[:16]}...")
            print(hexdump(page, args.read, limit=256))
        elif args.dump is not None:
            addr = int(args.dump[0], 0)
            size = int(args.dump[1], 0)
            out_path = Path(args.dump[2])
            if (addr & 1023) or (size & 1023) or size <= 0:
                raise SystemExit("ADDR and SIZE must be 1024-byte aligned and SIZE > 0")
            out_path.parent.mkdir(parents=True, exist_ok=True)
            pages = size // 1024
            start_page = 0
            if out_path.exists() and out_path.stat().st_size < size and (out_path.stat().st_size & 1023) == 0:
                start_page = out_path.stat().st_size // 1024
                print(f"Resuming {out_path} from page {start_page}/{pages} (0x{addr + start_page * 1024:08x})")
            mode = "ab" if start_page > 0 else "wb"
            with out_path.open(mode) as fh:
                for i in range(start_page, pages):
                    cur = addr + i * 1024
                    for attempt in range(3):
                        try:
                            page = read_page(usb, cur, delay=args.delay)
                            break
                        except Exception:
                            if attempt == 2:
                                fh.flush()
                                raise
                            import time
                            time.sleep(0.08)
                    fh.write(page)
                    if (i + 1) % 128 == 0 or i + 1 == pages:
                        fh.flush()
                        pct = (i + 1) * 100.0 / pages
                        print(f"\rDumping 0x{cur:08x} ({i + 1}/{pages} pages, {pct:.1f}%)", end="", flush=True)
            print()
            data = out_path.read_bytes()
            print(f"Saved {len(data):,} bytes -> {out_path} (sha256={hashlib.sha256(data).hexdigest()})")
        elif not args.settings:
            print("Enumerate-only mode complete (zero commands sent to camera).")
    finally:
        usb.close()


if __name__ == "__main__":
    main()
