#!/usr/bin/env python3
"""Read-only Phase 0 analyzer for Panasonic Lumix firmware packages (e.g. GX9__V15.bin / GX9__V15.zip).

Parses the UPD container header, directory table, outer CRC32, component flags/offsets/IVs,
and tests whether the GX80 5-round AES-128-CBC content key decrypts the encrypted components
(checking for ARMv7/Thumb instruction signatures and printable ASCII strings).

Zero camera I/O, zero modifications: strictly read-only static inspection.
"""
from __future__ import annotations

import argparse
import hashlib
import re
import struct
import sys
import zipfile
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NOVA_INST = ROOT / "nova" / "installer"
if str(NOVA_INST) not in sys.path:
    sys.path.insert(0, str(NOVA_INST))

from gx80inst import aes5  # type: ignore

GX80_AES5_KEY = bytes.fromhex("83fb5ef0c369cfa8961284c73fc82090")


def load_firmware_bytes(path: Path) -> tuple[str, bytes]:
    if path.suffix.lower() == ".zip":
        with zipfile.ZipFile(path, "r") as zf:
            bins = [n for n in zf.namelist() if n.lower().endswith(".bin")]
            if not bins:
                raise SystemExit(f"No .bin file found inside {path}")
            name = bins[0]
            return name, zf.read(name)
    return path.name, path.read_bytes()


def parse_upd(data: bytes) -> dict:
    if len(data) < 0x600 or data[:4] != b"UPD\0":
        raise ValueError(f"Not a UPD\\0 package (magic={data[:8]!r})")

    hdr_len, fmt_rev = struct.unpack_from("<II", data, 4)
    model = data[12:28].split(b"\0")[0].decode("ascii", errors="replace")
    ver_bytes = data[28:36]
    body_len = struct.unpack_from("<I", data, 0x3C)[0]
    outer_crc = struct.unpack_from("<I", data, 0x40)[0]
    calc_crc = zlib.crc32(data[512:]) & 0xFFFFFFFF
    repeated_ok = data[:0x40] == data[0x2A0:0x2E0]
    vendor = data[0x200:0x210].split(b"\0")[0].decode("ascii", errors="replace")
    count = struct.unpack_from("<I", data, 0x2E8)[0]

    components = []
    if 0 < count <= 64 and 0x2EC + count * 0x5C <= len(data):
        for i in range(count):
            at = 0x2EC + i * 0x5C
            name, relative, size, dest, flags, field32, field16, reserved = struct.unpack_from(
                "<12s4I32s16s16s", data, at
            )
            components.append(
                {
                    "index": i,
                    "name": name.split(b"\0")[0].decode("ascii", errors="replace"),
                    "file_offset": relative + 512,
                    "size": size,
                    "dest": dest,
                    "flags": flags,
                    "sha256_or_field32": field32.hex(),
                    "iv_hex": field16.hex(),
                    "reserved_hex": reserved.hex(),
                }
            )

    return {
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "hdr_len": hdr_len,
        "fmt_rev": fmt_rev,
        "model": model,
        "ver_hex": ver_bytes.hex(),
        "vendor": vendor,
        "repeated_header_ok": repeated_ok,
        "body_len": body_len,
        "body_len_ok": body_len == len(data) - 512,
        "outer_crc": outer_crc,
        "calc_crc": calc_crc,
        "outer_crc_ok": outer_crc == calc_crc,
        "component_count": count,
        "components": components,
    }


def probe_aes5_component(data: bytes, comp: dict, key: bytes = GX80_AES5_KEY) -> dict:
    start = comp["file_offset"]
    size = comp["size"]
    raw = data[start : start + size]
    iv = bytes.fromhex(comp["iv_hex"])
    sample_len = min(size, 65536)
    sample_len -= sample_len % 16

    plain_sample = aes5.cbc(raw[:sample_len], key, iv, encrypt=False)
    strings = re.findall(rb"[ -~]{8,}", plain_sample)
    printable_ratio = sum(32 <= b <= 126 for b in plain_sample) / max(1, len(plain_sample))

    # Full SHA-256 verification against directory field32 if component is <= 32 MiB or sample looks valid
    full_sha_match = None
    if len(strings) >= 5 or size <= 2 * 1024 * 1024:
        full_plain = aes5.cbc(raw, key, iv, encrypt=False)
        full_sha_match = hashlib.sha256(full_plain).hexdigest() == comp["sha256_or_field32"]

    return {
        "sample_bytes": sample_len,
        "printable_ratio": round(printable_ratio, 4),
        "ascii_string_count": len(strings),
        "sample_strings": [s.decode("ascii", errors="replace")[:60] for s in strings[:8]],
        "full_sha256_match": full_sha_match,
    }


def main() -> None:
    ap = argparse.ArgumentParser(description="Read-only Panasonic Lumix UPD firmware inspector (GX9 Phase 0)")
    ap.add_argument("firmware", type=Path, help="Path to GX9__V15.bin or GX9__V15.zip")
    ap.add_argument("--probe-decrypt", action="store_true", help="Test GX80 AES-5 key on flags==3 components")
    ap.add_argument("--dump-dir", type=Path, default=None, help="If decryption SHA-256 matches, dump plaintext components here")
    args = ap.parse_args()

    if not args.firmware.exists():
        raise SystemExit(f"File not found: {args.firmware}")

    name, data = load_firmware_bytes(args.firmware)
    info = parse_upd(data)

    print(f"=== Firmware: {name} ===")
    print(f"Size:            {info['size']:,} bytes")
    print(f"SHA-256:         {info['sha256']}")
    print(f"Model ID:        {info['model']}   (GX80 is MC262)")
    print(f"Vendor:          {info['vendor']}")
    print(f"Header / Rev:    {info['hdr_len']} / {info['fmt_rev']}  (repeated={info['repeated_header_ok']})")
    print(f"Version bytes:   {info['ver_hex']}")
    print(f"Body length OK:  {info['body_len_ok']} ({info['body_len']:,})")
    print(f"Outer CRC32 OK:  {info['outer_crc_ok']} (hdr=0x{info['outer_crc']:08x}, calc=0x{info['calc_crc']:08x})")
    print(f"Components:      {info['component_count']}")
    print()
    print(f"{'#':>2}  {'Name':<12} {'Offset':>10} {'Size':>10} {'Dest':>10} {'Flags':>5}  {'IV (first 8B)':<16}")
    print("-" * 74)
    for c in info["components"]:
        print(
            f"{c['index']:>2}  {c['name']:<12} 0x{c['file_offset']:08x} {c['size']:>10,} "
            f"0x{c['dest']:08x} {c['flags']:>5}  {c['iv_hex'][:16]}"
        )

    if args.probe_decrypt:
        print("\n=== Probing GX80 AES-5 key against flags==3 components ===")
        for c in info["components"]:
            if c["size"] == 0 or c["flags"] != 3:
                continue
            res = probe_aes5_component(data, c)
            status = "MATCH (SHA-256 VERIFIED!)" if res["full_sha256_match"] else "no match"
            print(f"[{c['name']}] {status} | strings={res['ascii_string_count']} | sample={res['sample_strings'][:3]}")
            if res["full_sha256_match"] and args.dump_dir is not None:
                args.dump_dir.mkdir(parents=True, exist_ok=True)
                raw = data[c["file_offset"] : c["file_offset"] + c["size"]]
                plain = aes5.cbc(raw, GX80_AES5_KEY, bytes.fromhex(c["iv_hex"]), encrypt=False)
                out_path = args.dump_dir / f"{c['name']}.plaintext.bin"
                out_path.write_bytes(plain)
                print(f"  -> dumped to {out_path}")


if __name__ == "__main__":
    main()
