#!/usr/bin/env python3
"""Export NOVA LUT packs (NOVALUTS.BIN / NOVA-*.zip) or single .GX3 files to standard .cube 3D LUTs.

Standard .cube 3D LUTs work across Lightroom, Capture One, Photoshop, DaVinci Resolve, Premiere,
Final Cut Pro, CapCut, and modern Lumix Real-Time LUT cameras (S9 / S5II / G9II / GH7).

Uses NOVA's exact runtime hardware LUT evaluation model (cube2gx3.apply_table_rgb: BT.601 full-range
YCbCr 9x9x9 trilinear interpolation with v6_to_code node mapping).
"""
from __future__ import annotations

import argparse
import re
import struct
import sys
import urllib.request
import zipfile
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
NOVA_TOOLS = ROOT / "nova" / "developer" / "tools"
if str(NOVA_TOOLS) not in sys.path:
    sys.path.insert(0, str(NOVA_TOOLS))

import cube2gx3 as C  # type: ignore

LUT_GROUPS = [
    "01_NOVA",
    "02_Exposure_aids",
    "03_Negative_colour",
    "04_Negative_new",
    "05_Negative_old",
    "06_Colour_slide",
    "07_Print_film",
    "08_Instant",
    "09_Fuji_X-Trans",
    "10_Black_and_white",
    "11_NOVA_recipes",
    "12_My_LUTs",
]

DEFAULT_RELEASE_URL = "https://github.com/frxncyyy/nova/releases/download/v1.0.0/NOVA-1.0.0.zip"


def sanitize_filename(name: str) -> str:
    cleaned = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", name.strip())
    cleaned = re.sub(r"\s+", " ", cleaned).strip(" .")
    return cleaned or "unnamed"


def make_rgb_grid(size: int) -> np.ndarray:
    """Return standard .cube RGB lattice in 8-bit scale (size^3, 3), R changing fastest."""
    axis = np.linspace(0.0, 255.0, size, dtype=np.float64)
    # .cube order: for b in axis: for g in axis: for r in axis
    B, G, R = np.meshgrid(axis, axis, axis, indexing="ij")
    return np.stack([R, G, B], axis=-1).reshape(-1, 3)


def table_to_cube_text(table_9x9x9x3: np.ndarray, title: str, size: int, grid_rgb8: np.ndarray) -> str:
    out_rgb8 = C.apply_table_rgb(table_9x9x9x3, grid_rgb8)
    out01 = np.clip(out_rgb8 / 255.0, 0.0, 1.0)
    lines = [
        f'TITLE "{title}"',
        "# Exported from NOVA 9x9x9 YCbCr 3D LUT -> standard Rec.709/sRGB .cube",
        f"LUT_3D_SIZE {size}",
        "DOMAIN_MIN 0.0 0.0 0.0",
        "DOMAIN_MAX 1.0 1.0 1.0",
    ]
    lines.extend(f"{r:.6f} {g:.6f} {b:.6f}" for r, g, b in out01)
    return "\n".join(lines) + "\n"


def read_novaluts_bin(data: bytes) -> list[tuple[str, int, np.ndarray]]:
    if len(data) < 8 or data[:4] != b"NLUT":
        raise ValueError("Invalid NOVALUTS.BIN header (expected magic 'NLUT')")
    count, rec_size = struct.unpack_from("<HH", data, 4)
    records = []
    for i in range(count):
        off = 8 + i * rec_size
        rec = data[off : off + rec_size]
        name = rec[:20].split(b"\0", 1)[0].decode("ascii", errors="replace").strip()
        group = rec[20]
        table = np.frombuffer(rec[24 : 24 + 2187], dtype=np.uint8).reshape(9, 9, 9, 3)
        records.append((name, group, table))
    return records


def read_gx3(data: bytes) -> tuple[str, np.ndarray]:
    if len(data) < 2203 or data[:4] != b"GX3L":
        raise ValueError("Invalid .GX3 header (expected magic 'GX3L')")
    name = data[6:16].split(b"\0", 1)[0].decode("ascii", errors="replace").strip()
    table = np.frombuffer(data[16 : 16 + 2187], dtype=np.uint8).reshape(9, 9, 9, 3)
    return name or "GX3_LUT", table


def load_source(path: Path) -> bytes:
    if path.suffix.lower() == ".zip":
        with zipfile.ZipFile(path, "r") as zf:
            for member in zf.namelist():
                if Path(member).name.upper() == "NOVALUTS.BIN":
                    return zf.read(member)
        raise SystemExit(f"NOVALUTS.BIN not found inside {path}")
    return path.read_bytes()


def main() -> None:
    ap = argparse.ArgumentParser(description="Export NOVA NOVALUTS.BIN or .GX3 to universal .cube 3D LUTs")
    ap.add_argument("input", nargs="?", type=Path, help="Path to NOVALUTS.BIN, NOVA-1.0.0.zip, or a .GX3 file")
    ap.add_argument("-o", "--out", type=Path, default=ROOT / "luts", help="Output directory for .cube files")
    ap.add_argument("--size", type=int, default=17, choices=[17, 33], help=".cube lattice size (17 or 33, default 17)")
    ap.add_argument(
        "--download",
        action="store_true",
        help="Download NOVA-1.0.0.zip from GitHub Releases into cache/ and export all 326 LUTs",
    )
    ap.add_argument(
        "--skip-aids",
        action="store_true",
        help="Skip test patterns and exposure aids (False colour, Clipping warning, Identity/Tint tests)",
    )
    args = ap.parse_args()

    src_path = args.input
    if args.download:
        cache_dir = ROOT / "cache"
        cache_dir.mkdir(parents=True, exist_ok=True)
        src_path = cache_dir / "NOVA-1.0.0.zip"
        if not src_path.exists():
            print(f"Downloading {DEFAULT_RELEASE_URL} -> {src_path} ...")
            urllib.request.urlretrieve(DEFAULT_RELEASE_URL, src_path)

    if src_path is None or not src_path.exists():
        raise SystemExit("Provide a NOVALUTS.BIN / NOVA-1.0.0.zip / .GX3 path, or pass --download")

    raw = load_source(src_path)
    grid = make_rgb_grid(args.size)
    args.out.mkdir(parents=True, exist_ok=True)

    if raw[:4] == b"GX3L":
        name, table = read_gx3(raw)
        out_file = args.out / f"{sanitize_filename(name)}.cube"
        out_file.write_text(table_to_cube_text(table, name, args.size, grid), encoding="utf-8")
        print(f"Exported 1 LUT -> {out_file}")
        return

    records = read_novaluts_bin(raw)
    exported = 0
    for name, group, table in records:
        if args.skip_aids and (group == 1 or name.startswith(("Identity", "Tint test"))):
            continue
        group_dir = args.out / (LUT_GROUPS[group] if group < len(LUT_GROUPS) else f"group_{group}")
        group_dir.mkdir(parents=True, exist_ok=True)
        out_file = group_dir / f"{sanitize_filename(name)}.cube"
        out_file.write_text(table_to_cube_text(table, name, args.size, grid), encoding="utf-8")
        exported += 1

    print(f"Exported {exported} .cube LUTs (size {args.size}^3) into {args.out}")


if __name__ == "__main__":
    main()
