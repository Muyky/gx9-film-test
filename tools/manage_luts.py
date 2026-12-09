#!/usr/bin/env python3
r"""
DC-GX9 NOVA .cube LUT Easy Manager

Manage your .cube files in d:\software\gxfilm\luts\ and rebuild poc\GX9LUTS.BIN in one command:
  python tools\manage_luts.py --list
  python tools\manage_luts.py --add my_film.cube --cat 00_My_LUTs
  python tools\manage_luts.py --add *.cube --cat 09_Fuji_X-Trans --to-sd E:
  python tools\manage_luts.py --pack --to-sd E:
"""
from __future__ import annotations

import argparse
import glob
import os
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LUTS_DIR = ROOT / "luts"
OUT_BIN = ROOT / "poc" / "GX9LUTS.BIN"

sys.path.insert(0, str(ROOT / "tools"))
import pack_gx9_luts  # type: ignore


def cmd_list() -> int:
    dirs = sorted(p for p in LUTS_DIR.iterdir() if p.is_dir())
    total = 0
    print(f"LUT Library: {LUTS_DIR}")
    for d in dirs:
        cubes = sorted(d.glob("*.cube"))
        total += len(cubes)
        print(f"  {d.name:22s} : {len(cubes):3d} .cube files")
    print(f"Total: {len(dirs)} folders, {total} / 384 max .cube LUTs")
    return 0


def cmd_add(files: list[str], cat_folder: str) -> int:
    target_dir = LUTS_DIR / cat_folder
    target_dir.mkdir(parents=True, exist_ok=True)
    added = 0
    for pattern in files:
        matches = glob.glob(pattern) or ([pattern] if os.path.isfile(pattern) else [])
        for src in matches:
            sp = Path(src)
            if sp.suffix.lower() != ".cube":
                print(f"  [SKIP] Not a .cube file: {sp}")
                continue
            dst = target_dir / sp.name
            shutil.copy2(sp, dst)
            print(f"  [ADD ] {sp.name} -> {target_dir.name}/")
            added += 1
    if added == 0:
        print("No .cube files added.")
        return 1
    return 0


def cmd_pack(sd_drive: str | None) -> int:
    pack_gx9_luts.main()
    if sd_drive:
        drive = sd_drive.rstrip("\\/")
        if len(drive) == 1:
            drive += ":"
        dst = Path(drive + "\\") / "GX9LUTS.BIN"
        if not Path(drive + "\\").exists():
            print(f"[ERROR] SD drive {drive}\\ not found!")
            return 1
        shutil.copy2(OUT_BIN, dst)
        print(f"[SYNC] Copied {OUT_BIN.name} ({OUT_BIN.stat().st_size:,} B) -> {dst}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="DC-GX9 NOVA .cube LUT Easy Manager")
    ap.add_argument("--list", action="store_true", help="List all LUT category folders and counts")
    ap.add_argument("--add", nargs="+", metavar="CUBE", help="Add one or more .cube files")
    ap.add_argument("--cat", default="00_My_LUTs", help="Target folder inside luts/ (default: 00_My_LUTs)")
    ap.add_argument("--pack", action="store_true", help="Rebuild poc/GX9LUTS.BIN from luts/")
    ap.add_argument("--to-sd", metavar="DRIVE", help="Also copy rebuilt GX9LUTS.BIN to SD root (e.g. E:)")
    args = ap.parse_args()

    if args.list:
        return cmd_list()

    if args.add:
        rc = cmd_add(args.add, args.cat)
        if rc != 0:
            return rc
        return cmd_pack(args.to_sd)

    if args.pack or args.to_sd:
        return cmd_pack(args.to_sd)

    ap.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
