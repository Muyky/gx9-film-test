#!/usr/bin/env python3
"""
Pack all 319 categorized .cube 3D LUTs into DC-GX9 binary GX9LUTS.BIN (v2 streaming format).

Binary format v2 (little-endian, zero-float on-camera):
  Header (16 bytes):
    u32 magic     = 0x4c395847  ("GX9L")
    u32 version   = 2
    u32 cat_count = C (1..16)
    u32 lut_count = N (1..384)
  Categories[C] (24 bytes each):
    char name[16]     (null-terminated ASCII)
    u16  start_idx    (first LUT index in this category)
    u16  count        (number of LUTs in this category)
    u32  color_rgba   (HUD accent color: (r<<24)|(g<<16)|(b<<8)|255)
  Directory[N] (32 bytes each):
    char name[28]     (null-terminated ASCII)
    u16  cat_id       (category index 0..C-1)
    u16  flags        (reserved = 0)
  Blobs[N] (2924 bytes each, starting at offset 16 + C*24 + N*32):
    u32  sig_lo       (unique 64-bit SHA-256 signature lo)
    u32  sig_hi       (unique 64-bit SHA-256 signature hi)
    u32  nodes[729]   (Venus Engine 9x9x9 6-bit YCbCr 8-sublattice packed)
"""
import glob
import hashlib
import os
import struct
import numpy as np

LUTS_DIR = r"d:\software\gxfilm\luts"
OUT_PATH = r"d:\software\gxfilm\poc\GX9LUTS.BIN"


def rgba(r, g, b, a=255):
    return ((r & 0xFF) << 24) | ((g & 0xFF) << 16) | ((b & 0xFF) << 8) | (a & 0xFF)


# Ordered for fastest access to popular film simulations first
CATEGORY_SPEC = [
    ("09_Fuji_X-Trans",    "FUJI X-TRANS", rgba( 64, 192, 120)),
    ("01_NOVA",            "NOVA CORE",    rgba(232, 156,  48)),
    ("11_NOVA_recipes",    "NOVA RECIPES", rgba(232, 112,  72)),
    ("03_Negative_colour", "NEG COLOUR",   rgba(224, 176,  56)),
    ("04_Negative_new",    "NEG MODERN",   rgba( 72, 168, 224)),
    ("05_Negative_old",    "NEG CLASSIC",  rgba(216, 136,  64)),
    ("06_Colour_slide",    "COLOR SLIDE",  rgba( 96, 140, 240)),
    ("07_Print_film",      "PRINT FILM",   rgba(176, 120, 224)),
    ("10_Black_and_white", "MONOCHROME",   rgba(200, 204, 212)),
    ("08_Instant",         "INSTANT",      rgba(224,  96, 144)),
]


def _trilinear_cube(arr, r, g, b):
    """Trilinear interpolation of NxNxN RGB .cube LUT (index order [b, g, r] per Adobe .cube spec)."""
    sz = arr.shape[0]
    rf = np.clip(r, 0.0, 1.0) * (sz - 1)
    gf = np.clip(g, 0.0, 1.0) * (sz - 1)
    bf = np.clip(b, 0.0, 1.0) * (sz - 1)
    r0 = np.floor(rf).astype(int); r1 = np.minimum(r0 + 1, sz - 1); dr = rf - r0
    g0 = np.floor(gf).astype(int); g1 = np.minimum(g0 + 1, sz - 1); dg = gf - g0
    b0 = np.floor(bf).astype(int); b1 = np.minimum(b0 + 1, sz - 1); db = bf - b0
    c000 = arr[b0, g0, r0]; c001 = arr[b0, g0, r1]
    c010 = arr[b0, g1, r0]; c011 = arr[b0, g1, r1]
    c100 = arr[b1, g0, r0]; c101 = arr[b1, g0, r1]
    c110 = arr[b1, g1, r0]; c111 = arr[b1, g1, r1]
    c00 = c000 * (1 - dr)[..., None] + c001 * dr[..., None]
    c01 = c010 * (1 - dr)[..., None] + c011 * dr[..., None]
    c10 = c100 * (1 - dr)[..., None] + c101 * dr[..., None]
    c11 = c110 * (1 - dr)[..., None] + c111 * dr[..., None]
    c0 = c00 * (1 - dg)[..., None] + c01 * dg[..., None]
    c1 = c10 * (1 - dg)[..., None] + c11 * dg[..., None]
    return c0 * (1 - db)[..., None] + c1 * db[..., None]


# Precompute 9x9x9 BT.601 full-range YCbCr -> RGB input lattice once (shared across all 319 LUTs)
_GRID = np.linspace(0.0, 1.0, 9, dtype=np.float32)
_IY, _ICB, _ICR = np.meshgrid(_GRID, _GRID, _GRID, indexing="ij")
_CB_C = _ICB - 0.5
_CR_C = _ICR - 0.5
_RIN  = _IY + 1.402 * _CR_C
_GIN  = _IY - 0.344136 * _CB_C - 0.714136 * _CR_C
_BIN  = _IY + 1.772 * _CB_C

# Precompute Venus Engine 8-sublattice parity gather indices (729 entries)
_GRP_ORDER = (0, 4, 1, 2, 5, 6, 3, 7)
_GATHER_I, _GATHER_K, _GATHER_J = [], [], []
for _d in range(8):
    _pb, _pc, _pa = _d & 1, (_d >> 1) & 1, (_d >> 2) & 1
    for _want in _GRP_ORDER:
        for _i in range(_pa, 9, 2):
            for _k in range(_pc, 9, 2):
                for _j in range(_pb, 9, 2):
                    _m = ((1 if _i == 8 else 0) << 2) | ((1 if _j == 8 else 0) << 1) | (1 if _k == 8 else 0)
                    if _m == _want:
                        _GATHER_I.append(_i)
                        _GATHER_K.append(_k)
                        _GATHER_J.append(_j)
_GATHER_I = np.array(_GATHER_I, dtype=np.intp)
_GATHER_K = np.array(_GATHER_K, dtype=np.intp)
_GATHER_J = np.array(_GATHER_J, dtype=np.intp)
assert len(_GATHER_I) == 729


def cube_to_9x9x9_ycbcr(path):
    """Convert .cube RGB LUT into exact Panasonic Venus Engine 9x9x9 6-bit YCbCr 8-sublattice format."""
    pts = []
    size = 17
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            if s.startswith("LUT_3D_SIZE"):
                size = int(s.split()[1])
                continue
            parts = s.split()
            if len(parts) == 3:
                try:
                    pts.append((float(parts[0]), float(parts[1]), float(parts[2])))
                except ValueError:
                    pass
    arr = np.array(pts, dtype=np.float32).reshape((size, size, size, 3))

    rgb_out = _trilinear_cube(arr, _RIN, _GIN, _BIN)
    ro, go, bo = rgb_out[..., 0], rgb_out[..., 1], rgb_out[..., 2]
    yo  = np.clip(np.round((0.299 * ro + 0.587 * go + 0.114 * bo) * 63.0), 0, 63).astype(np.uint32)
    cbo = np.clip(np.round(((-0.168736 * ro - 0.331264 * go + 0.5 * bo) + 0.5) * 63.0), 0, 63).astype(np.uint32)
    cro = np.clip(np.round(((0.5 * ro - 0.418688 * go - 0.081312 * bo) + 0.5) * 63.0), 0, 63).astype(np.uint32)

    a_u16  = yo[_GATHER_I, _GATHER_K, _GATHER_J] & 63
    bc_u16 = (cro[_GATHER_I, _GATHER_K, _GATHER_J] & 63) | ((cbo[_GATHER_I, _GATHER_K, _GATHER_J] & 63) << 6)
    packed = (a_u16 | (bc_u16 << 16)).astype("<u4")
    return packed.tobytes()


def main():
    cats_meta = []
    luts_meta = []
    blobs = bytearray()

    known_dirs = {d for d, _, _ in CATEGORY_SPEC}
    extra_dirs = sorted(
        d for d in os.listdir(LUTS_DIR)
        if os.path.isdir(os.path.join(LUTS_DIR, d)) and d not in known_dirs
    )
    extra_spec = [
        (d, d.lstrip("0123456789_ ").replace("_", " ").upper()[:15] or "CUSTOM", rgba(72, 212, 196))
        for d in extra_dirs
    ]

    for dir_name, label, color in extra_spec + CATEGORY_SPEC:
        cat_dir = os.path.join(LUTS_DIR, dir_name)
        if not os.path.isdir(cat_dir):
            continue
        files = sorted(glob.glob(os.path.join(cat_dir, "*.cube")))
        if not files:
            continue
        cat_id = len(cats_meta)
        start_idx = len(luts_meta)
        for p in files:
            base = os.path.splitext(os.path.basename(p))[0]
            nodes = cube_to_9x9x9_ycbcr(p)
            h = hashlib.sha256(nodes).digest()
            sig_lo, sig_hi = struct.unpack_from("<II", h, 0)
            luts_meta.append((base, cat_id))
            blobs += struct.pack("<II", sig_lo, sig_hi) + nodes
        cats_meta.append((label, start_idx, len(files), color))
        print(f"  Cat [{cat_id}] {label:14s}: {len(files):3d} LUTs (idx {start_idx}..{start_idx + len(files) - 1})")

    cat_count = len(cats_meta)
    lut_count = len(luts_meta)
    assert 1 <= cat_count <= 16
    assert 1 <= lut_count <= 384

    out = bytearray(struct.pack("<4I", 0x4C395847, 2, cat_count, lut_count))
    for label, start_idx, count, color in cats_meta:
        name_b = label.encode("ascii", "ignore")[:15].ljust(16, b"\x00")
        out += name_b + struct.pack("<HHI", start_idx, count, color)
    for base, cat_id in luts_meta:
        name_b = base.encode("ascii", "ignore")[:27].ljust(28, b"\x00")
        out += name_b + struct.pack("<HH", cat_id, 0)
    data_off = len(out)
    out += blobs

    with open(OUT_PATH, "wb") as f:
        f.write(out)
    print(f"Wrote {OUT_PATH}: {len(out):,} bytes ({cat_count} categories, {lut_count} LUTs, data_off=0x{data_off:x})")


if __name__ == "__main__":
    main()
