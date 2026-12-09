#!/usr/bin/env python3
r"""
DC-GX9 v1.5 (MC282) B2 Read-Only NAND/EEPROM Backup Unicorn Verification Suite (5/5)

Verifies compiled poc/gx9_nand_backup.bin:
  T1 : Static safety audit (0 VFP/NEON instructions, 0 references to NAND write 0x041ffdbe)
  T2 : Safety gate refuses when SD card missing, write-protected, or camera recording
  T3 : Mandatory postboot3 (0x40b80000) CRC32 self-test aborts cleanly on mismatch (0 B written)
  T4 : Full 10-partition read-only backup (1,920 KiB) passes postboot3 self-test & writes A:\GX9BKUP.BIN
  T5 : Output GX9BKUP.BIN header, per-partition CRC32s, and all 1,966,080 payload bytes match 100%
"""
from __future__ import annotations

import struct
import zlib
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
    UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC,
)

ROOT      = Path(r"d:\software\gxfilm")
ELF_PATH  = ROOT / "poc" / "gx9_nand_backup.elf"
BIN_PATH  = ROOT / "poc" / "gx9_nand_backup.bin"
PB3_PATH  = ROOT / "firmware" / "decoded_v15" / "postboot3.bin"
EEP_FIX   = ROOT / "firmware" / "decoded_v15" / "eep_fix.bin"

NOVA_BASE       = 0x04780000
STACK_BASE      = 0x05900000
STACK_TOP       = 0x0590F000
STUB_RET        = 0x0590FFF0

# Verified SDK addresses
NAND_READ_FN    = 0x041FFECE
NAND_WRITE_FN   = 0x041FFDBE
FW_FOPEN        = 0x03F9DC88
FW_FCLOSE       = 0x03F9DCE8
FW_FWRITE       = 0x03F9DD28
FW_FSEEK        = 0x03F9DD4E
FW_MEMCPY       = 0x041B1CB4
DLY_TSK         = 0x041B2F34
ACRE_TSK        = 0x03FC2820
ST_S2           = 0x06137C90
ST_CARD_PROT    = 0x05EC6951
ST_CARD_RAW     = 0x05EC6952

PARTS = [
    ("eep_ow_a",  0x40DA0000, 0x20000),
    ("eep_ow_b",  0x40DC0000, 0x20000),
    ("eep_adj",   0x40DE0000, 0x20000),
    ("eep_fix",   0x40E00000, 0x20000),
    ("history",   0x40E20000, 0x40000),
    ("ninsho_db", 0x42440000, 0xA0000),
    ("eep_net_a", 0x42520000, 0x20000),
    ("eep_net_b", 0x42540000, 0x20000),
    ("wifi_info", 0x42560000, 0x20000),
    ("nfc_info",  0x42580000, 0x20000),
]


def parse_elf32_symbols(path: Path) -> dict[str, int]:
    data = path.read_bytes()
    e_shoff = struct.unpack_from("<I", data, 32)[0]
    e_shentsize, e_shnum = struct.unpack_from("<HH", data, 46)
    syms = {}
    for i in range(e_shnum):
        sh = e_shoff + i * e_shentsize
        sh_type, _, _, sh_off, sh_size, sh_link, _, _, sh_entsize = struct.unpack_from("<IIIIIIIII", data, sh + 4)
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


def check_static_safety(bin_data: bytes) -> None:
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    vfp_hits = []
    for ins in md.disasm(bin_data, NOVA_BASE):
        if ins.mnemonic.startswith(("v", "f")) and not ins.mnemonic.startswith(("vc",)):
            # filter real VFP/NEON mnemonics (vldr/vstr/vmov/vadd/vpush/vpop/fld/fst)
            if ins.mnemonic.startswith(("vldr", "vstr", "vmov", "vadd", "vsub", "vmul", "vpush", "vpop", "vcvt", "vmla", "fld", "fst")):
                vfp_hits.append(f"0x{ins.address:08x}: {ins.mnemonic} {ins.op_str}")
    assert not vfp_hits, f"VFP/NEON instructions found: {vfp_hits[:5]}"
    # Ensure NAND write address 0x041ffdbe (or +1 Thumb) is NEVER referenced
    for forbidden in (NAND_WRITE_FN, NAND_WRITE_FN | 1):
        assert struct.pack("<I", forbidden) not in bin_data, f"FORBIDDEN NAND write literal 0x{forbidden:08x} found!"
    print(f"[PASS] T1: Static safety audit OK ({len(bin_data)} B, 0 VFP/NEON, 0 NAND-write refs)")


def run_emu(
    bin_data: bytes,
    syms: dict[str, int],
    nand_map: dict[int, bytes],
    card_present: int = 1,
    card_prot: int = 0,
    recording: int = 0,
) -> tuple[int, dict, dict[str, bytes]]:
    mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    mu.mem_map(0x03F90000, 0x00280000)  # stubs for fw_fopen..nand_read
    mu.mem_map(0x04780000, 0x00070000)  # NOVA_BASE
    mu.mem_map(0x05800000, 0x00200000)  # stack + stub ret
    mu.mem_map(0x05EC0000, 0x00020000)  # card state
    mu.mem_map(0x06130000, 0x00020000)  # ST_S2

    mu.mem_write(NOVA_BASE, bin_data)
    mu.mem_write(ST_CARD_RAW, bytes([2 if card_present else 0]))
    mu.mem_write(ST_CARD_PROT, bytes([1 if card_prot else 0]))
    mu.mem_write(ST_S2 + 0x521, bytes([1 if recording else 0]))

    files: dict[str, bytearray] = {}
    open_fp: dict[int, tuple[str, int]] = {}
    next_fp = [0x1001]
    nand_calls = [0]

    def read_cstr(addr: int) -> str:
        raw = bytes(mu.mem_read(addr, 64))
        end = raw.find(b"\x00")
        return raw[: end if end >= 0 else 64].decode("ascii", "ignore")

    def hook_code(uc, addr, size, user_data):
        if addr == STUB_RET:
            uc.emu_stop()
            return
        if addr == NAND_READ_FN:
            laddr = uc.reg_read(UC_ARM_REG_R0)
            dst   = uc.reg_read(UC_ARM_REG_R1)
            ln    = uc.reg_read(UC_ARM_REG_R2)
            nand_calls[0] += 1
            hit = None
            for base, blob in nand_map.items():
                if base <= laddr and laddr + ln <= base + len(blob):
                    off = laddr - base
                    hit = blob[off : off + ln]
                    break
            if hit is None:
                uc.reg_write(UC_ARM_REG_R0, 0xFFFFFFFF)
            else:
                uc.mem_write(dst, hit)
                uc.reg_write(UC_ARM_REG_R0, 0)
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
        elif addr == FW_FOPEN:
            path = read_cstr(uc.reg_read(UC_ARM_REG_R0))
            fp = next_fp[0]
            next_fp[0] += 1
            files[path] = bytearray()
            open_fp[fp] = [path, 0]
            uc.reg_write(UC_ARM_REG_R0, fp)
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
        elif addr == FW_FWRITE:
            buf = uc.reg_read(UC_ARM_REG_R0)
            ln  = uc.reg_read(UC_ARM_REG_R1)
            fp  = uc.reg_read(UC_ARM_REG_R2)
            path, pos = open_fp[fp]
            chunk = bytes(uc.mem_read(buf, ln))
            arr = files[path]
            if pos + ln > len(arr):
                arr.extend(b"\x00" * (pos + ln - len(arr)))
            arr[pos : pos + ln] = chunk
            open_fp[fp][1] = pos + ln
            uc.reg_write(UC_ARM_REG_R0, ln)
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
        elif addr == FW_FSEEK:
            fp  = uc.reg_read(UC_ARM_REG_R0)
            off = uc.reg_read(UC_ARM_REG_R1)
            org = uc.reg_read(UC_ARM_REG_R2)
            if org == 1:
                open_fp[fp][1] = off
                uc.reg_write(UC_ARM_REG_R0, 0)
            else:
                uc.reg_write(UC_ARM_REG_R0, 0xFFFFFFFF)
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
        elif addr == FW_FCLOSE:
            uc.reg_write(UC_ARM_REG_R0, 0)
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
        elif addr == FW_MEMCPY:
            d = uc.reg_read(UC_ARM_REG_R0)
            s = uc.reg_read(UC_ARM_REG_R1)
            n = uc.reg_read(UC_ARM_REG_R2)
            uc.mem_write(d, bytes(uc.mem_read(s, n)))
            uc.reg_write(UC_ARM_REG_R0, d)
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
        elif addr == DLY_TSK:
            uc.reg_write(UC_ARM_REG_R0, 0)
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

    for fn in (NAND_READ_FN, FW_FOPEN, FW_FWRITE, FW_FSEEK, FW_FCLOSE, FW_MEMCPY, DLY_TSK, STUB_RET):
        mu.hook_add(UC_HOOK_CODE, hook_code, begin=fn, end=fn)

    mu.reg_write(UC_ARM_REG_SP, STACK_TOP)
    mu.reg_write(UC_ARM_REG_LR, STUB_RET)
    entry = syms["gx9_backup_run_sync"] | 1
    mu.emu_start(entry, STUB_RET)

    rc = struct.unpack("<i", struct.pack("<I", mu.reg_read(UC_ARM_REG_R0)))[0]
    st_raw = bytes(mu.mem_read(syms["g_bkup"], 32))
    magic, stage, st_ok, pb3_crc, parts_done, written, last_rc, tid = struct.unpack("<6IiI", st_raw)
    st = {
        "magic": magic, "stage": stage, "selftest_ok": st_ok, "pb3_crc": pb3_crc,
        "parts_done": parts_done, "written": written, "last_rc": last_rc, "nand_calls": nand_calls[0],
    }
    return rc, st, {k: bytes(v) for k, v in files.items()}


def main() -> None:
    bin_data = BIN_PATH.read_bytes()
    syms = parse_elf32_symbols(ELF_PATH)
    pb3 = PB3_PATH.read_bytes()
    eep_fix = EEP_FIX.read_bytes()

    # T1: static safety
    check_static_safety(bin_data)

    # Build synthetic deterministic NAND partition images (with real postboot3 & eep_fix!)
    nand_map = {0x40B80000: pb3}
    for idx, (name, base, sz) in enumerate(PARTS):
        if name == "eep_fix":
            nand_map[base] = eep_fix
        else:
            # Deterministic pattern per partition
            seed = bytes(((i * 31 + idx * 17 + 5) & 0xFF) for i in range(4096))
            nand_map[base] = (seed * (sz // 4096))[:sz]

    # T2: Gate refusal tests
    for label, kw in [
        ("no-card", dict(card_present=0)),
        ("write-protected", dict(card_prot=1)),
        ("recording", dict(recording=1)),
    ]:
        rc, st, files = run_emu(bin_data, syms, nand_map, **kw)
        assert rc == -1 and st["stage"] == 10 and not files and st["nand_calls"] == 0, f"Gate failed on {label}: {rc}, {st}"
    print("[PASS] T2: Safety gate refused no-card, write-protected, and recording (0 NAND/SD calls)")

    # T3: Self-test mismatch aborts before writing any file
    bad_pb3 = bytearray(pb3)
    bad_pb3[0x1234] ^= 0x55
    bad_map = dict(nand_map)
    bad_map[0x40B80000] = bytes(bad_pb3)
    rc, st, files = run_emu(bin_data, syms, bad_map)
    assert rc == -4 and st["stage"] == 11 and st["selftest_ok"] == 0 and not files, f"Self-test did not abort: {rc}, {st}"
    print(f"[PASS] T3: Corrupted postboot3 selftest aborted cleanly (rc={rc}, crc=0x{st['pb3_crc']:08x}, 0 SD writes)")

    # T4 & T5: Full 10-partition read-only backup & bit-exact verification
    rc, st, files = run_emu(bin_data, syms, nand_map)
    assert rc == 0 and st["stage"] == 3 and st["selftest_ok"] == 1 and st["parts_done"] == 10, f"Backup failed: {rc}, {st}"
    assert "A:\\GX9BKUP.BIN" in files, "Missing A:\\GX9BKUP.BIN"
    out = files["A:\\GX9BKUP.BIN"]
    total_payload = sum(sz for _, _, sz in PARTS)
    assert len(out) == 272 + total_payload, f"Unexpected size {len(out)}"
    magic, ver, pcnt, pb3_crc, tot_sz = struct.unpack_from("<5I", out, 0)
    assert magic == 0x42395847 and ver == 1 and pcnt == 10 and pb3_crc == 0x989B8927 and tot_sz == total_payload
    print(f"[PASS] T4: Full 10-partition read-only backup OK ({len(out):,} B, {st['nand_calls']} NAND reads, pb3_crc=0x{pb3_crc:08x})")

    cur = 272
    for i, (name, base, sz) in enumerate(PARTS):
        raw_name, laddr, psz, pcrc = struct.unpack_from("<12s3I", out, 32 + i * 24)
        got_name = raw_name.split(b"\x00", 1)[0].decode("ascii")
        chunk = out[cur : cur + sz]
        exp_crc = zlib.crc32(nand_map[base]) & 0xFFFFFFFF
        assert got_name == name and laddr == base and psz == sz and pcrc == exp_crc and chunk == nand_map[base], (
            f"Partition {name} mismatch!"
        )
        cur += sz
    print(f"[PASS] T5: All 10 partitions ({total_payload:,} B) verified bit-exact + IEEE CRC32 match!")
    print("\nALL 5/5 B2 READ-ONLY BACKUP UNICORN TESTS PASSED!")


if __name__ == "__main__":
    main()
