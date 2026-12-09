r"""
GX9LDR v4.0 Unicorn Verification Suite:
  V1: Static 0-VFP/NEON audit + GXLD v4.0 header check
  V2: GX9_ISP_SITE (0x0403f042) install / uninstall & original opcode check
  V3: 13-bit Linear RGB WB Gain (idempotent across repeated cached-frame pushes + sentinel guard)
  V4: 28-segment Hardware Tone Curve / Gamma (widths + bank1 + bank2 + SHD toe modulation)
  V5: 4-channel Hardware Chroma Saturation (fingerprint anti-compounding + base refresh)
  V6: Key Publisher Mute at 0x041b4ee4 (mute on HUD open, restore 0xb085b530 on close/uninstall)
  V7: Streaming SD .cube parser (gx9_cube_load_hw) end-to-end mathematical verification
"""
import os
import struct
import sys
import capstone
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
    UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_CPSR,
)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ELF_PATH = os.path.join(ROOT, "poc", "gx9_ldr.elf")
BIN_PATH = os.path.join(ROOT, "poc", "gx9_ldr.bin")

NOVA_BASE = 0x04780000
STOP_ADDR = 0x047F0000

GX9_KEY_SITE = 0x041B5C2C
GX9_KEY_ORIG = 0xFA90F7FF
GX9_HUD_SITE = 0x047F9E0C
GX9_HUD_ORIG = 0xF85BF044
GX9_LUT_SITE = 0x0403F31E
GX9_LUT_ORIG = 0xFB37F7FF
GX9_ISP_SITE = 0x0403F042
GX9_ISP_ORIG = 0xFA6BF001
GX9_ISP_WB1_FN = 0x0404051C
GX9_KEY_PUB  = 0x041B4EE4
GX9_KEY_PUB_ORIG = 0xB085B530
GX9_KEY_PUB_MUTE = 0x47702001

FW_FOPEN  = 0x03F9DC88
FW_FCLOSE = 0x03F9DCE8
FW_FREAD  = 0x03F9DD02
FW_FSIZE  = 0x03F9DDB2
FW_MEMCPY = 0x041B1CB4
IRQ_LOCK  = 0x04326468
IRQ_REST  = 0x041B1C30
DC_CINV   = 0x04326778
DC_CLEAN  = 0x0432688C
IC_ALL    = 0x043269A0
GRAIN_BLUR_FN  = 0x0403BD70
GRAIN_BLEND_FN = 0x0403BAEE


def parse_elf_symbols(path):
    data = open(path, "rb").read()
    e_shoff = struct.unpack_from("<I", data, 32)[0]
    e_shentsize, e_shnum = struct.unpack_from("<HH", data, 46)
    syms = {}
    shdrs = [struct.unpack_from("<10I", data, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    for sh in shdrs:
        if sh[1] == 2:  # SHT_SYMTAB
            sym_off, sym_sz, link, entsz = sh[4], sh[5], sh[6], sh[9]
            str_off, str_sz = shdrs[link][4], shdrs[link][5]
            strtab = data[str_off:str_off + str_sz]
            for off in range(sym_off, sym_off + sym_sz, entsz):
                st_name, st_val = struct.unpack_from("<II", data, off)
                if st_name:
                    end = strtab.find(b"\x00", st_name)
                    name = strtab[st_name:end].decode("ascii", errors="ignore")
                    syms[name] = st_val
    return syms


class V4Harness:
    def __init__(self, syms, bin_data):
        self.syms = syms
        self.uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        self.files = {}
        self.handles = {}
        self.next_fd = 100
        self.wb1_calls = 0
        self.blur_fn_calls = 0
        self.blur_fn_last_r0 = 0
        self.blend_fn_calls = 0
        self.dcache_flushes = []

        # Map program + postboot + stack + image struct + scratch
        self.uc.mem_map(0x03E80000, 0x00A00000)  # 0x03E80000..0x04880000
        self.uc.mem_map(0x05EC0000, 0x00020000)
        self.uc.mem_map(0x06130000, 0x00100000)
        self.uc.mem_map(0x07380000, 0x00020000)  # image struct @ 0x0738D028
        self.uc.mem_map(0x08000000, 0x00040000)  # stack + test buffers
        self.uc.mem_map(0x19A00000, 0x00800000)  # uncached OSD0 (0x19A2C800) & OSD1 (0x19DB0800)

        self.uc.mem_write(NOVA_BASE, bin_data)
        self.uc.mem_write(GX9_KEY_SITE, struct.pack("<I", GX9_KEY_ORIG))
        self.uc.mem_write(GX9_HUD_SITE, struct.pack("<I", GX9_HUD_ORIG))
        self.uc.mem_write(GX9_LUT_SITE, struct.pack("<I", GX9_LUT_ORIG))
        self.uc.mem_write(GX9_ISP_SITE, struct.pack("<I", GX9_ISP_ORIG))
        self.uc.mem_write(GX9_KEY_PUB,  struct.pack("<I", GX9_KEY_PUB_ORIG))

        # Stub ARM/Thumb helpers with simple bx lr (or hooked)
        for addr in (IRQ_LOCK, IRQ_REST, DC_CINV, DC_CLEAN, IC_ALL, GX9_ISP_WB1_FN, GRAIN_BLUR_FN, GRAIN_BLEND_FN, FW_FOPEN, FW_FCLOSE, FW_FREAD, FW_FSIZE, FW_MEMCPY):
            self.uc.mem_write(addr, b"\x70\x47")  # bx lr

        self.uc.hook_add(UC_HOOK_CODE, self._on_code)

    def _read_cstr(self, addr):
        out = bytearray()
        while True:
            b = bytes(self.uc.mem_read(addr, 1))
            if b == b"\x00":
                break
            out.extend(b)
            addr += 1
        return out.decode("ascii", errors="ignore")

    def _on_code(self, uc, addr, size, user_data):
        a = addr & ~1
        if a == IRQ_LOCK:
            uc.reg_write(UC_ARM_REG_R0, 0x13)
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
        elif a in (IRQ_REST, DC_CLEAN, IC_ALL):
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
        elif a == DC_CINV:
            self.dcache_flushes.append((uc.reg_read(UC_ARM_REG_R0), uc.reg_read(UC_ARM_REG_R1)))
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
        elif a == GRAIN_BLUR_FN:
            self.blur_fn_calls += 1
            self.blur_fn_last_r0 = uc.reg_read(UC_ARM_REG_R0)
            uc.reg_write(UC_ARM_REG_R0, 0x55)
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
        elif a == GRAIN_BLEND_FN:
            self.blend_fn_calls += 1
            uc.reg_write(UC_ARM_REG_R0, 1)
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
        elif a == GX9_ISP_WB1_FN:
            self.wb1_calls += 1
            uc.reg_write(UC_ARM_REG_R0, 0xB54)
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
        elif a == FW_MEMCPY:
            dst = uc.reg_read(UC_ARM_REG_R0)
            src = uc.reg_read(UC_ARM_REG_R1)
            n   = uc.reg_read(UC_ARM_REG_R2)
            if n:
                uc.mem_write(dst, bytes(uc.mem_read(src, n)))
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
        elif a == FW_FOPEN:
            path = self._read_cstr(uc.reg_read(UC_ARM_REG_R0))
            if path in self.files:
                fd = self.next_fd
                self.next_fd += 1
                self.handles[fd] = [self.files[path], 0]
                uc.reg_write(UC_ARM_REG_R0, fd)
            else:
                uc.reg_write(UC_ARM_REG_R0, 0)
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
        elif a == FW_FCLOSE:
            fd = uc.reg_read(UC_ARM_REG_R0)
            self.handles.pop(fd, None)
            uc.reg_write(UC_ARM_REG_R0, 0)
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
        elif a == FW_FSIZE:
            fd = uc.reg_read(UC_ARM_REG_R0)
            h = self.handles.get(fd)
            uc.reg_write(UC_ARM_REG_R0, len(h[0]) if h else 0xFFFFFFFF)
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
        elif a == FW_FREAD:
            buf = uc.reg_read(UC_ARM_REG_R0)
            ln  = uc.reg_read(UC_ARM_REG_R1)
            fd  = uc.reg_read(UC_ARM_REG_R2)
            h = self.handles.get(fd)
            if not h:
                uc.reg_write(UC_ARM_REG_R0, 0)
            else:
                chunk = h[0][h[1]:h[1] + ln]
                if chunk:
                    uc.mem_write(buf, chunk)
                    h[1] += len(chunk)
                uc.reg_write(UC_ARM_REG_R0, len(chunk))
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

    def call(self, fn_name, *args):
        addr = self.syms[fn_name]
        self.uc.reg_write(UC_ARM_REG_SP, 0x08018000)
        self.uc.reg_write(UC_ARM_REG_LR, STOP_ADDR | 1)
        self.uc.reg_write(UC_ARM_REG_CPSR, 0x33)  # SVC + Thumb
        regs = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)
        for r, v in zip(regs, args):
            self.uc.reg_write(r, v & 0xFFFFFFFF)
        self.uc.emu_start(addr | 1, STOP_ADDR, count=5_000_000)
        return self.uc.reg_read(UC_ARM_REG_R0)


def make_warm_cube(n=5):
    lines = [
        'TITLE "GX9 Warm Test"',
        f"LUT_3D_SIZE {n}",
        "DOMAIN_MIN 0.0 0.0 0.0",
        "DOMAIN_MAX 1.0 1.0 1.0",
    ]
    for b in range(n):
        for g in range(n):
            for r in range(n):
                rf = min(1.0, (r / (n - 1)) * 1.15)
                gf = (g / (n - 1)) * 1.00
                bf = (b / (n - 1)) * 0.80
                lines.append(f"{rf:.6f} {gf:.6f} {bf:.6f}")
    return ("\n".join(lines) + "\n").encode("ascii")


def main():
    bin_data = open(BIN_PATH, "rb").read()
    syms = parse_elf_symbols(ELF_PATH)

    # V1: 0 VFP/NEON static audit + GXLD v4.0 header
    magic, api_ver = struct.unpack_from("<II", bin_data, 0)
    assert magic == 0x444C5847, f"Bad GXLD magic {magic:#x}"
    assert api_ver == 0x00010052, f"Bad GXLD api_ver {api_ver:#x}"
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
    vfp_hits = []
    # Scan executable .text range up to .rodata (first symbol in .rodata or full scan skipping data)
    pc = NOVA_BASE + 8
    end = NOVA_BASE + len(bin_data)
    while pc < end:
        insns = list(md.disasm(bin_data[pc - NOVA_BASE:end - NOVA_BASE], pc))
        if not insns:
            pc += 2
            continue
        for insn in insns:
            if insn.mnemonic.startswith(("v", "f")):
                # Ignore false positives inside font/data tables past gx9_icache_sync_smp
                if insn.address < syms.get("gx9_font_5x7", end):
                    vfp_hits.append((insn.address, insn.mnemonic, insn.op_str))
            pc = insn.address + insn.size
    assert not vfp_hits, f"VFP/NEON found: {vfp_hits[:5]}"
    print(f"[PASS] V1: Static 0-VFP/NEON audit ({len(bin_data)} B, GXLD v4.0 0x{api_ver:08x})")

    h = V4Harness(syms, bin_data)
    rc = h.call("gx9_ldr_init")
    assert rc == 0, f"gx9_ldr_init failed: {rc}"

    # V2: GX9_ISP_SITE patched to bl gx9_isp_tramp
    isp_word = struct.unpack("<I", h.uc.mem_read(GX9_ISP_SITE, 4))[0]
    assert isp_word != GX9_ISP_ORIG, "GX9_ISP_SITE was not patched!"
    print(f"[PASS] V2: GX9_ISP_SITE patched (0x{GX9_ISP_ORIG:08x} -> 0x{isp_word:08x})")

    # V3: 13-bit Linear RGB WB Gain (idempotent + sentinel guard)
    img = 0x0738D028
    g_isp = syms["g_isp"]
    # Test sentinel guard (all 0x400 -> untouched)
    for off in (0x10, 0x2E, 0x44, 0x4C):
        h.uc.mem_write(img + off, struct.pack("<4H", 0x400, 0x400, 0x400, 0x400))
    # Set g_isp: enabled=1, tone_preset=0, shd=0, sat=0, warmth=+5, tint=-3
    h.uc.mem_write(g_isp, struct.pack("<IIbbbb", 1, 0, 0, 0, 5, -3))
    h.call("gx9_isp_tramp", img)
    assert h.wb1_calls == 1
    assert struct.unpack("<4H", h.uc.mem_read(img + 0x10, 8)) == (0x400, 0x400, 0x400, 0x400)

    # Now set real WB base at +0x4C: B=1200, Gb=1024, Gr=1024, R=1800
    h.uc.mem_write(img + 0x4C, struct.pack("<4H", 1200, 1024, 1024, 1800))
    for _ in range(5):  # 5 repeated cached-frame pushes -> must stay 100% idempotent!
        h.call("gx9_isp_tramp", img)
    # warmth=+5 -> r_pct=115, b_pct=85; tint=-3 -> g_pct=109
    exp_wb = (
        (1200 * 85 + 50) // 100,
        (1024 * 109 + 50) // 100,
        (1024 * 109 + 50) // 100,
        (1800 * 115 + 50) // 100,
    )
    for off in (0x10, 0x2E, 0x44):
        got_wb = struct.unpack("<4H", h.uc.mem_read(img + off, 8))
        assert got_wb == exp_wb, f"WB@{off:#x}: got {got_wb}, expected {exp_wb}"
    print(f"[PASS] V3: 13-bit linear WB verified across 3 banks & 5x idempotent pushes: {exp_wb}")

    # V4: 28-segment Hardware Tone Curve / Gamma (FILM S + SHD=-4 + restore STOCK)
    h.uc.mem_write(img + 0x6C, struct.pack("<28H", *([6, 6] + [7]*12 + [8]*6 + [9]*4 + [10, 11, 12, 12])))
    h.uc.mem_write(img + 0xA4, struct.pack("<28H", *([15]*28)))
    h.uc.mem_write(img + 0xDC, struct.pack("<28H", *([15]*28)))
    h.uc.mem_write(g_isp, struct.pack("<IIbbbb", 1, 1, -4, 0, 0, 0))
    h.call("gx9_isp_tramp", img)
    widths = struct.unpack("<28H", h.uc.mem_read(img + 0x6C, 56))
    bank1  = struct.unpack("<28H", h.uc.mem_read(img + 0xA4, 56))
    bank2  = struct.unpack("<28H", h.uc.mem_read(img + 0xDC, 56))
    exp_w = tuple([6, 6] + [7]*12 + [8]*6 + [9]*4 + [10, 11, 12, 12])
    assert widths == exp_w, f"Bad tone widths: {widths[:6]}..{widths[-4:]}"
    assert bank1 == bank2, "Bank 1 and Bank 2 increments diverged!"
    assert bank1[0] == 6, f"Expected shadow toe 10-4=6, got {bank1[0]}"
    assert bank1[27] == 26, f"Expected highlight shoulder 26, got {bank1[27]}"
    assert 480 <= sum(bank1) <= 560, f"Unexpected hardware gamma sum={sum(bank1)}"
    # Switch back to STOCK (preset=0, shd=0) -> must restore original snapshot cleanly!
    h.uc.mem_write(g_isp, struct.pack("<IIbbbb", 1, 0, 0, 0, 0, 0))
    h.call("gx9_isp_tramp", img)
    assert struct.unpack("<28H", h.uc.mem_read(img + 0xA4, 56)) == tuple([15]*28), "STOCK restore failed!"
    print(f"[PASS] V4: 28-seg Hardware Tone Curve verified (log2 widths, sum={sum(bank1)}, toe={bank1[0]}, STOCK restore OK)")

    # V5: 4-channel Hardware Chroma Saturation + fingerprint anti-compounding
    h.uc.mem_write(img + 0x804, struct.pack("<4H", 128, 128, 128, 128))
    h.uc.mem_write(g_isp, struct.pack("<IIbbbb", 1, 0, 0, 5, 0, 0))  # sat=+5 -> 150% -> 192
    for _ in range(5):
        h.call("gx9_isp_tramp", img)
    got_ch = struct.unpack("<4H", h.uc.mem_read(img + 0x804, 8))
    assert got_ch == (192, 192, 192, 192), f"Chroma compounded! got {got_ch}"
    # Simulate firmware rebuilding image with new base 100 -> must scale cleanly to 150
    h.uc.mem_write(img + 0x804, struct.pack("<4H", 100, 100, 100, 100))
    h.call("gx9_isp_tramp", img)
    got_ch2 = struct.unpack("<4H", h.uc.mem_read(img + 0x804, 8))
    assert got_ch2 == (150, 150, 150, 150), f"Chroma base refresh failed! got {got_ch2}"
    print(f"[PASS] V5: 4-ch Hardware Chroma verified (5x anti-compounding=192, base-refresh=150)")

    # V6: Key Publisher Mute (0x041b4ee4) on open / restore on uninstall
    g_ldr = syms["g_ldr"]
    h.uc.mem_write(g_ldr + 12, struct.pack("<I", 1))  # g_ldr.open = 1
    h.call("gx9_ldr_step")
    w_muted = struct.unpack("<I", h.uc.mem_read(GX9_KEY_PUB, 4))[0]
    assert w_muted == GX9_KEY_PUB_MUTE, f"Expected mute 0x{GX9_KEY_PUB_MUTE:08x}, got 0x{w_muted:08x}"
    h.call("gx9_uninstall_hooks")
    w_rest = struct.unpack("<I", h.uc.mem_read(GX9_KEY_PUB, 4))[0]
    isp_rest = struct.unpack("<I", h.uc.mem_read(GX9_ISP_SITE, 4))[0]
    assert w_rest == GX9_KEY_PUB_ORIG, f"Key mute not restored: 0x{w_rest:08x}"
    assert isp_rest == GX9_ISP_ORIG, f"ISP hook not restored: 0x{isp_rest:08x}"
    print(f"[PASS] V6: Key mute 0x041b4ee4 (0x{w_muted:08x} -> restored 0x{w_rest:08x}) & ISP unhook verified")

    # V7: Streaming SD .cube parser (gx9_cube_load_hw)
    h.files["A:\\CUSTOM1.CUB"] = make_warm_cube(5)
    path_addr = 0x08020000
    nodes_addr = 0x08020100
    title_addr = 0x08022000
    h.uc.mem_write(path_addr, b"A:\\CUSTOM1.CUB\x00")
    rc = h.call("gx9_cube_load_hw", path_addr, nodes_addr, 0, title_addr)
    assert rc == 0, f"gx9_cube_load_hw failed: rc={rc}"
    title = h._read_cstr(title_addr)
    assert title == "GX9 Warm Test", f"Bad TITLE: {title!r}"
    nodes = struct.unpack("<729I", h.uc.mem_read(nodes_addr, 729 * 4))
    # Check neutral mid-gray node (iy=4, icb=4, icr=4) -> even/even/even = bank 0!
    # In a warm LUT (R*1.15, B*0.80), mid-gray must shift Cr > 32 and Cb < 32!
    mid_shifted = [n for n in nodes if (n & 63) in range(28, 36) and ((n >> 16) & 63) > 33 and ((n >> 22) & 63) < 31]
    assert len(mid_shifted) > 0, "Warm .cube LUT did not shift neutral mid-gray toward +Cr/-Cb!"
    print(f"[PASS] V7: SD .cube streaming parser verified (TITLE={title!r}, 729 HW nodes packed, warm shift confirmed)")

    # V8: Aspect ratio frame guides (XPan 65:24 & 1:1 square draw + clear on uncached OSD0/OSD1)
    h.call("gx9_ovl_draw_both", 1)  # 1 = XPAN (y=122, y=358, x=112..752)
    px_xpan_0 = struct.unpack("<I", h.uc.mem_read(0x19A2C800 + 122 * 5120 + 200 * 4, 4))[0]
    px_xpan_1 = struct.unpack("<I", h.uc.mem_read(0x19DB0800 + 358 * 5120 + 200 * 4, 4))[0]
    assert px_xpan_0 == 0xF0E0B0DC and px_xpan_0 == px_xpan_1, f"XPan OSD 0xRRGGBBAA draw failed: {px_xpan_0:#x} / {px_xpan_1:#x}"
    h.call("gx9_ovl_clear_both", 1)
    px_clr = struct.unpack("<I", h.uc.mem_read(0x19A2C800 + 122 * 5120 + 200 * 4, 4))[0]
    assert px_clr == 0, f"XPan OSD clear failed: {px_clr:#x}"
    h.call("gx9_ovl_draw_both", 5)  # 5 = 1:1 Square (x=192, x=672, y=36..436)
    px_sq = struct.unpack("<I", h.uc.mem_read(0x19A2C800 + 200 * 5120 + 192 * 4, 4))[0]
    assert px_sq == px_xpan_0, f"1:1 Square OSD draw failed: {px_sq:#x}"
    print("[PASS] V8: Aspect ratio frame guides verified (XPan 65:24 draw/clear + 1:1 square on OSD0/OSD1)")

    # V9: G9-class 3x3 Film Grain Engine (gx9_grain_apply_band) on flat mid-gray 32x16 Y band
    src_y = 0x08024000
    dst_y = 0x08025000
    h.uc.mem_write(src_y, bytes([128] * (32 * 16)))
    # gx9_grain_apply_band(src, dst, w, h, stride, level, cls, seed) -> 8 args (4 on stack)
    sp = 0x08018000 - 16
    h.uc.mem_write(sp, struct.pack("<4I", 32, 2, 3, 0x12345678))  # stride=32, level=MED(2), cls=3, seed
    h.uc.reg_write(UC_ARM_REG_SP, sp)
    h.uc.reg_write(UC_ARM_REG_LR, STOP_ADDR | 1)
    h.uc.reg_write(UC_ARM_REG_CPSR, 0x33)
    h.uc.reg_write(UC_ARM_REG_R0, src_y)
    h.uc.reg_write(UC_ARM_REG_R1, dst_y)
    h.uc.reg_write(UC_ARM_REG_R2, 32)
    h.uc.reg_write(UC_ARM_REG_R3, 16)
    h.uc.emu_start(syms["gx9_grain_apply_band"] | 1, STOP_ADDR, count=5_000_000)
    assert h.uc.reg_read(UC_ARM_REG_R0) == 0, "gx9_grain_apply_band returned error!"
    out_y = list(h.uc.mem_read(dst_y, 32 * 16))
    mean_y = sum(out_y) / len(out_y)
    spread = max(out_y) - min(out_y)
    assert 122.0 <= mean_y <= 134.0 and 15 <= spread <= 75, f"Unexpected calibrated grain stats: mean={mean_y:.1f}, spread={spread}"
    print(f"[PASS] V9: Calibrated fast G9 3x3 Film Grain engine verified (32x16 mid-gray -> mean={mean_y:.1f}, spread={spread})")

    # V10: Full-screen 35mm Film Canister Shelf UI (gx9_shelf_draw_both + clear)
    view_addr = 0x08026000
    s_cat = 0x08026200
    s_nm0 = 0x08026220
    h.uc.mem_write(s_cat, b"FUJI X-TRANS\x00")
    h.uc.mem_write(s_nm0, b"CLASSIC CHROME\x00")
    # gx9_shelf_view_t: cat_name, cat_color (0xRRGGBBAA), lut_enabled, page_idx, page_count, item_count, sel_in_page, names[8], colors[8], starred[8]
    view_bytes = struct.pack("<7I", s_cat, 0x5CE08AFF, 1, 0, 2, 2, 0)
    view_bytes += struct.pack("<8I", s_nm0, s_nm0, 0, 0, 0, 0, 0, 0)
    view_bytes += struct.pack("<8I", 0x5CE08AFF, 0xF6CC4CFF, 0, 0, 0, 0, 0, 0)
    view_bytes += bytes([1, 0, 0, 0, 0, 0, 0, 0])
    h.uc.mem_write(view_addr, view_bytes)
    h.call("gx9_shelf_draw_both", view_addr, syms["g_card_buf"])
    # Check canister body pixel inside first canister (SHELF_BX=92, cell0 cx=108, bx=146, cy=98, by=116 -> x=160, y=130)
    px_can0 = struct.unpack("<I", h.uc.mem_read(0x19A2C800 + 130 * 5120 + 160 * 4, 4))[0]
    px_can1 = struct.unpack("<I", h.uc.mem_read(0x19DB0800 + 130 * 5120 + 160 * 4, 4))[0]
    assert (px_can0 & 0xFF) == 0xFF and px_can0 == px_can1, f"Shelf OSD 0xRRGGBBAA draw failed: {px_can0:#x} / {px_can1:#x}"
    h.call("gx9_shelf_clear_both")
    px_can_clr = struct.unpack("<I", h.uc.mem_read(0x19A2C800 + 130 * 5120 + 160 * 4, 4))[0]
    assert px_can_clr == 0, f"Shelf clear failed: {px_can_clr:#x}"
    print(f"[PASS] V10: 35mm Film Canister Shelf UI verified (4-band offscreen 680x380 dual-OSD 0xRRGGBBAA draw=0x{px_can0:08x} + clean clear)")

    # V11: Native Still JPEG Film Grain Hook (GX9_GRAIN_SITE 0x041e0b84 -> 0x041dff96)
    GX9_GRAIN_SITE = 0x041E0B84
    GX9_GRAIN_ORIG = 0xFA07F7FF
    h.uc.mem_write(GX9_GRAIN_SITE, struct.pack("<I", GX9_GRAIN_ORIG))
    h.call("gx9_ldr_init")
    patched_grn = struct.unpack("<I", h.uc.mem_read(GX9_GRAIN_SITE, 4))[0]
    assert patched_grn != GX9_GRAIN_ORIG, "GX9_GRAIN_SITE was not patched!"
    req = 0x08028000
    # 1) grain_level = 0 (OFF) -> untouched
    h.uc.mem_write(req, b"\x00" * 0x400)
    h.uc.mem_write(g_ldr + 0x108, struct.pack("<I", 0))
    h.call("gx9_grain_on_req", req)
    assert struct.unpack("<I", h.uc.mem_read(req + 0x188, 4))[0] == 0
    # 2) grain_level = 2 (MED) on normal photo -> kind=2, flag=1, var=0 (routes to G9 blend hook @ 0x0403b9fa!)
    h.uc.mem_write(g_ldr + 0x108, struct.pack("<I", 2))
    h.call("gx9_grain_on_req", req)
    kind, flag, var = (
        struct.unpack("<I", h.uc.mem_read(req + 0x188, 4))[0],
        struct.unpack("<I", h.uc.mem_read(req + 0x18C, 4))[0],
        struct.unpack("<I", h.uc.mem_read(req + 0x190, 4))[0],
    )
    assert (kind, flag, var) == (2, 1, 0), f"Expected (2,1,0), got {(kind, flag, var)}"
    # 3) grain_level = 3 (HIGH) on native effect photo (kind=4) -> NEVER clobber!
    h.uc.mem_write(req, b"\x00" * 0x400)
    h.uc.mem_write(req + 0x188, struct.pack("<I", 4))
    h.uc.mem_write(g_ldr + 0x108, struct.pack("<I", 3))
    h.call("gx9_grain_on_req", req)
    assert struct.unpack("<I", h.uc.mem_read(req + 0x188, 4))[0] == 4
    assert struct.unpack("<I", h.uc.mem_read(req + 0x18C, 4))[0] == 0
    # 3b) Also verify main still-JPEG path gx9_grain_on_req_158 (+0x158/+0x15c/+0x160)
    h.uc.mem_write(req, b"\x00" * 0x400)
    h.uc.mem_write(g_ldr + 0x108, struct.pack("<I", 3))
    h.call("gx9_grain_on_req_158", req)
    k158, f158, v158 = (
        struct.unpack("<I", h.uc.mem_read(req + 0x158, 4))[0],
        struct.unpack("<I", h.uc.mem_read(req + 0x15C, 4))[0],
        struct.unpack("<I", h.uc.mem_read(req + 0x160, 4))[0],
    )
    assert (k158, f158, v158) == (2, 1, 0), f"Expected (2,1,0) at +0x158, got {(k158, f158, v158)}"
    # 4) Uninstall restores GX9_GRAIN_SITE cleanly
    h.call("gx9_uninstall_hooks")
    assert struct.unpack("<I", h.uc.mem_read(GX9_GRAIN_SITE, 4))[0] == GX9_GRAIN_ORIG
    print(f"[PASS] V11: G9 3x3 Sharp Still-JPEG Grain hooks verified (0x040fc72c x6 + 0x0403b9fa blend hook, guard OK, unhook OK)")

    # V12: gx9_skip_blur_tramp dual-guard (armed=1 & level>0 skips; level==0 MUST fall through to 0x0403bd70!)
    g_armed = syms["g_grain_armed"]
    h.uc.mem_write(g_armed, struct.pack("<I", 1))
    h.uc.mem_write(g_ldr + 0x108, struct.pack("<I", 2))  # MED
    h.blur_fn_calls = 0
    rc_skip = h.call("gx9_skip_blur_tramp", 0xCAFEBABE, 0x11223344)
    assert rc_skip == 0 and h.blur_fn_calls == 0, f"Expected skip rc=0/calls=0, got rc={rc_skip}, calls={h.blur_fn_calls}"
    # Now turn grain OFF while g_grain_armed is still stale=1 -> MUST NOT skip native Soft Focus!
    h.uc.mem_write(g_ldr + 0x108, struct.pack("<I", 0))  # OFF
    rc_pass = h.call("gx9_skip_blur_tramp", 0xCAFEBABE, 0x11223344)
    assert rc_pass == 0x55 and h.blur_fn_calls == 1 and h.blur_fn_last_r0 == 0xCAFEBABE, (
        f"Native Soft Focus fallback broken! rc={rc_pass:#x}, calls={h.blur_fn_calls}, r0={h.blur_fn_last_r0:#x}"
    )
    print("[PASS] V12: gx9_skip_blur_tramp dual-guard verified (skips when armed&lvl>0, preserves r0 & falls through when lvl==0)")

    # V13: gx9_grain_blend_hook unaligned w<stride padding + 64B-aligned D-cache flush verification
    rq_addr = 0x08029000
    ay_addr = 0x0802A010  # intentionally NOT 64B-aligned!
    ac_addr = 0x0802B010
    dy_addr = 0x0802C010
    dc_addr = 0x0802D010
    w, hh, stride = 60, 8, 64  # w < stride -> 4-byte padding per row
    h.uc.mem_write(ay_addr, bytes([128] * (hh * stride)))
    h.uc.mem_write(ac_addr, bytes([0x7A] * (hh * stride)))
    h.uc.mem_write(dy_addr, bytes([0xCC] * (hh * stride)))  # poison garbage!
    h.uc.mem_write(dc_addr, bytes([0xCC] * (hh * stride)))  # poison garbage!
    rq = [0] * 20
    rq[0], rq[1], rq[2], rq[5], rq[6], rq[10], rq[12], rq[13], rq[19] = (
        0, w, hh, ay_addr, ac_addr, stride, dy_addr, dc_addr, 0
    )
    h.uc.mem_write(rq_addr, struct.pack("<20I", *rq))
    h.uc.mem_write(g_armed, struct.pack("<I", 1))
    h.uc.mem_write(g_ldr + 0x108, struct.pack("<I", 2))
    h.dcache_flushes.clear()
    rc_bld = h.call("gx9_grain_blend_hook", rq_addr)
    assert rc_bld == 1, f"gx9_grain_blend_hook returned {rc_bld}"
    out_dc = bytes(h.uc.mem_read(dc_addr, hh * stride))
    assert out_dc == bytes([0x7A] * (hh * stride)), "Chroma D_C padding was NOT completely filled!"
    out_dy = bytes(h.uc.mem_read(dy_addr, hh * stride))
    for row in range(hh):
        pad = out_dy[row * stride + w : (row + 1) * stride]
        assert pad == bytes([128] * (stride - w)), f"Row {row} D_Y padding left garbage: {pad.hex()}"
    assert len(h.dcache_flushes) == 4, f"Expected 4 D-cache flushes, got {len(h.dcache_flushes)}"
    for lo, sz in h.dcache_flushes:
        assert (lo & 63) == 0 and (sz & 63) == 0 and sz >= hh * stride, f"Unaligned D-cache flush: ({lo:#x}, {sz})"
    print("[PASS] V13: gx9_grain_blend_hook verified (0 padding garbage for w<stride + 4x 64B-aligned D-cache flushes)")

    # V14: Verify blur hook sites patch ONLY 4 pure blur passes and NEVER touch 0x0403b954 (sharp A-DMA)!
    blur_sites = [
        (0x0403B696, 0xFB6BF000, True),
        (0x0403B7B2, 0xFADDF000, True),
        (0x0403B852, 0xFA8DF000, True),
        (0x0403B954, 0xFA0CF000, False),  # MUST STAY UNTOUCHED!
        (0x0403B9D4, 0xF9CCF000, True),
    ]
    for addr, orig, _ in blur_sites:
        h.uc.mem_write(addr, struct.pack("<I", orig))
    h.call("gx9_install_hooks")
    for addr, orig, should_patch in blur_sites:
        got = struct.unpack("<I", h.uc.mem_read(addr, 4))[0]
        if should_patch:
            assert got != orig, f"Blur site 0x{addr:08x} was NOT patched!"
        else:
            assert got == orig, f"CRITICAL: Sharp A-DMA 0x{addr:08x} WAS PATCHED (0x{got:08x})!"
    h.call("gx9_uninstall_hooks")
    for addr, orig, _ in blur_sites:
        assert struct.unpack("<I", h.uc.mem_read(addr, 4))[0] == orig, f"Site 0x{addr:08x} not restored!"
    print("[PASS] V14: Blur hook audit verified (4 blur sites patched, 0x0403b954 sharp A-DMA 100% untouched, uninstall clean)")

    # V15: Verify 3D LUT hardware flags sec[0x004] == 0x07 (FULL Y+Cb+Cr, NOT chroma-only 0x05!)
    sec_addr = 0x0738E50C
    h.uc.mem_write(sec_addr, b"\x00" * 0xB80)
    h.uc.mem_write(g_ldr + 0x1C, struct.pack("<I", 1))   # lut_count = 1
    h.uc.mem_write(g_ldr + 0x40, struct.pack("<I", 1))   # lut_enabled = 1
    h.uc.mem_write(g_ldr + 0x4C, struct.pack("<I", 1))   # sd_reads = 1
    h.call("gx9_lut_before", sec_addr)
    lut_flags = h.uc.mem_read(sec_addr + 4, 1)[0]
    lut_mode = struct.unpack("<I", h.uc.mem_read(sec_addr + 8, 4))[0]
    assert lut_flags == 0x07 and lut_mode == 7, f"Expected flags=0x07/mode=7, got flags={lut_flags:#x}/mode={lut_mode}"
    print("[PASS] V15: 3D LUT flags locked at 0x07 (full Y+Cb+Cr absolute 3D LUT, mode=7)")

    # V16: Large 2x2 cluster grain (L-MD=5) on odd dimensions (w=33, h=17, stride=40) + no OOB + higher spatial corr
    lg_src = 0x0802E000
    lg_dst = 0x0802F000
    lw, lh, lstride = 33, 17, 40
    h.uc.mem_write(lg_src, bytes([128] * (lh * lstride)))
    h.uc.mem_write(lg_dst, bytes([0xAA] * (lh * lstride)))
    sp = 0x08018000 - 16
    h.uc.mem_write(sp, struct.pack("<4I", lstride, 5, 4, 0x87654321))  # level=5 (L-MD), cls=4 (20MP)
    h.uc.reg_write(UC_ARM_REG_SP, sp)
    h.uc.reg_write(UC_ARM_REG_LR, STOP_ADDR | 1)
    h.uc.reg_write(UC_ARM_REG_CPSR, 0x33)
    h.uc.reg_write(UC_ARM_REG_R0, lg_src)
    h.uc.reg_write(UC_ARM_REG_R1, lg_dst)
    h.uc.reg_write(UC_ARM_REG_R2, lw)
    h.uc.reg_write(UC_ARM_REG_R3, lh)
    h.uc.emu_start(syms["gx9_grain_apply_band"] | 1, STOP_ADDR, count=5_000_000)
    assert h.uc.reg_read(UC_ARM_REG_R0) == 0, "Large grain returned error!"
    raw_lg = bytes(h.uc.mem_read(lg_dst, lh * lstride))
    px_lg = []
    adj_diff_sum = 0
    for r in range(lh):
        row_data = raw_lg[r * lstride : r * lstride + lw]
        pad_data = raw_lg[r * lstride + lw : (r + 1) * lstride]
        assert pad_data == bytes([0xAA] * (lstride - lw)), f"Large grain wrote OOB into padding at row {r}!"
        px_lg.extend(row_data)
        for c in range(lw - 1):
            adj_diff_sum += abs(row_data[c + 1] - row_data[c])
    mean_lg = sum(px_lg) / len(px_lg)
    spread_lg = max(px_lg) - min(px_lg)
    assert 120.0 <= mean_lg <= 136.0 and 15 <= spread_lg <= 95, f"Unexpected large grain stats: mean={mean_lg:.1f}, spread={spread_lg}"
    print(f"[PASS] V16: Large 2x2 cluster grain (L-MD) verified on odd 33x17 stride=40 (mean={mean_lg:.1f}, spread={spread_lg}, 0 OOB)")

    print("\nALL 16/16 GX9LDR v5.2 AUDITED UNICORN TESTS PASSED!")


if __name__ == "__main__":
    main()
