#!/usr/bin/env python3
r"""
Phase 0.5 ARMv7 mini-disassembler & caller-chain tracer for F800EXR v1.02.
Zero external dependencies (pure Python 3).
Traces trigger conditions for:
  1. RawDebug Mode / EEPROMSetting Mode / WBManualSetting Mode
  2. mujin / A:\DCAA\auto_act.scr
  3. A:\TGKAI\modedata.txt & tgdata.txt
  4. C:\IMFIDX10\T800RS.S3 & A:\FPUPDATE.DAT
  5. OSD DEBUG MODE (0x01220000 module)
"""

from __future__ import annotations

import struct
from pathlib import Path

S0_PATH = Path(r"c:\cursor projects\cameras\work\f800exr_v102\stream_00_at_0x140000.bin")
S1_PATH = Path(r"c:\cursor projects\cameras\work\f800exr_v102\stream_01_at_0x260000.bin")
DEC_PATH = Path(r"c:\cursor projects\cameras\work\f800exr_v102_decoded.bin")

CONDS = ["EQ", "NE", "CS", "CC", "MI", "PL", "VS", "VC", "HI", "LS", "GE", "LT", "GT", "LE", "", "NV"]
REGS = [f"r{i}" for i in range(11)] + ["fp", "ip", "sp", "lr", "pc"]
DP_OPS = ["AND", "EOR", "SUB", "RSB", "ADD", "ADC", "SBC", "RSC", "TST", "TEQ", "CMP", "CMN", "ORR", "MOV", "BIC", "MVN"]


def ror32(val: int, rot: int) -> int:
    rot &= 31
    return ((val >> rot) | (val << (32 - rot))) & 0xFFFFFFFF if rot else val


def fmt_reglist(mask: int) -> str:
    return "{" + ", ".join(REGS[i] for i in range(16) if (mask >> i) & 1) + "}"


def disasm_one(insn: int, pc: int) -> str:
    cond = CONDS[(insn >> 28) & 0xF]
    if (insn >> 28) == 0xF:
        return f".word 0x{insn:08x}"

    # Branch B / BL
    if ((insn >> 25) & 0x7) == 0b101:
        link = (insn >> 24) & 1
        imm24 = insn & 0xFFFFFF
        if imm24 & 0x800000:
            imm24 -= 0x1000000
        target = (pc + 8 + (imm24 << 2)) & 0xFFFFFFFF
        op = "BL" if link else "B"
        return f"{op}{cond:<2} 0x{target:08x}"

    # BX / BLX Rm
    if (insn & 0x0FFFFFF0) == 0x012FFF10:
        return f"BX{cond:<2} {REGS[insn & 0xF]}"
    if (insn & 0x0FFFFFF0) == 0x012FFF30:
        return f"BLX{cond:<1} {REGS[insn & 0xF]}"

    # MOVW / MOVT
    op8 = (insn >> 20) & 0xFF
    if op8 == 0x30:
        rd = (insn >> 12) & 0xF
        imm16 = (((insn >> 16) & 0xF) << 12) | (insn & 0xFFF)
        return f"MOVW{cond} {REGS[rd]}, #0x{imm16:04x}"
    if op8 == 0x34:
        rd = (insn >> 12) & 0xF
        imm16 = (((insn >> 16) & 0xF) << 12) | (insn & 0xFFF)
        return f"MOVT{cond} {REGS[rd]}, #0x{imm16:04x}"

    # Block data transfer LDM / STM (PUSH/POP)
    if ((insn >> 25) & 0x7) == 0b100:
        p = (insn >> 24) & 1
        u = (insn >> 23) & 1
        w = (insn >> 21) & 1
        l = (insn >> 20) & 1
        rn = (insn >> 16) & 0xF
        rl = fmt_reglist(insn & 0xFFFF)
        if rn == 13 and w == 1:
            if l == 0 and p == 1 and u == 0:
                return f"PUSH{cond} {rl}"
            if l == 1 and p == 0 and u == 1:
                return f"POP{cond} {rl}"
        mode = ("D" if u == 0 else "I") + ("B" if p == 1 else "A")
        op = "LDM" if l else "STM"
        return f"{op}{mode}{cond} {REGS[rn]}{'!' if w else ''}, {rl}"

    # Single data transfer LDR/STR immediate
    if ((insn >> 26) & 0x3) == 0b01 and ((insn >> 25) & 1) == 0:
        p = (insn >> 24) & 1
        u = (insn >> 23) & 1
        b = (insn >> 22) & 1
        w = (insn >> 21) & 1
        l = (insn >> 20) & 1
        rn = (insn >> 16) & 0xF
        rd = (insn >> 12) & 0xF
        imm12 = insn & 0xFFF
        sign = "" if u else "-"
        op = ("LDR" if l else "STR") + ("B" if b else "") + cond
        if rn == 15 and p == 1:
            lit = (pc + 8 + (imm12 if u else -imm12)) & 0xFFFFFFFF
            return f"{op} {REGS[rd]}, [pc, #{sign}0x{imm12:x}] ; @0x{lit:08x}"
        if p:
            return f"{op} {REGS[rd]}, [{REGS[rn]}, #{sign}0x{imm12:x}]{'!' if w else ''}"
        return f"{op} {REGS[rd]}, [{REGS[rn]}], #{sign}0x{imm12:x}"

    # Halfword LDRH/STRH immediate
    if (insn & 0x0E400F90) == 0x004000B0:
        u = (insn >> 23) & 1
        l = (insn >> 20) & 1
        rn = (insn >> 16) & 0xF
        rd = (insn >> 12) & 0xF
        imm8 = (((insn >> 8) & 0xF) << 4) | (insn & 0xF)
        sign = "" if u else "-"
        op = ("LDRH" if l else "STRH") + cond
        return f"{op} {REGS[rd]}, [{REGS[rn]}, #{sign}0x{imm8:x}]"

    # Data processing immediate
    if ((insn >> 25) & 0x7) == 0b001:
        opcode = (insn >> 21) & 0xF
        s = (insn >> 20) & 1
        rn = (insn >> 16) & 0xF
        rd = (insn >> 12) & 0xF
        imm = ror32(insn & 0xFF, ((insn >> 8) & 0xF) * 2)
        mnem = DP_OPS[opcode]
        if opcode in (8, 9, 10, 11):
            return f"{mnem}{cond} {REGS[rn]}, #0x{imm:x}"
        if opcode in (13, 15):
            return f"{mnem}{'S' if s else ''}{cond} {REGS[rd]}, #0x{imm:x}"
        return f"{mnem}{'S' if s else ''}{cond} {REGS[rd]}, {REGS[rn]}, #0x{imm:x}"

    # Data processing register (no shift or simple imm shift)
    if ((insn >> 25) & 0x7) == 0b000 and ((insn >> 4) & 1) == 0:
        opcode = (insn >> 21) & 0xF
        s = (insn >> 20) & 1
        rn = (insn >> 16) & 0xF
        rd = (insn >> 12) & 0xF
        rm = insn & 0xF
        sh_amt = (insn >> 7) & 0x1F
        sh_type = ["LSL", "LSR", "ASR", "ROR"][(insn >> 5) & 3]
        sh = f", {sh_type} #{sh_amt}" if sh_amt else ""
        mnem = DP_OPS[opcode]
        if opcode in (8, 9, 10, 11):
            return f"{mnem}{cond} {REGS[rn]}, {REGS[rm]}{sh}"
        if opcode in (13, 15):
            return f"{mnem}{'S' if s else ''}{cond} {REGS[rd]}, {REGS[rm]}{sh}"
        return f"{mnem}{'S' if s else ''}{cond} {REGS[rd]}, {REGS[rn]}, {REGS[rm]}{sh}"

    return f".word 0x{insn:08x}"


class Image:
    def __init__(self, name: str, data: bytes, base: int):
        self.name = name
        self.data = data
        self.base = base
        self.end = base + len(data)
        self.words = memoryview(data)[: (len(data) // 4) * 4].cast("I")

    def contains(self, vma: int) -> bool:
        return self.base <= vma < self.end

    def read_u32(self, vma: int) -> int | None:
        if not self.contains(vma) or vma + 4 > self.end:
            return None
        return struct.unpack_from("<I", self.data, vma - self.base)[0]

    def read_cstr(self, vma: int, max_len: int = 64) -> str | None:
        if not self.contains(vma):
            return None
        off = vma - self.base
        end = self.data.find(b"\x00", off, min(len(self.data), off + max_len))
        if end == -1 or end == off:
            return None
        chunk = self.data[off:end]
        if all(32 <= b < 127 or b in (9, 10, 13) for b in chunk) and len(chunk) >= 2:
            return chunk.decode("ascii")
        return None

    def find_func_start(self, vma: int, max_back: int = 0x1200) -> int:
        off = vma - self.base
        lo = max(0, off - max_back)
        for cur in range(off, lo - 1, -4):
            w = struct.unpack_from("<I", self.data, cur)[0]
            # Standard GCC/ARM prologue: PUSH {..., lr} (0xe92d4xxx or 0xe92d5xxx) or STR fp, [sp, #-4]! (0xe52db004)
            if (w & 0xFFFFF000) == 0xE92D4000 or w == 0xE52DB004 or (w & 0xFFFFF000) == 0xE92D5000:
                return self.base + cur
        return vma

    def find_callers(self, target_vma: int) -> list[int]:
        """Find direct BL/B callers AND MOVW/MOVT or pointer-table references to target_vma."""
        callers = []
        # 1. Direct BL/B
        for i, insn in enumerate(self.words):
            if ((insn >> 25) & 0x7) == 0b101:
                imm24 = insn & 0xFFFFFF
                if imm24 & 0x800000:
                    imm24 -= 0x1000000
                pc = self.base + i * 4
                dst = (pc + 8 + (imm24 << 2)) & 0xFFFFFFFF
                if dst == target_vma:
                    callers.append(("BL/B", pc))
        # 2. Direct 32-bit pointer in tables (e.g. jump tables / task tables / menu tables!)
        pat = struct.pack("<I", target_vma)
        pos = 0
        while True:
            idx = self.data.find(pat, pos)
            if idx == -1:
                break
            callers.append(("PTR", self.base + idx))
            pos = idx + 4
        # 3. MOVW/MOVT materialization
        lo16 = target_vma & 0xFFFF
        hi16 = (target_vma >> 16) & 0xFFFF
        rmw, rmt = {}, {}
        for i, insn in enumerate(self.words):
            op8 = (insn >> 20) & 0xFF
            if op8 == 0x30:
                rd = (insn >> 12) & 0xF
                imm = (((insn >> 16) & 0xF) << 12) | (insn & 0xFFF)
                if imm == lo16:
                    rmw[rd] = i
                    if rd in rmt and i - rmt[rd] <= 8:
                        callers.append(("MOVT+W", self.base + i * 4))
            elif op8 == 0x34:
                rd = (insn >> 12) & 0xF
                imm = (((insn >> 16) & 0xF) << 12) | (insn & 0xFFF)
                if imm == hi16:
                    rmt[rd] = i
                    if rd in rmw and i - rmw[rd] <= 8:
                        callers.append(("MOVW+T", self.base + i * 4))
        return callers

    def dump_disasm(self, start_vma: int, count: int = 45, all_imgs: list[Image] | None = None) -> str:
        lines = []
        reg_lo: dict[int, int] = {}
        reg_hi: dict[int, int] = {}
        for i in range(count):
            pc = start_vma + i * 4
            w = self.read_u32(pc)
            if w is None:
                break
            txt = disasm_one(w, pc)
            note = ""
            op8 = (w >> 20) & 0xFF
            if op8 == 0x30:
                rd = (w >> 12) & 0xF
                reg_lo[rd] = (((w >> 16) & 0xF) << 12) | (w & 0xFFF)
            elif op8 == 0x34:
                rd = (w >> 12) & 0xF
                reg_hi[rd] = (((w >> 16) & 0xF) << 12) | (w & 0xFFF)
                if rd in reg_lo:
                    val = (reg_hi[rd] << 16) | reg_lo[rd]
                    note = f"  ; {REGS[rd]}=0x{val:08x}"
                    if all_imgs:
                        for im in all_imgs:
                            cs = im.read_cstr(val)
                            if cs:
                                note += f' "{cs}"'
                                break
            lines.append(f"  0x{pc:08x}: {w:08x}  {txt}{note}")
        return "\n".join(lines)


def main() -> None:
    s0 = Image("stream00", S0_PATH.read_bytes(), 0x00530400)
    s1 = Image("stream01", S1_PATH.read_bytes(), 0x00D927C0)
    dec = DEC_PATH.read_bytes()
    ui = Image("ui_500k", dec[0x500048:0x5B0000], 0x01220000)
    all_imgs = [s0, s1, ui]

    # Note: In previous run, fuji_xref passed base_s1 - 0x20 to scan_movw_movt_refs so reported VMA was 0x20 low!
    # The true VMA of offset `off` in stream01 is `0x00d927c0 + off`!
    targets = [
        ("RawDebug / EEPROMSetting handler", s1, 0x00D927C0 + 0x12FACC),
        ("mujin task / AUTO_ACT launcher", s1, 0x00D927C0 + 0x2BE628),
        ("auto_act.scr loader", s1, 0x00D927C0 + 0x2BF270),
        ("TGKAI loader", s1, 0x00D927C0 + 0x3D69BC),
        ("T800RS.S3 updater", s1, 0x00D927C0 + 0x18F134),
        ("FPUPDATE updater #1", s1, 0x00D927C0 + 0x18E750),
        ("usbcont task", s1, 0x00D927C0 + 0x2BDAB4),
        ("OSD DEBUG MODE (UI)", ui, 0x01220000 + 176112),
    ]

    for title, img, ref_vma in targets:
        fstart = img.find_func_start(ref_vma)
        print(f"\n==================== {title} ====================")
        print(f"  Ref VMA: 0x{ref_vma:08x}  -> Func start: 0x{fstart:08x} (size_to_ref=0x{ref_vma - fstart:x})")
        # Find callers across s0, s1, ui
        for src_img in all_imgs:
            c = src_img.find_callers(fstart)
            if c:
                print(f"  Callers in {src_img.name}: {[(k, hex(a)) for k, a in c[:12]]}")
                # Also go 1 level higher for first 2 BL/B callers!
                for k, a in c[:3]:
                    if k == "BL/B":
                        pf = src_img.find_func_start(a)
                        print(f"    -> Parent func @ 0x{pf:08x} (around call 0x{a:08x}):")
                        print(src_img.dump_disasm(max(pf, a - 0x40), 28, all_imgs))
        # Disassemble around ref_vma (or from fstart if small)
        dstart = fstart if (ref_vma - fstart) <= 0xA0 else max(fstart, ref_vma - 0x50)
        print(f"  --- Disasm around 0x{dstart:08x} ---")
        print(img.dump_disasm(dstart, 48, all_imgs))


if __name__ == "__main__":
    main()
