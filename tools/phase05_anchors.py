#!/usr/bin/env python3
"""
Phase 0.5 Part B:
  1. Trace upstream callers of RawDebug/EEPROMSetting (0x00ec2d38), mujin main (0x01051d24),
     T800RS.S3 caller (0x00f24420), and usbcont task (0x0104d83c).
  2. Locate Film Simulation (MONOCHROME+R/Ye/G) table & gating logic.
  3. Locate Aspect Ratio / Crop dimension tables (4608x3456, 4608x3072, 4608x2592 -> XPAN).
  4. Search for Lens Distortion / Chromatic Aberration (CA / Shading) ISP tables.
"""

from __future__ import annotations

import re
import struct
from pathlib import Path

from phase05_trace_triggers import Image, S0_PATH, S1_PATH, DEC_PATH


def find_movw_movt_val(img: Image, target_val: int, window: int = 8) -> list[int]:
    lo16 = target_val & 0xFFFF
    hi16 = (target_val >> 16) & 0xFFFF
    rmw, rmt = {}, {}
    hits = []
    for i, insn in enumerate(img.words):
        op8 = (insn >> 20) & 0xFF
        if op8 == 0x30:
            rd = (insn >> 12) & 0xF
            imm = (((insn >> 16) & 0xF) << 12) | (insn & 0xFFF)
            if imm == lo16:
                rmw[rd] = i
                if rd in rmt and i - rmt[rd] <= window:
                    hits.append(img.base + i * 4)
        elif op8 == 0x34:
            rd = (insn >> 12) & 0xF
            imm = (((insn >> 16) & 0xF) << 12) | (insn & 0xFFF)
            if imm == hi16:
                rmt[rd] = i
                if rd in rmw and i - rmw[rd] <= window:
                    hits.append(img.base + i * 4)
    return hits


def main() -> None:
    s0 = Image("stream00", S0_PATH.read_bytes(), 0x00530400)
    s1 = Image("stream01", S1_PATH.read_bytes(), 0x00D927C0)
    dec = DEC_PATH.read_bytes()
    ui = Image("ui_500k", dec[0x500048:0x5B0000], 0x01220000)
    all_imgs = [s0, s1, ui]

    print("=== 1. Upstream Trigger Chains for Hidden Modes ===")
    # 1a. Who references 0x00783f84 (base struct of RawDebug/EEPROMSetting mode flag at +0x80)?
    for im in all_imgs:
        h = find_movw_movt_val(im, 0x00783F84)
        if h:
            print(f"  0x00783f84 refs in {im.name} ({len(h)}): {[hex(x) for x in h[:12]]}")
    # Who calls 0x00ec2d38 (RawDebug/EEPROMSetting handler)?
    for im in all_imgs:
        c = im.find_callers(0x00EC2D38)
        if c:
            print(f"  0x00ec2d38 callers in {im.name}: {[(k, hex(a)) for k, a in c[:10]]}")
    # Check 0x00ec2d38 start and also check callers of 0x00f24420 (T800RS.S3 wrapper)
    for im in all_imgs:
        c = im.find_callers(0x00F24420)
        if c:
            print(f"  0x00f24420 (T800RS.S3 wrapper) callers in {im.name}: {[(k, hex(a)) for k, a in c[:10]]}")

    # 1b. Disassemble mujin task entry 0x01051d24 (check exact EEPROM byte!)
    print("\n--- mujin task main (0x01051d24) ---")
    print(s1.dump_disasm(0x01051D24, 48, all_imgs))

    # 1c. Find all calls to eeprom_read (0x005d39c4) in stream01 near 0x01050000..0x01053000 (mujin/usbcont) and 0x00ec1000..0x00ec3500 (RawDebug)!
    print("\n--- Calls to eeprom_read (0x005d39c4) in mujin/usbcont/RawDebug/OSD regions ---")
    er_callers_s1 = s1.find_callers(0x005D39C4)
    print(f"  Total eeprom_read callers in stream01: {len(er_callers_s1)}")
    for k, a in er_callers_s1:
        if (0x0104C000 <= a <= 0x01053000) or (0x00EC0000 <= a <= 0x00EC3500) or (0x00F20000 <= a <= 0x00F25000):
            # Look 2 instructions before call to see MOV r0, #imm!
            prev1 = s1.read_u32(a - 4)
            prev2 = s1.read_u32(a - 8)
            print(f"    @0x{a:08x}: prev2=0x{prev2:08x} prev1=0x{prev1:08x}")
            print(s1.dump_disasm(a - 12, 8, all_imgs))

    # 1d. Disassemble usbcont main loop (0x0104d83c)
    print("\n--- usbcont task entry (0x0104d83c) ---")
    print(s1.dump_disasm(0x0104D83C, 42, all_imgs))

    # 2. Film Simulation Menu & MONOCHROME+R/Ye/G analysis
    print("\n=== 2. Film Simulation & Hidden Monochrome Filters (ui_500k) ===")
    # FILM SIM. is at 0x01240460 in ui_500k; dump strings around 0x01240440..0x01240560
    fs_off = 0x01240460 - ui.base
    fs_strs = [(ui.base + fs_off - 0x40 + m.start(), m.group().decode("ascii"))
               for m in re.finditer(rb"[\x20-\x7e]{3,}", ui.data[fs_off - 0x40 : fs_off + 0x140])]
    for a, st in fs_strs:
        print(f"  0x{a:08x}: {st}")
    # Check references to MONOCHROME+R (0x01240490), PROVIA (0x0124046c), ASTIA (0x01240474), Velvia (0x0124047c)
    for nm, vma in [
        ("FILM SIM.", 0x01240460),
        ("PROVIA", 0x0124046C),
        ("ASTIA", 0x01240474),
        ("Velvia", 0x0124047C),
        ("MONOCHROME", 0x01240484),
        ("MONOCHROME+R", 0x01240490),
        ("MONOCHROME+Ye", 0x012404A0),
        ("MONOCHROME+G", 0x012404B0),
        ("SEPIA", 0x012404C0),
    ]:
        h_ui = find_movw_movt_val(ui, vma)
        p_ui = [ui.base + m.start() for m in re.finditer(re.escape(struct.pack("<I", vma)), ui.data)]
        print(f"  {nm:<16} @0x{vma:08x}: MOVW/T={len(h_ui)} {[hex(x) for x in h_ui[:4]]}  PTR={len(p_ui)} {[hex(x) for x in p_ui[:4]]}")

    # 3. Aspect Ratio / Resolution Tables (XPAN anchor!)
    # F800EXR 16MP L sizes:
    #   4:3  -> 4608 x 3456 (0x1200 x 0x0d80)
    #   3:2  -> 4608 x 3072 (0x1200 x 0x0c00)
    #   16:9 -> 4608 x 2592 (0x1200 x 0x0a20)
    #   M 4:3 -> 3264 x 2448 (0x0cc0 x 0x0990)
    #   M 3:2 -> 3264 x 2176 (0x0cc0 x 0x0880)
    #   M 16:9 -> 3264 x 1840 (0x0cc0 x 0x0730)
    print("\n=== 3. Aspect Ratio / Image Dimension Tables (XPAN Crop Anchors) ===")
    patterns = [
        ("u16 4608x3456", struct.pack("<HH", 4608, 3456)),
        ("u16 4608x3072", struct.pack("<HH", 4608, 3072)),
        ("u16 4608x2592", struct.pack("<HH", 4608, 2592)),
        ("u32 4608x3456", struct.pack("<II", 4608, 3456)),
        ("u32 4608x3072", struct.pack("<II", 4608, 3072)),
        ("u32 4608x2592", struct.pack("<II", 4608, 2592)),
        ("u16 3264x1840", struct.pack("<HH", 3264, 1840)),
        ("u32 3264x1840", struct.pack("<II", 3264, 1840)),
    ]
    for im in all_imgs:
        for pname, pat in patterns:
            offs = []
            pos = 0
            while True:
                idx = im.data.find(pat, pos)
                if idx == -1:
                    break
                offs.append(hex(im.base + idx))
                pos = idx + 2
                if len(offs) >= 8:
                    break
            if offs:
                print(f"  [{im.name}] {pname:<15}: {offs}")

    # 4. Chromatic Aberration / Distortion / Lens Optimization / Color Table Strings
    print("\n=== 4. Lens CA / Distortion / Shading / ISP Color Keywords ===")
    ca_re = re.compile(
        rb"(distort|aberr|chrom|shading|vignett|lens|optic|gamma|color|matrix|ccm|"
        rb"velvia|astia|provia|monochr|sepia|sharp|noise|d_range|drange|dynamic|wb_)",
        re.IGNORECASE,
    )
    for im in all_imgs:
        strs = [(im.base + m.start(), m.group().decode("ascii"))
                for m in re.finditer(rb"[\x20-\x7e]{4,48}", im.data)]
        hits = [(a, st) for a, st in strs if ca_re.search(st.encode("ascii"))]
        uniq = []
        seen = set()
        for a, st in hits:
            if st not in seen:
                seen.add(st)
                uniq.append((a, st))
        print(f"  [{im.name}] matched {len(uniq)} unique strings (showing up to 35):")
        for a, st in uniq[:35]:
            print(f"    0x{a:08x}: {st}")


if __name__ == "__main__":
    main()
