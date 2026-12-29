#!/usr/bin/env python3
"""
Phase 0.6 Deep Probe Part 1:
  1. Map the ENTIRE usbcont command jump table (0x0104e26c..0x0104e8f0) and 0x0104d5a8 dispatcher.
  2. Inspect every target function in 0x00f2xxxx called by usbcont (identify READ-ONLY vs WRITE/S3).
  3. Inspect mujin's `EXE_M` and `tp` script commands (can AUTO_ACT.SCR execute memory / testpoints?).
  4. Inspect Film Simulation dispatch code (0x0123f4e8..0x0123f660) in ui_500k.
"""

from __future__ import annotations

import struct
from pathlib import Path
from phase05_trace_triggers import Image, S0_PATH, S1_PATH, DEC_PATH
from phase05_anchors import find_movw_movt_val


def main() -> None:
    s0 = Image("stream00", S0_PATH.read_bytes(), 0x00530400)
    s1 = Image("stream01", S1_PATH.read_bytes(), 0x00D927C0)
    dec = DEC_PATH.read_bytes()
    ui = Image("ui_500k", dec[0x500048:0x5B0000], 0x01220000)
    all_imgs = [s0, s1, ui]

    print("=== 1. Complete usbcont Dispatcher 0x0104d5a8 (opcodes & branches) ===")
    print(s1.dump_disasm(0x0104D5A8, 95, all_imgs))

    print("\n=== 2. Complete usbcont Factory Handler Table around 0x0104e880 ===")
    # Find start & end of contiguous table of pointers into 0x0104xxxx
    t_start = 0x0104E8B0
    while True:
        v = s1.read_u32(t_start - 4)
        if v is not None and 0x0104D000 <= v <= 0x01050000:
            t_start -= 4
        else:
            break
    t_end = 0x0104E8B0
    while True:
        v = s1.read_u32(t_end + 4)
        if v is not None and 0x0104D000 <= v <= 0x01050000:
            t_end += 4
        else:
            break
    n_ent = (t_end - t_start) // 4 + 1
    print(f"  Table range: 0x{t_start:08x} .. 0x{t_end:08x} ({n_ent} entries)")

    # Find who references t_start (or t_start - small offset)
    for probe in [t_start, t_start - 4, t_start - 8]:
        refs = s1.find_callers(probe)
        if refs:
            print(f"  Refs to table 0x{probe:08x}: {[(k, hex(a)) for k, a in refs[:8]]}")

    # Inspect each entry: decode its MOVW/MOVT arg (r0) and BL target!
    for idx in range(n_ent):
        handler = s1.read_u32(t_start + idx * 4)
        # Scan first 10 insns of handler for MOVW/MOVT r0 and BL target
        r0_lo, r0_hi = None, None
        bl_dst = None
        for j in range(10):
            pc = handler + j * 4
            w = s1.read_u32(pc)
            if w is None:
                break
            op8 = (w >> 20) & 0xFF
            rd = (w >> 12) & 0xF
            if op8 == 0x30 and rd == 0:
                r0_lo = (((w >> 16) & 0xF) << 12) | (w & 0xFFF)
            elif op8 == 0x34 and rd == 0:
                r0_hi = (((w >> 16) & 0xF) << 12) | (w & 0xFFF)
            elif ((w >> 25) & 0x7) == 0b101 and ((w >> 24) & 1) == 1:
                imm24 = w & 0xFFFFFF
                if imm24 & 0x800000:
                    imm24 -= 0x1000000
                bl_dst = (pc + 8 + (imm24 << 2)) & 0xFFFFFFFF
                break
        arg_str = ""
        if r0_lo is not None and r0_hi is not None:
            arg_vma = (r0_hi << 16) | r0_lo
            val = s1.read_u32(arg_vma)
            arg_str = f"arg@0x{arg_vma:08x} (u32=0x{val:08x})" if val is not None else f"arg@0x{arg_vma:08x}"
        # Check if target calls eeprom_read (0x5d39c4), eeprom_write (0x5d39e4), or fopen (0x690fa8)
        tags = []
        if bl_dst and s1.contains(bl_dst):
            for k in range(60):
                pc2 = bl_dst + k * 4
                w2 = s1.read_u32(pc2)
                if w2 is None:
                    break
                if ((w2 >> 25) & 0x7) == 0b101 and ((w2 >> 24) & 1) == 1:
                    imm24 = w2 & 0xFFFFFF
                    if imm24 & 0x800000:
                        imm24 -= 0x1000000
                    t2 = (pc2 + 8 + (imm24 << 2)) & 0xFFFFFFFF
                    if t2 == 0x005D39C4:
                        tags.append("EEPROM_RD")
                    elif t2 == 0x005D39E4:
                        tags.append("EEPROM_WR")
                    elif t2 == 0x00690FA8:
                        tags.append("FOPEN")
                    elif t2 == 0x00F21880:
                        tags.append("T800RS.S3")
                if w2 == 0xE8BD8800 or (w2 & 0xFFFF8000) == 0xE8BD8000:
                    break
        print(f"  [{idx:02d}] handler=0x{handler:08x} -> BL {hex(bl_dst) if bl_dst else 'None':<11} {arg_str:<34} {sorted(set(tags))}")

    # Also check what dispatches into t_start (check code right before t_start!)
    print(f"\n--- Code right before table (0x{t_start - 0x60:08x}) ---")
    print(s1.dump_disasm(t_start - 0x60, 24, all_imgs))

    print("\n=== 3. Film Simulation Dispatch Code (ui_500k @ 0x0123f4d0..0x0123f650) ===")
    print(ui.dump_disasm(0x0123F4D0, 96, all_imgs))


if __name__ == "__main__":
    main()
