#!/usr/bin/env python3
"""
ARMv7 MOVW/MOVT + Literal Pool XREF scanner & mini-disassembler for F800EXR firmware.
Calibrates exact VMA mapping (whether 0x20-byte inner header is included in base or skipped)
and locates all code references to key Phase 0.5 targets.
"""

from __future__ import annotations

import struct
from pathlib import Path

S0_PATH = Path(r"c:\cursor projects\cameras\work\f800exr_v102\stream_00_at_0x140000.bin")
S1_PATH = Path(r"c:\cursor projects\cameras\work\f800exr_v102\stream_01_at_0x260000.bin")
DEC_PATH = Path(r"c:\cursor projects\cameras\work\f800exr_v102_decoded.bin")


def decode_movw_movt(insn: int) -> tuple[str, int, int] | None:
    """Decode ARM32 MOVW (cond 0011 0000 imm4 Rd imm12) or MOVT (cond 0011 0100 imm4 Rd imm12)."""
    op = (insn >> 20) & 0xFF
    if op == 0x30:
        kind = "MOVW"
    elif op == 0x34:
        kind = "MOVT"
    else:
        return None
    rd = (insn >> 12) & 0xF
    imm16 = (((insn >> 16) & 0xF) << 12) | (insn & 0xFFF)
    return kind, rd, imm16


def scan_movw_movt_refs(data: bytes, vma_base: int, target_vmas: dict[str, int], window: int = 8) -> dict[str, list[tuple[int, int, str]]]:
    """
    Find all MOVW/MOVT pairs (within `window` instructions) that materialize any address in target_vmas.
    Also checks exact +/- 0x20 variants during calibration.
    """
    target_set = set(target_vmas.values())
    vma_to_names: dict[int, list[str]] = {}
    for name, addr in target_vmas.items():
        vma_to_names.setdefault(addr, []).append(name)

    hits: dict[str, list[tuple[int, int, str]]] = {k: [] for k in target_vmas}
    n_words = len(data) // 4
    words = memoryview(data)[: n_words * 4].cast("I")

    # Track recent MOVW per register: reg -> (word_idx, imm16)
    recent_movw: dict[int, tuple[int, int]] = {}
    # Also track recent MOVT per register (in case MOVT precedes MOVW)
    recent_movt: dict[int, tuple[int, int]] = {}

    for i, insn in enumerate(words):
        top = (insn >> 20) & 0xFF
        if top == 0x30:  # MOVW
            rd = (insn >> 12) & 0xF
            imm16 = (((insn >> 16) & 0xF) << 12) | (insn & 0xFFF)
            recent_movw[rd] = (i, imm16)
            if rd in recent_movt and (i - recent_movt[rd][0]) <= window:
                val = (recent_movt[rd][1] << 16) | imm16
                if val in target_set:
                    for nm in vma_to_names[val]:
                        hits[nm].append((vma_base + i * 4, i * 4, f"r{rd}=0x{val:08x} (MOVT+MOVW)"))
        elif top == 0x34:  # MOVT
            rd = (insn >> 12) & 0xF
            imm16 = (((insn >> 16) & 0xF) << 12) | (insn & 0xFFF)
            recent_movt[rd] = (i, imm16)
            if rd in recent_movw and (i - recent_movw[rd][0]) <= window:
                val = (imm16 << 16) | recent_movw[rd][1]
                if val in target_set:
                    for nm in vma_to_names[val]:
                        hits[nm].append((vma_base + i * 4, i * 4, f"r{rd}=0x{val:08x} (MOVW+MOVT)"))
    return hits


def main() -> None:
    s1 = S1_PATH.read_bytes()
    s0 = S0_PATH.read_bytes()
    dec = DEC_PATH.read_bytes()

    # Check exact VMA calibration on Stream 01!
    # inner_header is 32 bytes (0x00..0x1f), base=0x00d927c0, entry=0x00ef6b88
    # If inner_header is at 0x00..0x1f and NOT loaded into RAM (or loaded at base-0x20),
    # then file offset `off` maps to either (base + off) or (base + off - 0x20).
    # Let's test BOTH hypotheses on known unique strings in Stream 01!
    test_offs = {
        "FPUPDATE": 0x18F6F0,
        "T800RS.S3": 0x18F700,
        "auto_act.scr": 0x2BFE68,
        "mujin": 0x2BFE54,
        "RawDebug": 0x130B8C,
        "EEPROMSetting": 0x130B9C,
        "WBManualSetting": 0x130B24,
        "TGKAI_mode": 0x3D6B34,
        "TGKAI_tg": 0x3D6B4C,
        "usbcont": 0x2BDAF0,
        "WT_LOG": 0x2BF66C,
        "FFDB": 0x1C1050,
    }
    base_s1 = 0x00D927C0
    cal_targets = {}
    for k, off in test_offs.items():
        cal_targets[f"{k}_(off)"] = base_s1 + off
        cal_targets[f"{k}_(off-0x20)"] = base_s1 + off - 0x20

    print("=== 1. Calibrating Stream 01 VMA & Finding MOVW/MOVT XREFs ===")
    hits = scan_movw_movt_refs(s1, base_s1 - 0x20, cal_targets, window=12)
    for k, hlist in hits.items():
        if hlist:
            print(f"  {k:<28}: {len(hlist)} hits -> {[(hex(v), hex(o), d) for v, o, d in hlist[:6]]}")

    # Also check entry point of Stream 01 (0x00ef6b88):
    # What instruction is at (0xef6b88 - 0xd927c0) vs (0xef6b88 - 0xd927c0 + 0x20)?
    e_off = 0x00EF6B88 - base_s1
    print("\n=== 2. Entry Point Alignment Verification ===")
    for delta in [0, 0x20]:
        o = e_off + delta
        insns = struct.unpack_from("<4I", s1, o)
        print(f"  Stream01 off=0x{o:06x} (delta=+{hex(delta)}): {[hex(x) for x in insns]}")

    e0_off = 0x005D24CC - 0x00530400
    for delta in [0, 0x20]:
        o = e0_off + delta
        insns = struct.unpack_from("<4I", s0, o)
        print(f"  Stream00 off=0x{o:06x} (delta=+{hex(delta)}): {[hex(x) for x in insns]}")

    # 3. Also calibrate the uncompressed 0x500000..0x5F8000 UI/OSD/FilmSim region!
    # Look at dec[0x500048]: earlier we saw 0x0122fe84 right at dec[0x500048]!
    # And dec[0x500050] was ARM code: MOVW r3, #0xf000; MOVT r3, #0x0162 -> 0x0162f000!
    # Let's check what VMA `dec[0x500048..0x5A0000]` is loaded at by inspecting function pointers in `dec[0x510000]`!
    print("\n=== 3. Calibrating Uncompressed 0x500000 (UI / OSD DEBUG / FILM SIM) ===")
    # Print first 16 u32s at dec[0x500048] and dec[0x510000]
    print("  dec[0x500048..0x500088]:", [hex(x) for x in struct.unpack_from("<16I", dec, 0x500048)])
    # Find string offsets of OSD DEBUG MODE (0x52d638) and FILM SIM (0x5204a8) relative to 0x500048
    # Search MOVW low 12+4 bits for (0x52d638 - 0x500048) & 0xFFFF or 0x52d638 & 0xFFFF inside 0x500000..0x5B0000!
    ui_blob = dec[0x500048:0x5B0000]
    n_ui = len(ui_blob) // 4
    ui_words = memoryview(ui_blob)[: n_ui * 4].cast("I")
    # Collect all MOVW/MOVT 32-bit addresses materialized in UI blob that fall in 0x01200000..0x01300000
    ui_addrs = []
    rmw, rmt = {}, {}
    for i, insn in enumerate(ui_words):
        top = (insn >> 20) & 0xFF
        if top == 0x30:
            rd = (insn >> 12) & 0xF
            imm = (((insn >> 16) & 0xF) << 12) | (insn & 0xFFF)
            rmw[rd] = (i, imm)
            if rd in rmt and i - rmt[rd][0] <= 10:
                ui_addrs.append((i * 4, (rmt[rd][1] << 16) | imm))
        elif top == 0x34:
            rd = (insn >> 12) & 0xF
            imm = (((insn >> 16) & 0xF) << 12) | (insn & 0xFFF)
            rmt[rd] = (i, imm)
            if rd in rmw and i - rmw[rd][0] <= 10:
                ui_addrs.append((i * 4, (imm << 16) | rmw[rd][1]))

    # Check if any materialized address minus string file offset gives a consistent base!
    # OSD DEBUG MODE is at dec offset 0x52d638 -> rel to 0x500048 = 0x2d5f0
    # FILM SIM. is at dec offset 0x5204a8 -> rel to 0x500048 = 0x20460
    # STM Transition Log:( is at dec offset 0x511f08 -> rel to 0x500048 = 0x11ec0
    for target_name, rel_off in [("OSD_DEBUG", 0x2D5F0), ("FILM_SIM", 0x20460), ("STM_LOG", 0x11EC0), ("KEY_LOG", 0x11F38)]:
        matches = [(pos, hex(addr), hex(addr - rel_off)) for pos, addr in ui_addrs if (addr & 0xFFF) == (rel_off & 0xFFF) or (addr & 0xFFF) == ((rel_off + 0x48) & 0xFFF)]
        print(f"  {target_name:<12} low12 matches ({len(matches)}): {matches[:6]}")


if __name__ == "__main__":
    main()
