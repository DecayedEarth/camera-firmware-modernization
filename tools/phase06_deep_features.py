#!/usr/bin/env python3
"""
Phase 0.6 Deep Probe Part 2 — Concrete Modernization Upgrade Points:
  1. Inspect XPAN / Aspect Ratio tables (field-by-field dump of all 5 tables).
  2. Inspect Video recording limits (1080p/720p dimensions, time limits, H.264 bitrate / MOV module 0x5C0000).
  3. Inspect Wi-Fi / Kasago HTTP / PTP / Socket endpoints in 0x6C0000..0x810000 & stream01 (zero-flash Wi-Fi modernization!).
  4. Inspect ISP register tables (0x600000..0x6BFFFF) & Film Simulation / Color shooting tables.
  5. Inspect usbcont table dispatcher at 0x0104f148 to see how USB opcodes map to the 113 handlers!
"""

from __future__ import annotations

import re
import struct
from pathlib import Path
from phase05_trace_triggers import Image, S0_PATH, S1_PATH, DEC_PATH


def main() -> None:
    s0 = Image("stream00", S0_PATH.read_bytes(), 0x00530400)
    s1 = Image("stream01", S1_PATH.read_bytes(), 0x00D927C0)
    dec = DEC_PATH.read_bytes()
    ui = Image("ui_500k", dec[0x500048:0x5B0000], 0x01220000)
    mov = Image("mov_5c0k", dec[0x5C0048:0x600000], 0x00000000)
    wifi = Image("wifi_6c0k", dec[0x6C0048:0x810000], 0x013E0000)  # approx base for scanning
    all_imgs = [s0, s1, ui]

    # 1. usbcont table dispatcher around 0x0104f148
    print("=== 1. usbcont 113-Entry Table Dispatcher (around 0x0104f148) ===")
    print(s1.dump_disasm(0x0104F0D0, 38, all_imgs))

    # 2. XPAN / Aspect Ratio Tables (dump structured rows!)
    print("\n=== 2. XPAN / Aspect Ratio Dimension Tables ===")
    print("--- Table A: stream01 @ 0x00e7e3a8 (u32 dims) ---")
    for off in range(0x00E7E3A0, 0x00E7E530, 12):
        vals = [s1.read_u32(off + k) for k in range(0, 12, 4)]
        print(f"  0x{off:08x}: {vals[0]:>5} x {vals[1]:<5}  extra=0x{vals[2]:08x}")

    print("\n--- Table B: stream01 @ 0x00f9f218 (u16 stride 0x38, first 6 entries) ---")
    for i in range(6):
        addr = 0x00F9F218 + i * 0x38
        u16s = struct.unpack_from("<28H", s1.data, addr - s1.base)
        print(f"  [{i}] 0x{addr:08x}: {u16s[:16]}")

    print("\n--- Table C: ui_500k @ 0x0122f798 (u16 stride 0x60, first 6 entries) ---")
    for i in range(6):
        addr = 0x0122F798 + i * 0x60
        u16s = struct.unpack_from("<16H", ui.data, addr - ui.base)
        print(f"  [{i}] 0x{addr:08x}: {u16s}")

    # 3. Video Recording Parameters (1920x1080, 1280x720, 640x480, time caps 1740/1799/840/899/600, bitrates)
    print("\n=== 3. Video Parameters & Recording Time Limit Anchors ===")
    vid_pats = [
        ("u16 1920x1080", struct.pack("<HH", 1920, 1080)),
        ("u16 1280x720", struct.pack("<HH", 1280, 720)),
        ("u32 1920x1080", struct.pack("<II", 1920, 1080)),
        ("u32 1280x720", struct.pack("<II", 1280, 720)),
        ("u32 1740(29m)", struct.pack("<I", 1740)),
        ("u32 1799(29m59s)", struct.pack("<I", 1799)),
        ("u32 1800(30m)", struct.pack("<I", 1800)),
        ("u32 840(14m)", struct.pack("<I", 840)),
    ]
    for im in [s0, s1, ui, mov]:
        for nm, pat in vid_pats:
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
                print(f"  [{im.name}] {nm:<18}: {offs}")

    # Also dump all readable strings in mov_5c0k (0x5c0048..0x600000) related to MOV/H264/codec/bitrates
    mov_strs = sorted(set(m.group().decode("ascii") for m in re.finditer(rb"[\x20-\x7e]{4,48}", mov.data)
                          if re.search(rb"[A-Za-z]{3}", m.group())))
    print(f"\n  [mov_5c0k readable strings ({len(mov_strs)}), sample]:")
    print("   ", mov_strs[:45])

    # 4. Wi-Fi / HTTP / PTP / Network Protocol Surface (Zero-Flash Modernization Opportunity!)
    print("\n=== 4. Wi-Fi / HTTP / Socket / PTP Protocol Surface (wifi_6c0k + stream01) ===")
    wifi_strs = [(m.start(), m.group().decode("ascii")) for m in re.finditer(rb"[\x20-\x7e]{4,80}", wifi.data)]
    proto_re = re.compile(
        r"(HTTP|GET |POST |PUT |Content-|Host:|User-Agent|FUJIFILM|/FUJI|ptp|port|socket|"
        r"192\.168\.|dhcp|ssid|wpa|wep|wps|beacon|ap_|uap|server|client|xml|jpeg|jpg|raf|"
        r"geo|gps|location|photo|receiver|camera|app|android|iphone|ios|connect|transfer)",
        re.IGNORECASE,
    )
    seen = set()
    w_hits = []
    for o, st in wifi_strs:
        if proto_re.search(st) and st not in seen:
            seen.add(st)
            w_hits.append((o, st))
    print(f"  Matched {len(w_hits)} unique protocol strings in wifi_6c0k (showing first 85):")
    for o, st in w_hits[:85]:
        print(f"    +0x{o:06x}: {st}")

    # Also check PTP vendor opcodes (0x9000..0x9FFF) in stream01!
    print("\n=== 5. PTP / USB Vendor Opcode Tables in stream01 ===")
    # Standard Fujifilm PTP vendor opcodes include 0x900C, 0x900D, 0x901D, 0x902B, 0xD2xx, etc.
    # Search for PTP GetDeviceInfo (0x1001) + OpenSession (0x1002) + CloseSession (0x1003) table!
    for label, pat in [
        ("u16 1001,1002,1003", struct.pack("<HHH", 0x1001, 0x1002, 0x1003)),
        ("u32 1001,1002,1003", struct.pack("<III", 0x1001, 0x1002, 0x1003)),
        ("u16 1001,1002", struct.pack("<HH", 0x1001, 0x1002)),
    ]:
        for im in [s0, s1, wifi]:
            idx = im.data.find(pat)
            if idx != -1:
                print(f"  [{im.name}] {label} @ 0x{im.base+idx:08x}:")
                if "u16" in label:
                    vals = struct.unpack_from("<48H", im.data, idx)
                    print("   ", [hex(v) for v in vals])
                else:
                    vals = struct.unpack_from("<32I", im.data, idx)
                    print("   ", [hex(v) for v in vals])

    # 6. Inspect ISP register table region 0x600000..0x6BFFFF (what MMIO ranges are touched?)
    print("\n=== 6. ISP / Hardware Register Table Analysis (chunk0 0x600000..0x6BFFFF) ===")
    isp = dec[0x600000:0x6C0000]
    n_pairs = len(isp) // 8
    mmio_hi = {}
    for i in range(n_pairs):
        val, addr = struct.unpack_from("<II", isp, i * 8)
        if 0xF0000000 <= addr <= 0xF0FFFFFF:
            blk = addr & 0xFFFF0000
            mmio_hi[blk] = mmio_hi.get(blk, 0) + 1
    print("  MMIO register writes by 64KB peripheral block:")
    for blk, cnt in sorted(mmio_hi.items()):
        print(f"    0x{blk:08x}: {cnt:>6} register entries")


if __name__ == "__main__":
    main()
