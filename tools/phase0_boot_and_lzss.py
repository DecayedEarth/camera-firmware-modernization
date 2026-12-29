#!/usr/bin/env python3
"""
Phase 0 Go/No-Go deep check:
  1. Inspect all module headers (0x40000, 0x50000, 0x60000, 0x80000, 0xA0000, 0xE0000, 0x140000, 0x500000, 0x5C0000, 0x6C0000)
  2. Dump ALL interesting ASCII strings from bootloaders (0x40000..0xF0000) and diagnostic/UI modules (0x500000..0x5F8000)
  3. Test Fujifilm LZSS decompression on 0x140000..0x4E0000
  4. Verify exact FPUPDATE.DAT checksum formula
"""

from __future__ import annotations

import re
import struct
from pathlib import Path

RAW_PATH = Path(r"c:\cursor projects\cameras\firmware\f800exr\v1.02\FPUPDATE.DAT")
DEC_PATH = Path(r"c:\cursor projects\cameras\work\f800exr_v102_decoded.bin")


def hexdump(data: bytes, base: int = 0) -> str:
    lines = []
    for off in range(0, len(data), 16):
        chunk = data[off : off + 16]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{base + off:08x}: {hex_part:<48}  |{ascii_part}|")
    return "\n".join(lines)


def extract_strings(data: bytes, base_off: int, min_len: int = 4) -> list[tuple[int, str]]:
    pat = re.compile(rb"[\x20-\x7e]{" + str(min_len).encode() + rb",}")
    return [(base_off + m.start(), m.group().decode("ascii")) for m in pat.finditer(data)]


def find_module_headers(dec: bytes) -> None:
    print("=== 1. Module Header Inspection ===")
    # Check 0x040000..0x800000 for 0x48-offset headers (like 0x80048, 0xA0048) or non-FF/non-00 starts
    probe_offs = [
        0x040000, 0x050000, 0x060000, 0x080000, 0x0A0000,
        0x0E0000, 0x140000, 0x260000, 0x500000, 0x5C0000, 0x6C0000,
    ]
    for off in probe_offs:
        # Find first non-00 / non-FF byte within 0x200
        blk = dec[off : off + 0x200]
        first_nz = next((i for i, b in enumerate(blk) if b not in (0x00, 0xFF)), None)
        print(f"\n--- Region 0x{off:06x} (first non-00/FF at +{hex(first_nz) if first_nz is not None else 'None'}) ---")
        if first_nz is not None:
            start = max(0, (first_nz // 16) * 16)
            print(hexdump(dec[off + start : off + start + 0x60], off + start))


def inspect_boot_strings(dec: bytes) -> None:
    print("\n=== 2. All Strings in Bootloader / IPL / Updater Regions (0x040000..0x100000) ===")
    for name, s, e in [
        ("Region 0x040000..0x070000 (IPL/Boot1?)", 0x040000, 0x070000),
        ("Region 0x080000..0x0A0000 (Loader A @ 0x00040000)", 0x080000, 0x0A0000),
        ("Region 0x0A0000..0x0E0000 (Loader B @ 0x000D0000)", 0x0A0000, 0x0E0000),
        ("Region 0x0E0000..0x100000 (Model/Config/Tables)", 0x0E0000, 0x100000),
    ]:
        strs = extract_strings(dec[s:e], s, min_len=4)
        # Filter out pure noise (require at least 2 letters or path/format chars)
        good = [
            (o, st) for o, st in strs
            if sum(c.isalnum() for c in st) >= 3 and (
                len(st) >= 5 or any(x in st for x in (":", "\\", "/", ".", "_", "%"))
            )
        ]
        print(f"\n--- {name}: {len(good)} strings (showing up to 120) ---")
        for o, st in good[:120]:
            print(f"  0x{o:06x}: {st}")


def inspect_diag_ui_strings(dec: bytes) -> None:
    print("\n=== 3. Diagnostic / Script / Film-Sim / File Strings in 0x500000..0x5F8000 ===")
    strs = extract_strings(dec[0x500000:0x5F8000], 0x500000, min_len=4)
    interesting_re = re.compile(
        r"(script|task|key|log|eep|firm|boot|sd|card|usb|ptp|debug|test|adj|err|fail|"
        r"raw|raf|film|provia|astia|velvia|mono|sepia|lut|gamma|wb|iso|movie|rec|ver|"
        r"auto|dcaa|fpupdate|ffboot|ffsys|s3|uart|com|wifi|wlan|api|menu|osd|disp|"
        r"A:|B:|C:|\\|/|\.bin|\.scr|\.dat|\.log)",
        re.IGNORECASE,
    )
    hits = [(o, st) for o, st in strs if interesting_re.search(st)]
    print(f"  Matched {len(hits)} interesting strings in 0x500000..0x5F8000 (showing up to 140):")
    for o, st in hits[:140]:
        print(f"  0x{o:06x}: {st}")


def inspect_wifi_rtos_strings(dec: bytes) -> None:
    print("\n=== 4. Wi-Fi / iTRON / PTP / SQLite Strings in 0x6C0000..0x810000 ===")
    strs = extract_strings(dec[0x6C0000:0x810000], 0x6C0000, min_len=5)
    interesting_re = re.compile(
        r"(itron|marvell|sdio|wlan|wifi|http|tcp|udp|socket|ptp|mtp|usb|sqlite|sql|"
        r"ver\.|driver|firmware|boot|cmd|debug|log|err|task|api|fuji|f800|dhcp|ip)",
        re.IGNORECASE,
    )
    hits = [(o, st) for o, st in strs if interesting_re.search(st)]
    print(f"  Matched {len(hits)} interesting strings in 0x6C0000..0x810000 (showing first 100):")
    for o, st in hits[:100]:
        print(f"  0x{o:06x}: {st}")


def test_checksum_exact(raw: bytes, dec: bytes) -> None:
    print("\n=== 5. Exact Checksum Formula Discovery ===")
    stored = struct.unpack_from("<I", raw, 0x20C)[0]
    # Note from earlier:
    # fast_byte_sum(dec[0:]) = 0xd34e6e51, + stored (0x2cb3240e) = 0x0001925f!
    # WHOA! Look how close 0xd34e6e51 + 0x2cb3240e is to 0x00000000 (mod 2^32)!!
    # The difference is ONLY 0x1925f (103,007) out of 4.29 billion!!
    # Why is it off by 0x1925f?!
    # Because some bytes at the start or end (e.g., raw[0x214..0x25c] or the tail 0x4ae0020..0x4ae0234!)
    # are NOT bit-flipped or NOT included in the checksum!!
    s_dec_all = sum(dec) & 0xFFFFFFFF
    s_raw_all = sum(raw[0x214:]) & 0xFFFFFFFF
    diff_dec = (s_dec_all + stored) & 0xFFFFFFFF
    print(f"  stored_checksum           = 0x{stored:08x}")
    print(f"  sum(dec) + stored         = 0x{diff_dec:08x} ({diff_dec})")
    # Check what regions sum to ~0x1925f!
    # Wait: tail from 0x4ae0020 to end of dec (532 bytes -> max sum 532*255 = 135,660 = 0x211ec!!)
    # WAIT A SECOND!! 532 bytes * 255 = 0x211ec, and 0x1925f is 103,007 — RIGHT INSIDE [0, 135660]!!
    for cut in [0x4AE0020, 0x4AE0000, 0x4AE01E4, 0x4AE01EC, 0x4AE0048]:
        s_prefix = sum(dec[:cut]) & 0xFFFFFFFF
        rem = (s_prefix + stored) & 0xFFFFFFFF
        print(f"  sum(dec[:0x{cut:x}]) + stored = 0x{rem:08x}  (tail_len={len(dec)-cut})")
    # Also test excluding leading header bytes + tail bytes!
    for start in [0x0, 0x28, 0x48, 0x50]:
        for end in [len(dec), 0x4AE0020, 0x4AE0048, 0x4AE01E4, 0x4AE01EC]:
            s = sum(dec[start:end]) & 0xFFFFFFFF
            rem = (s + stored) & 0xFFFFFFFF
            # Also check if rem == 0 or rem == 0xFFFFFFFF or (s ^ stored) == ...
            if rem < 0x10000 or rem > 0xFFFF0000 or s == stored:
                print(f"  [CLOSE MATCH] dec[0x{start:x}:0x{end:x}]: sum=0x{s:08x}, +stored=0x{rem:08x}, sum==stored:{s==stored}")
    # Also check: what if raw[0x214..0x25C] is NOT inverted, AND tail raw[0x214+0x4AE0020:] is NOT inverted?
    # Look at raw[0x23C..0x25B]:
    # 0x00000000, 0x04ae0020, 0x04ae0020, 0x000001c4, 0xffffb374, 0x04ae01e4, 0x00000008, 0xffffff30
    # Wait: dec[0x4ae0048:0x4ae020c] has length 0x1c4!!
    # Let's check byte sum of raw[0x214+0x4ae0048 : 0x214+0x4ae020c]!!
    t1_raw = raw[0x214 + 0x4AE0048 : 0x214 + 0x4AE020C]
    t1_dec = dec[0x4AE0048 : 0x4AE020C]
    t2_raw = raw[0x214 + 0x4AE020C : 0x214 + 0x4AE0214]
    t2_dec = dec[0x4AE020C : 0x4AE0214]
    print(f"\n  Tail block1 (off 0x4ae0048, len 0x1c4): raw_sum=0x{sum(t1_raw):x}, dec_sum=0x{sum(t1_dec):x}")
    print(f"    raw_sum + 0xffffb374 = 0x{(sum(t1_raw)+0xffffb374)&0xFFFFFFFF:08x}")
    print(f"    dec_sum + 0xffffb374 = 0x{(sum(t1_dec)+0xffffb374)&0xFFFFFFFF:08x}")
    # Wait: what about offset 0x4ae0020 + 0x214 = 0x4ae0234 in raw?
    # In raw[0x240]: start1=0x04ae0020? No, 0x23c=0, 0x240=0x04ae0020 (size of chunk0!),
    # chunk1: start=0x04ae0020, size=0x1c4, checksum=0xffffb374
    # chunk2: start=0x04ae01e4, size=0x8, checksum=0xffffff30!
    # CHECK raw[0x25C + 0x04ae0020 : ...]!! Because 0x25C is where chunk0 starts!!
    # 0x25C + 0x4ae01e4 + 0x8 = 0x4ae0448? Wait: len(raw) = 78,513,224 = 0x4ae0448!!
    print(f"\n  EXACT FILE LENGTH CHECK: 0x25C + 0x4ae01e4 + 0x8 = 0x{0x25C + 0x4ae01e4 + 0x8:x} vs len(raw)=0x{len(raw):x}!!")
    c0_raw = raw[0x25C : 0x25C + 0x4AE0020]
    c1_raw = raw[0x25C + 0x4AE0020 : 0x25C + 0x4AE01E4]
    c2_raw = raw[0x25C + 0x4AE01E4 : 0x25C + 0x4AE01EC]
    # Invert c0, c1, c2
    trans = bytes(b ^ 0xFF for b in range(256))
    c0_inv = c0_raw.translate(trans)
    c1_inv = c1_raw.translate(trans)
    c2_inv = c2_raw.translate(trans)
    print(f"  Chunk0 (0x25C, len 0x4ae0020): raw_sum=0x{sum(c0_raw)&0xFFFFFFFF:08x}, inv_sum=0x{sum(c0_inv)&0xFFFFFFFF:08x}")
    print(f"    inv_sum + stored(0x20C)   = 0x{(sum(c0_inv)+stored)&0xFFFFFFFF:08x}")
    print(f"    raw_sum + stored(0x20C)   = 0x{(sum(c0_raw)+stored)&0xFFFFFFFF:08x}")
    print(f"  Chunk1 (0x4ae027c, len 0x1c4): raw_sum=0x{sum(c1_raw)&0xFFFFFFFF:08x}, inv_sum=0x{sum(c1_inv)&0xFFFFFFFF:08x}")
    print(f"    raw_sum + 0xffffb374      = 0x{(sum(c1_raw)+0xffffb374)&0xFFFFFFFF:08x}")
    print(f"    inv_sum + 0xffffb374      = 0x{(sum(c1_inv)+0xffffb374)&0xFFFFFFFF:08x}")
    print(f"  Chunk2 (0x4ae0440, len 0x8)  : raw_sum=0x{sum(c2_raw)&0xFFFFFFFF:08x}, inv_sum=0x{sum(c2_inv)&0xFFFFFFFF:08x}")
    print(f"    raw_sum + 0xffffff30      = 0x{(sum(c2_raw)+0xffffff30)&0xFFFFFFFF:08x}")
    print(f"    inv_sum + 0xffffff30      = 0x{(sum(c2_inv)+0xffffff30)&0xFFFFFFFF:08x}")
    print("  Chunk2 raw bytes:", c2_raw.hex(), "inv:", c2_inv.hex())
    print("  Full raw[0x214:] checksum check:")
    # What if checksum at 0x20C is -(sum(c0_inv) + sum(c1_raw) + ...)?
    # Let's print the sum of c0_inv + c1_inv + c2_inv vs raw[0x23c..0x25c]
    s_hdr_sub = sum(raw[0x214:0x25C]) & 0xFFFFFFFF
    s_hdr_sub_inv = sum(raw[0x214:0x25C].translate(trans)) & 0xFFFFFFFF
    s_all_inv_chunks = (sum(c0_inv) + sum(c1_inv) + sum(c2_inv)) & 0xFFFFFFFF
    s_mix = (s_hdr_sub + sum(c0_inv) + sum(c1_raw) + sum(c2_raw)) & 0xFFFFFFFF
    print(f"    s_all_inv_chunks + stored = 0x{(s_all_inv_chunks+stored)&0xFFFFFFFF:08x}")
    print(f"    s_mix + stored            = 0x{(s_mix+stored)&0xFFFFFFFF:08x}")
    print(f"    (sum(c0_inv)+sum(c1_raw)+sum(c2_raw)) + stored = 0x{(sum(c0_inv)+sum(c1_raw)+sum(c2_raw)+stored)&0xFFFFFFFF:08x}")
    print(f"    (sum(raw[0x23c:0x25c])+sum(c0_inv)+sum(c1_raw)+sum(c2_raw)) + stored = 0x{(sum(raw[0x23c:0x25c])+sum(c0_inv)+sum(c1_raw)+sum(c2_raw)+stored)&0xFFFFFFFF:08x}")
    print(f"    (sum(raw[0x23c:0x25c])+sum(c0_inv)+sum(c1_inv)+sum(c2_inv)) + stored = 0x{(sum(raw[0x23c:0x25c])+sum(c0_inv)+sum(c1_inv)+sum(c2_inv)+stored)&0xFFFFFFFF:08x}")


def main() -> None:
    raw = RAW_PATH.read_bytes()
    dec = DEC_PATH.read_bytes()
    find_module_headers(dec)
    test_checksum_exact(raw, dec)
    inspect_boot_strings(dec)
    inspect_diag_ui_strings(dec)
    inspect_wifi_rtos_strings(dec)


if __name__ == "__main__":
    main()
