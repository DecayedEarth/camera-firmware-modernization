#!/usr/bin/env python3
"""
Fast deep-dive Phase 0 analyzer for Fujifilm F800EXR v1.02 FPUPDATE.DAT.
Runs in a few seconds using vectorized/C-level byte operations.
"""

from __future__ import annotations

import json
import re
import struct
import zlib
from collections import Counter
from pathlib import Path

RAW_PATH = Path(r"c:\cursor projects\cameras\firmware\f800exr\v1.02\FPUPDATE.DAT")
DEC_PATH = Path(r"c:\cursor projects\cameras\work\f800exr_v102_decoded.bin")
OUT_JSON = Path(r"c:\cursor projects\cameras\work\f800exr_phase0_deep.json")


def hexdump(data: bytes, base: int = 0, width: int = 16) -> str:
    lines = []
    for off in range(0, len(data), width):
        chunk = data[off : off + width]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{base + off:08x}: {hex_part:<{width * 3}}  |{ascii_part}|")
    return "\n".join(lines)


def fast_byte_sum(data: bytes) -> int:
    return sum(data) & 0xFFFFFFFF


def fast_u32_sum_le(data: bytes) -> int:
    n = (len(data) // 4) * 4
    return sum(memoryview(data)[:n].cast("I")) & 0xFFFFFFFF


def main() -> None:
    raw = RAW_PATH.read_bytes()
    dec = DEC_PATH.read_bytes()  # raw[0x214:] ^ 0xFF
    print(f"Loaded raw={len(raw):,} bytes, dec={len(dec):,} bytes\n")

    # 1. Decode model IDs from header 0x004..0x204
    model_hex_ascii = raw[0x004:0x204].decode("ascii", errors="replace")
    model_ascii = bytes.fromhex(model_hex_ascii).decode("ascii", errors="replace")
    models = [model_ascii[i : i + 8] for i in range(0, len(model_ascii), 8) if model_ascii[i : i + 8] != "00000000"]
    print("=== 1. Header & Checksum Verification ===")
    hw_ver = struct.unpack_from("<I", raw, 0x000)[0]
    ver_maj, ver_min, stored_cksum, unk_210 = struct.unpack_from("<IIII", raw, 0x204)
    print(f"  hw_version      : {hw_ver}")
    print(f"  version         : {ver_maj}.{ver_min:02d}")
    print(f"  stored_checksum : 0x{stored_cksum:08x}")
    print(f"  field_0x210     : 0x{unk_210:08x}")
    print(f"  model IDs ({len(models):2d})  : {models}")

    # Inspect raw 0x214..0x280 and dec 0x00..0x200
    print("\n--- Raw 0x230..0x270 (container subheader) ---")
    print(hexdump(raw[0x230:0x270], 0x230))
    print("\n--- Decoded 0x040..0x180 (partition table candidate) ---")
    print(hexdump(dec[0x040:0x180], 0x040))

    # Test exact checksum formulas
    # Fujihack formula: checksum = sum of uint32_le (or bytes) across file/payload
    # Notice raw[0x23C..0x25B]:
    sub_fields = struct.unpack_from("<8I", raw, 0x23C)
    print("\n  raw[0x23C..0x25B] as u32 LE:", [hex(x) for x in sub_fields])
    # Check byte sum of raw[0x214:] vs raw[0x264:] vs dec[0x50:] vs raw[0x000:0x20C]+raw[0x210:]
    bs_raw_214 = fast_byte_sum(raw[0x214:])
    bs_dec_0 = fast_byte_sum(dec)
    bs_raw_23c = fast_byte_sum(raw[0x23C:])
    bs_dec_48 = fast_byte_sum(dec[0x48:])
    bs_raw_25c = fast_byte_sum(raw[0x25C:])
    u32_raw_214 = fast_u32_sum_le(raw[0x214:])
    u32_dec_0 = fast_u32_sum_le(dec)
    u32_raw_25c = fast_u32_sum_le(raw[0x25C:])
    u32_dec_48 = fast_u32_sum_le(dec[0x48:])

    # Fujihack known trick: in FPUPDATE.DAT, is checksum = ~(sum of raw bytes/u32) or (0xFFFFFFFF - sum) or u32 sum of inverted?
    # Also check sum of raw[0x214:] with header fields
    hdr_u32_no_ck = (
        struct.unpack_from("<I", raw, 0)[0]
        + fast_u32_sum_le(raw[4:0x20C])
        + struct.unpack_from("<I", raw, 0x210)[0]
    ) & 0xFFFFFFFF
    hdr_bs_no_ck = (fast_byte_sum(raw[0:0x20C]) + fast_byte_sum(raw[0x210:0x214])) & 0xFFFFFFFF

    print(f"  fast_byte_sum(raw[0x214:])            = 0x{bs_raw_214:08x}  (+stored=0x{(bs_raw_214+stored_cksum)&0xFFFFFFFF:08x})")
    print(f"  fast_byte_sum(dec[0x000:])            = 0x{bs_dec_0:08x}  (+stored=0x{(bs_dec_0+stored_cksum)&0xFFFFFFFF:08x})")
    print(f"  fast_byte_sum(raw[0x25c:])            = 0x{bs_raw_25c:08x}  (+stored=0x{(bs_raw_25c+stored_cksum)&0xFFFFFFFF:08x})")
    print(f"  fast_byte_sum(dec[0x048:])            = 0x{bs_dec_48:08x}  (+stored=0x{(bs_dec_48+stored_cksum)&0xFFFFFFFF:08x})")
    print(f"  fast_byte_sum(raw[0x23c:])            = 0x{bs_raw_23c:08x}  (+stored=0x{(bs_raw_23c+stored_cksum)&0xFFFFFFFF:08x})")
    print(f"  fast_byte_sum(hdr_no_ck + raw[214:])  = 0x{(hdr_bs_no_ck+bs_raw_214)&0xFFFFFFFF:08x}  (+stored=0x{(hdr_bs_no_ck+bs_raw_214+stored_cksum)&0xFFFFFFFF:08x})")
    print(f"  fast_byte_sum(hdr_no_ck + dec[0:])    = 0x{(hdr_bs_no_ck+bs_dec_0)&0xFFFFFFFF:08x}  (+stored=0x{(hdr_bs_no_ck+bs_dec_0+stored_cksum)&0xFFFFFFFF:08x})")
    print(f"  u32_sum(raw[0x214:])                  = 0x{u32_raw_214:08x}  (+stored=0x{(u32_raw_214+stored_cksum)&0xFFFFFFFF:08x})")
    print(f"  u32_sum(dec[0x000:])                  = 0x{u32_dec_0:08x}  (+stored=0x{(u32_dec_0+stored_cksum)&0xFFFFFFFF:08x})")
    print(f"  u32_sum(raw[0x25c:])                  = 0x{u32_raw_25c:08x}  (+stored=0x{(u32_raw_25c+stored_cksum)&0xFFFFFFFF:08x})")
    print(f"  u32_sum(dec[0x048:])                  = 0x{u32_dec_48:08x}  (+stored=0x{(u32_dec_48+stored_cksum)&0xFFFFFFFF:08x})")
    print(f"  u32_sum(hdr_no_ck + raw[214:])        = 0x{(hdr_u32_no_ck+u32_raw_214)&0xFFFFFFFF:08x}  (+stored=0x{(hdr_u32_no_ck+u32_raw_214+stored_cksum)&0xFFFFFFFF:08x})")
    # Check inner subheader checksum: raw[0x24C] = 0xffffb374, raw[0x258] = 0xffffff30
    # Wait! What is sum of raw[0x25C:0x25C+0x1C4]?!
    sec_tbl = raw[0x25C : 0x25C + 0x1C4]
    print(f"  subhdr sum test: byte_sum(raw[0x25C:0x420]) = 0x{fast_byte_sum(sec_tbl):08x}, +0xffffb374 = 0x{(fast_byte_sum(sec_tbl)+0xffffb374)&0xFFFFFFFF:08x}")
    print(f"  subhdr sum test: u32_sum(raw[0x25C:0x420])  = 0x{fast_u32_sum_le(sec_tbl):08x}, +0xffffb374 = 0x{(fast_u32_sum_le(sec_tbl)+0xffffb374)&0xFFFFFFFF:08x}")
    sec_tbl_dec = dec[0x48 : 0x48 + 0x1C4]
    print(f"  subhdr sum test: byte_sum(dec[0x48:0x20c])  = 0x{fast_byte_sum(sec_tbl_dec):08x}, +0xffffb374 = 0x{(fast_byte_sum(sec_tbl_dec)+0xffffb374)&0xFFFFFFFF:08x}")
    # And what about the 8 bytes at 0x250 + 0x254? Or 0x23C..0x258?
    hdr_23c_258 = raw[0x23C:0x258]
    print(f"  subhdr 0x23C..0x258 byte_sum = 0x{fast_byte_sum(hdr_23c_258):08x}, +0xffffff30 = 0x{(fast_byte_sum(hdr_23c_258)+0xffffff30)&0xFFFFFFFF:08x}")

    # 2. Check the tail of the file! Look at 0x04ae01e4 + 0x264 or 0x04ae0020!
    print("\n=== 2. Check Internal Partition / Trailer Table ===")
    # In raw[0x240]: 0x04ae0020, 0x04ae0020, 0x1c4, 0xffffb374, 0x04ae01e4, 0x8, 0xffffff30
    # Wait: 0x04ae0020 is almost the entire file size! Let's inspect dec[0x4ae0020:] and raw[0x214+0x4ae0020:]!
    tail_off = 0x4AE0020
    print(f"  dec tail at 0x{tail_off:x} (len={len(dec)-tail_off}):")
    print(hexdump(dec[tail_off : tail_off + 0x100], tail_off))
    print(f"  raw tail at 0x{0x214+tail_off:x}:")
    print(hexdump(raw[0x214 + tail_off : 0x214 + tail_off + 0x100], 0x214 + tail_off))

    # Also check dec[0x48:0x260] — look at the structure after 0x00FFAA55 0x01234567 0x89ABCDEF
    print("\n--- Decoded 0x048..0x260 as u32 LE ---")
    words_48 = struct.unpack_from("<134I", dec, 0x48)
    for i in range(0, 80, 4):
        off = 0x48 + i * 4
        print(f"  0x{off:04x}: " + "  ".join(f"0x{w:08x}" for w in words_48[i : i + 4]))

    # 3. Compare 0x80000 and 0xA0000!
    print("\n=== 3. Compare 0x80000 vs 0xA0000 (Dual Bootloader?) ===")
    blk_80 = dec[0x80000:0xA0000]
    blk_a0 = dec[0xA0000:0xC0000]
    diffs = sum(1 for a, b in zip(blk_80, blk_a0) if a != b)
    print(f"  128KB diff count between dec[0x80000..0xa0000] and dec[0xa0000..0xc0000]: {diffs} / {len(blk_80)} bytes")
    print("  dec[0x80000..0x80060]:")
    print(hexdump(dec[0x80000:0x80060], 0x80000))
    print("  dec[0xa0000..0xa0060]:")
    print(hexdump(dec[0xA0000:0xA0060], 0xA0000))
    # Also check 0x00000..0x80000 for where non-zero code/tables live
    print("\n--- Non-zero 0x10000 (64KB) blocks in first 10MB ---")
    for off in range(0, 0xA00000, 0x10000):
        blk = dec[off : off + 0x10000]
        nz = len(blk) - blk.count(0) - blk.count(0xFF)
        stmfd = blk.count(b"\x2d\xe9")
        ldmfd = blk.count(b"\xbd\xe8")
        if nz > 0:
            first_4 = struct.unpack_from("<4I", blk, 0)
            print(f"  0x{off:06x}: nz={nz:5d}  stmfd={stmfd:3d} ldmfd={ldmfd:3d}  head={[hex(x) for x in first_4]}")

    # 4. Fast Go/No-Go Keyword Scan (case-insensitive single-pass regex!)
    print("\n=== 4. Fast Go/No-Go Keyword Scan (Full 75MB Decoded + Raw Header) ===")
    keyword_groups = {
        "boot_sd_loader": [
            "FFBOOT", "FFSYS", "FM_EXR", "AUTO_ACT", "DCAA", "FPUPDATE",
            "FWUP", "hack.bin", "DISKBOOT", "mujin", "AUTOACT", "RECOVERY",
            "RECOVER", "UPDATER", "FIRMUP", "BOOTROM", "BOOTLOAD", "SD_BOOT",
            "LOAD_BIN", "AUTOEXEC", "SCRIPT",
        ],
        "usb_ptp_service_debug": [
            "ff80", "usbcont", "EEPROM", "WT_LOG", "JIG", "SERVICE",
            "FACTORY", "UART", "SERIAL", "CONSOLE", "DEBUG", "PTP_",
            "MTP", "DIAG", "TESTMODE", "ADJUST", "CALIB", "S315",
            "printf", "syslog", "dprintf", "trace", "LOG_",
        ],
        "rtos_arch_soc": [
            "uITRON", "ITRON", "ThreadX", "VxWorks", "FreeRTOS",
            "Nucleus", "PRKERNEL", "NORTi", "eSOL", "Milbeaut",
            "FUJITSU", "SOCIONEXT", "F800EXR", "F770EXR", "FinePix",
            "WLAN", "WIFI", "Wi-Fi", "Atheros", "Broadcom", "Marvell",
            "Realtek", "Ralink", "AR600", "BCM43", "SDIO", "ARM9", "ARM11",
        ],
        "camera_features_isp": [
            "PROVIA", "VELVIA", "ASTIA", "SEPIA", "MONOCHROME",
            "CLASSIC", "CHROME", "ACROS", "PRO NEG", "FILM",
            ".RAF", "GAMMA", "3DLUT", "LUT", "OSD", "MOVIE",
            "H264", "TIMELAPSE", "INTERVAL", "PEAKING", "HISTOGRAM",
        ],
    }

    all_hits = {}
    dec_lower = dec.lower()
    for group, kws in keyword_groups.items():
        print(f"\n  [{group}]")
        group_hits = {}
        for kw in kws:
            pat = kw.encode("ascii").lower()
            cnt = dec_lower.count(pat)
            if cnt == 0:
                continue
            samples = []
            pos = 0
            for _ in range(5):
                idx = dec_lower.find(pat, pos)
                if idx == -1:
                    break
                s = max(0, idx - 20)
                e = min(len(dec), idx + len(pat) + 44)
                ctx = "".join(chr(b) if 32 <= b < 127 else "." for b in dec[s:e])
                samples.append({"offset": hex(idx), "context": ctx})
                pos = idx + len(pat)
            group_hits[kw] = {"count": cnt, "samples": samples}
            print(f"    {kw:<14} count={cnt:<6} first@{samples[0]['offset']:<10} | {samples[0]['context']}")
        all_hits[group] = group_hits

    # 5. Magic signatures in decoded payload
    print("\n=== 5. Magic Signatures (Decoded Payload) ===")
    magics = {
        "ELF": b"\x7fELF",
        "gzip": b"\x1f\x8b\x08",
        "zlib_789c": b"\x78\x9c",
        "zlib_78da": b"\x78\xda",
        "PNG": b"\x89PNG\r\n\x1a\n",
        "JPEG_EXIF": b"\xff\xd8\xff\xe1",
        "JPEG_JFIF": b"\xff\xd8\xff\xe0",
        "SQLite": b"SQLite format 3\x00",
        "FAT16": b"FAT16   ",
        "FAT32": b"FAT32   ",
        "FUJI_MAGIC_55AAFF00": b"\x55\xaa\xff\x00\x67\x45\x23\x01",
    }
    magic_hits = {}
    for name, pat in magics.items():
        cnt = dec.count(pat)
        if cnt:
            offs = []
            pos = 0
            for _ in range(8):
                idx = dec.find(pat, pos)
                if idx == -1:
                    break
                offs.append(hex(idx))
                pos = idx + 1
            magic_hits[name] = {"count": cnt, "first": offs}
            print(f"  {name:<22} count={cnt:<6} first={offs}")

    OUT_JSON.write_text(
        json.dumps({"models": models, "keywords": all_hits, "magics": magic_hits}, indent=2),
        encoding="utf-8",
    )
    print(f"\n[Saved deep scan JSON to {OUT_JSON}]")


if __name__ == "__main__":
    main()
