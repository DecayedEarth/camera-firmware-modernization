#!/usr/bin/env python3
"""
Phase 0 static firmware inspector for Fujifilm FPUPDATE.DAT files.
Performs zero-risk offline analysis:
  1. File metadata, raw header dump & Fujifilm header field parsing
  2. Bitwise-NOT (XOR 0xFF) decoding & checksum verification
  3. Sliding-window Shannon entropy map (code / compressed / resource segmentation)
  4. Architecture heuristics (ARM / Thumb / FR80 / MIPS / etc. instruction patterns)
  5. Go/No-Go keyword & magic signature scan
"""

from __future__ import annotations

import argparse
import hashlib
import math
import os
import re
import struct
from collections import Counter
from pathlib import Path


def hexdump(data: bytes, base: int = 0, width: int = 16) -> str:
    lines = []
    for off in range(0, len(data), width):
        chunk = data[off : off + width]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{base + off:08x}: {hex_part:<{width * 3}}  |{ascii_part}|")
    return "\n".join(lines)


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def parse_fuji_header(raw: bytes) -> dict:
    """Inspect standard Fujifilm FPUPDATE.DAT header structure."""
    info: dict = {}
    if len(raw) < 0x240:
        return info

    # Standard Fujifilm FPUPDATE.DAT header (FujiHack FujiFirmHeader):
    # 0x000: uint32 hardware_version (LE)
    # 0x004: char   model[0x200] (512 bytes, null-padded ASCII)
    # 0x204: uint32 version_major (LE)
    # 0x208: uint32 version_minor (LE)
    # 0x20C: uint32 checksum (LE)
    # 0x210: uint32 unknown / flags (LE)
    hw_ver = struct.unpack_from("<I", raw, 0x000)[0]
    model_bytes = raw[0x004:0x204]
    model_str = model_bytes.split(b"\x00", 1)[0].decode("ascii", errors="replace")
    ver_maj, ver_min, stored_cksum, unk_210 = struct.unpack_from("<IIII", raw, 0x204)

    info["hw_version"] = hw_ver
    info["model_raw_prefix"] = model_str
    info["version_major"] = ver_maj
    info["version_minor"] = ver_min
    info["stored_checksum"] = stored_cksum
    info["field_0x210"] = unk_210
    info["header_size_guess"] = 0x214

    # Check if raw[0x214:] or raw[0x210:] is bit-flipped
    # Verify common Fujifilm checksum conventions on payload starting at 0x214
    payload_214 = raw[0x214:]
    # Byte sum (mod 2^32) of raw payload & inverted payload
    # Use fast sum via byte frequency histogram
    hist = Counter(payload_214)
    raw_byte_sum = sum(b * c for b, c in hist.items()) & 0xFFFFFFFF
    inv_byte_sum = sum((b ^ 0xFF) * c for b, c in hist.items()) & 0xFFFFFFFF

    # 32-bit LE word sum of payload_214
    n_words = len(payload_214) // 4
    words = struct.unpack_from(f"<{n_words}I", payload_214, 0)
    raw_u32_sum = sum(words) & 0xFFFFFFFF
    inv_u32_sum = sum((w ^ 0xFFFFFFFF) for w in words) & 0xFFFFFFFF

    # Also check header + payload checksums
    info["checksum_tests_from_0x214"] = {
        "raw_byte_sum": hex(raw_byte_sum),
        "inv_byte_sum": hex(inv_byte_sum),
        "raw_u32_le_sum": hex(raw_u32_sum),
        "inv_u32_le_sum": hex(inv_u32_sum),
        "raw_byte_sum_plus_stored": hex((raw_byte_sum + stored_cksum) & 0xFFFFFFFF),
        "inv_byte_sum_plus_stored": hex((inv_byte_sum + stored_cksum) & 0xFFFFFFFF),
        "raw_u32_plus_stored": hex((raw_u32_sum + stored_cksum) & 0xFFFFFFFF),
        "inv_u32_plus_stored": hex((inv_u32_sum + stored_cksum) & 0xFFFFFFFF),
        "payload_len": len(payload_214),
        "payload_len_mod4": len(payload_214) % 4,
    }
    return info


def scan_arm_heuristics(data: bytes) -> dict:
    """Scan for ARM32 LE, Thumb, and ARM vector table / prologue signatures."""
    results: dict = {}

    # 1. ARM32 condition code distribution (top 4 bits of 32-bit LE words):
    # In real ARM32 code, 0xE (AL = always) dominates heavily (typically 60-85%+ of instructions).
    # Sample first 2MB in 64KB blocks to find high-ARM-density regions.
    arm_blocks = []
    block_size = 65536
    for off in range(0, len(data) - block_size + 1, block_size):
        blk = data[off : off + block_size]
        # Every 4th byte (off+3) is top byte of LE u32
        top_bytes = blk[3::4]
        cond_e = sum(1 for b in top_bytes if (b >> 4) == 0xE)
        ratio = cond_e / len(top_bytes)
        # Also count common ARM STMFD SP!, {... LR} -> xx xx 2d e9 (bytes [2]=0x2d, [3]=0xe9)
        stmfd = blk.count(b"\x2d\xe9")
        ldmfd = blk.count(b"\xbd\xe8")  # LDMFD SP!, {... PC}
        if ratio >= 0.45 and (stmfd >= 20 or ldmfd >= 20):
            arm_blocks.append((off, round(ratio, 3), stmfd, ldmfd))

    results["arm32_dense_blocks_count"] = len(arm_blocks)
    results["arm32_dense_blocks_sample"] = [
        {"offset": hex(o), "cond_AL_ratio": r, "stmfd_sp": s, "ldmfd_pc": l}
        for o, r, s, l in arm_blocks[:20]
    ]

    # 2. Thumb PUSH {..., lr} (xx b5) / POP {..., pc} (xx bd)
    thumb_blocks = []
    for off in range(0, len(data) - block_size + 1, block_size):
        blk = data[off : off + block_size]
        # 2-byte aligned check
        odd_bytes = blk[1::2]
        push_lr = odd_bytes.count(0xB5)
        pop_pc = odd_bytes.count(0xBD)
        if push_lr >= 60 and pop_pc >= 40:
            thumb_blocks.append((off, push_lr, pop_pc))
    results["thumb_dense_blocks_count"] = len(thumb_blocks)
    results["thumb_dense_blocks_sample"] = [
        {"offset": hex(o), "push_lr_b5": p, "pop_pc_bd": q}
        for o, p, q in thumb_blocks[:15]
    ]

    # 3. Search for ARM exception vector table pattern:
    # 8 consecutive branches (0xEAxxxxxx) or LDR PC, [PC, #xxx] (0xE59FFxxx)
    vec_hits = []
    for off in range(0, min(len(data), 4 * 1024 * 1024) - 32, 4):
        words = struct.unpack_from("<8I", data, off)
        b_cnt = sum(1 for w in words if (w & 0xFF000000) == 0xEA000000)
        ldr_cnt = sum(1 for w in words if (w & 0xFFFFF000) == 0xE59FF000)
        if b_cnt >= 6 or ldr_cnt >= 6 or (b_cnt + ldr_cnt) >= 7:
            vec_hits.append({"offset": hex(off), "words": [hex(w) for w in words]})
            if len(vec_hits) >= 10:
                break
    results["arm_vector_candidates_first4MB"] = vec_hits
    return results


def scan_magic_signatures(data: bytes) -> dict:
    sigs = {
        "ELF": b"\x7fELF",
        "gzip": b"\x1f\x8b\x08",
        "zlib_789c": b"\x78\x9c",
        "zlib_78da": b"\x78\xda",
        "PNG": b"\x89PNG\r\n\x1a\n",
        "JPEG_JFIF": b"\xff\xd8\xff\xe0",
        "JPEG_EXIF": b"\xff\xd8\xff\xe1",
        "SQLite": b"SQLite format 3\x00",
        "FAT_BS_FAT16": b"FAT16   ",
        "FAT_BS_FAT32": b"FAT32   ",
        "S3_record": b"S315",
        "U-Boot_uImage": b"\x27\x05\x19\x56",
        "SquashFS_le": b"hsqs",
    }
    found = {}
    for name, pat in sigs.items():
        offsets = []
        start = 0
        while True:
            idx = data.find(pat, start)
            if idx == -1:
                break
            offsets.append(hex(idx))
            start = idx + 1
            if len(offsets) >= 10:
                break
        total = data.count(pat)
        if total > 0:
            found[name] = {"total": total, "first_offsets": offsets}
    return found


def scan_keywords(data: bytes, label: str) -> dict:
    categories = {
        "boot_sd_loader": [
            b"FFBOOT", b"FFSYS", b"FM_", b"AUTO_ACT", b"DCAA", b"FPUPDATE",
            b"FWUP", b"hack.bin", b"BOOT.BIN", b"DISKBOOT", b"mujin",
            b"AUTOACT", b"RECOVER", b"RECOVERY", b"UPDATER", b"FIRMUP",
        ],
        "usb_ptp_service_debug": [
            b"ff80", b"FF80", b"usbcont", b"USBCONT", b"EEPROM", b"eeprom",
            b"WT_LOG", b"JIG", b"SERVICE", b"FACTORY", b"UART", b"SERIAL",
            b"CONSOLE", b"DEBUG", b"PTP", b"MTP", b"S3", b"DIAG", b"TESTMODE",
            b"ADJUST", b"CALIB",
        ],
        "rtos_arch_soc": [
            b"uITRON", b"ITRON", b"ThreadX", b"VxWorks", b"FreeRTOS",
            b"Nucleus", b"PRKERNEL", b"NORTi", b"eSOL", b"ARM", b"Milbeaut",
            b"Fujitsu", b"FUJITSU", b"SOCIONEXT", b"EXR", b"F800", b"F770",
            b"FinePix", b"FINEPIX", b"REAL PHOTO", b"WLAN", b"WIFI", b"Wi-Fi",
            b"Atheros", b"Broadcom", b"Marvell", b"Realtek", b"Ralink",
            b"CYW", b"BCM", b"AR6", b"SDIO",
        ],
        "camera_features_isp": [
            b"PROVIA", b"VELVIA", b"ASTIA", b"SEPIA", b"MONOCHROME",
            b"CLASSIC", b"CHROME", b"ACROS", b"FILM", b"RAW", b".RAF",
            b"GAMMA", b"LUT", b"OSD", b"LCD", b"MOVIE", b"H264", b"AVC",
            b"KEY", b"BUTTON", b"DISP",
        ],
    }

    out = {}
    for cat, kws in categories.items():
        cat_hits = {}
        for kw in kws:
            # Case-insensitive regex search with context snippet
            pat = re.compile(re.escape(kw), re.IGNORECASE)
            matches = list(pat.finditer(data))
            if not matches:
                continue
            samples = []
            for m in matches[:6]:
                s = max(0, m.start() - 24)
                e = min(len(data), m.end() + 40)
                ctx = data[s:e]
                printable = "".join(chr(b) if 32 <= b < 127 else "." for b in ctx)
                samples.append({"offset": hex(m.start()), "context": printable})
            cat_hits[kw.decode("ascii")] = {"count": len(matches), "samples": samples}
        out[cat] = cat_hits
    return {label: out}


def entropy_profile(data: bytes, chunk_size: int = 262144) -> list[dict]:
    """Summarize contiguous regions by entropy band (256KB resolution)."""
    bands = []
    for off in range(0, len(data), chunk_size):
        chunk = data[off : off + chunk_size]
        ent = shannon_entropy(chunk)
        if ent < 0.5:
            kind = "zero/pad"
        elif ent < 5.0:
            kind = "low_ent(tables/strings/ui)"
        elif ent < 7.2:
            kind = "med_ent(code/data)"
        else:
            kind = "high_ent(compressed/encrypted/media)"
        if bands and bands[-1]["kind"] == kind:
            bands[-1]["end"] = off + len(chunk)
            bands[-1]["ent_min"] = min(bands[-1]["ent_min"], round(ent, 3))
            bands[-1]["ent_max"] = max(bands[-1]["ent_max"], round(ent, 3))
        else:
            bands.append({
                "start": off,
                "end": off + len(chunk),
                "kind": kind,
                "ent_min": round(ent, 3),
                "ent_max": round(ent, 3),
            })
    for b in bands:
        b["size_kb"] = round((b["end"] - b["start"]) / 1024, 1)
        b["start_hex"] = hex(b["start"])
        b["end_hex"] = hex(b["end"])
    return bands


def main() -> None:
    parser = argparse.ArgumentParser(description="Fujifilm FPUPDATE.DAT Phase 0 inspector")
    parser.add_argument("firmware", type=Path, help="Path to FPUPDATE.DAT")
    parser.add_argument("--extract", type=Path, default=None, help="Output path for decoded (XOR 0xFF) payload")
    parser.add_argument("--json", type=Path, default=None, help="Optional JSON summary output path")
    args = parser.parse_args()

    raw = args.firmware.read_bytes()
    sha256 = hashlib.sha256(raw).hexdigest()
    print(f"=== File: {args.firmware} ===")
    print(f"Size  : {len(raw):,} bytes ({len(raw) / (1024*1024):.2f} MiB)")
    print(f"SHA256: {sha256}\n")

    print("=== Raw Header (0x000..0x240) ===")
    print(hexdump(raw[:0x40], 0x000))
    print("...")
    print(hexdump(raw[0x200:0x260], 0x200))

    hdr = parse_fuji_header(raw)
    print("\n=== Parsed Fuji Header ===")
    for k, v in hdr.items():
        print(f"  {k}: {v}")

    # Decode payload (bitwise NOT = XOR 0xFF) from offset 0x214
    payload_off = 0x214
    payload_raw = raw[payload_off:]
    trans = bytes(b ^ 0xFF for b in range(256))
    payload_inv = payload_raw.translate(trans)

    print(f"\n=== Decoded (XOR 0xFF) Payload Start (file offset {hex(payload_off)}) ===")
    print(hexdump(payload_inv[:0x80], 0x0))

    if args.extract:
        args.extract.parent.mkdir(parents=True, exist_ok=True)
        args.extract.write_bytes(payload_inv)
        print(f"\n[Saved decoded payload to {args.extract}]")

    print("\n=== Entropy Profile (Decoded Payload, 256KB chunks) ===")
    bands = entropy_profile(payload_inv)
    for b in bands:
        print(
            f"  {b['start_hex']:>10} .. {b['end_hex']:<10} ({b['size_kb']:>8.1f} KB) "
            f"[{b['ent_min']:.2f}..{b['ent_max']:.2f}]  {b['kind']}"
        )

    print("\n=== Architecture Heuristics (Decoded Payload) ===")
    arch = scan_arm_heuristics(payload_inv)
    print(f"  ARM32 dense 64KB blocks : {arch['arm32_dense_blocks_count']}")
    for blk in arch["arm32_dense_blocks_sample"][:10]:
        print(f"    {blk}")
    print(f"  Thumb dense 64KB blocks : {arch['thumb_dense_blocks_count']}")
    for blk in arch["thumb_dense_blocks_sample"][:5]:
        print(f"    {blk}")
    print(f"  ARM vector candidates   : {len(arch['arm_vector_candidates_first4MB'])}")
    for v in arch["arm_vector_candidates_first4MB"][:5]:
        print(f"    {v}")

    print("\n=== Magic Signatures (Decoded Payload) ===")
    magics = scan_magic_signatures(payload_inv)
    for name, info in magics.items():
        print(f"  {name:<16}: total={info['total']:<6} first={info['first_offsets'][:5]}")

    print("\n=== Keyword Scan (Decoded Payload) ===")
    kw_inv = scan_keywords(payload_inv, "decoded_xor_ff")
    for cat, hits in kw_inv["decoded_xor_ff"].items():
        print(f"\n  [{cat}]")
        if not hits:
            print("    (no hits)")
        for kw, info in hits.items():
            sample_str = info["samples"][0]["context"] if info["samples"] else ""
            sample_off = info["samples"][0]["offset"] if info["samples"] else ""
            print(f"    {kw:<14} count={info['count']:<5} first@{sample_off:<10} | {sample_str}")

    if args.json:
        import json
        report = {
            "file": str(args.firmware),
            "size": len(raw),
            "sha256": sha256,
            "header": hdr,
            "entropy_bands": bands,
            "arch": arch,
            "magics": magics,
            "keywords": kw_inv,
        }
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"\n[Saved JSON report to {args.json}]")


if __name__ == "__main__":
    main()
