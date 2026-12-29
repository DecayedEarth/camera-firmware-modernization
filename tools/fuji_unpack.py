#!/usr/bin/env python3
"""
Fujifilm FinePix F800EXR (Type-4) FPUPDATE.DAT Unpacker & Phase 0 Go/No-Go Auditor.
- Verifies all 3 outer/inner bitwise-NOT 32-bit byte-sum checksums.
- Scans and decompresses all Method-4 LZSS (2KB window, 0x4000 page) streams.
- Parses inner 0xAAAAFFFF image headers (base address, size, entry point).
- Audits decompressed RTOS binaries for SD boot/script hooks, USB/PTP/Service
  protocols, recovery paths, and observability / modding surfaces.
"""

from __future__ import annotations

import json
import math
import re
import struct
from pathlib import Path

RAW_PATH = Path(r"c:\cursor projects\cameras\firmware\f800exr\v1.02\FPUPDATE.DAT")
WORK_DIR = Path(r"c:\cursor projects\cameras\work\f800exr_v102")


def decompress_method4(buf: bytes | memoryview, start: int = 0) -> tuple[bytes, dict]:
    if len(buf) - start < 20:
        raise ValueError("stream too short")
    unpacked, packed, pages, page_size, method = struct.unpack_from("<5I", buf, start)
    if page_size != 0x4000 or method != 4:
        raise ValueError(f"bad header page_size={hex(page_size)} method={method}")
    if packed < 20 or start + packed > len(buf):
        raise ValueError(f"bad packed size {packed}")
    if pages != math.ceil(packed / 0x4000):
        raise ValueError(f"page count mismatch {pages} vs {math.ceil(packed / 0x4000)}")
    if unpacked == 0 or unpacked > (packed - 20) * 15:
        raise ValueError(f"unpacked size out of bounds: {unpacked}")

    out = bytearray(unpacked)
    pos = start + 20
    end = start + packed
    out_pos = 0
    literals = 0
    matches = 0

    while pos < end:
        cmd = buf[pos]
        pos += 1
        if cmd < 0x80:
            if cmd == 0 or pos + cmd > end or out_pos + cmd > unpacked:
                raise ValueError(f"bad literal len={cmd} at {hex(pos - start)}")
            out[out_pos : out_pos + cmd] = buf[pos : pos + cmd]
            pos += cmd
            out_pos += cmd
            literals += 1
        else:
            if pos >= end:
                raise ValueError("truncated match")
            sec = buf[pos]
            pos += 1
            dist = ((cmd & 0x7F) << 4) | (sec >> 4)
            length = sec & 0x0F
            if dist == 0 or dist > out_pos or length == 0 or out_pos + length > unpacked:
                raise ValueError(f"bad match dist={dist} len={length} out_pos={out_pos}")
            # Fast path when non-overlapping
            if dist >= length:
                out[out_pos : out_pos + length] = out[out_pos - dist : out_pos - dist + length]
                out_pos += length
            else:
                for _ in range(length):
                    out[out_pos] = out[out_pos - dist]
                    out_pos += 1
            matches += 1

    if out_pos != unpacked:
        raise ValueError(f"unpacked size mismatch: got {out_pos}, expected {unpacked}")

    meta = {
        "unpacked_size": unpacked,
        "packed_size": packed,
        "pages": pages,
        "page_size": page_size,
        "method": method,
        "literals": literals,
        "matches": matches,
        "ratio": round(packed / unpacked, 4),
    }
    return bytes(out), meta


def parse_inner_header(data: bytes) -> dict | None:
    if len(data) < 32:
        return None
    vals = struct.unpack_from("<8I", data, 0)
    if vals[0] == 0 and vals[7] == 0xAAAAFFFF:
        return {
            "base": hex(vals[1]),
            "init_size": hex(vals[2]),
            "entry": hex(vals[3]),
            "field4": hex(vals[4]),
            "field5": hex(vals[5]),
            "field6": hex(vals[6]),
        }
    return None


def extract_strings(data: bytes, min_len: int = 4) -> list[tuple[int, str]]:
    pat = re.compile(rb"[\x20-\x7e]{" + str(min_len).encode() + rb",}")
    return [(m.start(), m.group().decode("ascii")) for m in pat.finditer(data)]


def main() -> None:
    WORK_DIR.mkdir(parents=True, exist_ok=True)
    raw = RAW_PATH.read_bytes()
    trans = bytes(b ^ 0xFF for b in range(256))

    # 1. Verify container & all 3 checksums
    hw_ver = struct.unpack_from("<I", raw, 0x000)[0]
    ver_maj, ver_min, ck0, flags = struct.unpack_from("<IIII", raw, 0x204)
    c0_off, c0_len, c1_off, c1_len, ck1, c2_off, c2_len, ck2 = struct.unpack_from("<8I", raw, 0x23C)
    base_data = 0x25C

    c0_dec = raw[base_data + c0_off : base_data + c0_off + c0_len].translate(trans)
    c1_raw = raw[base_data + c1_off : base_data + c1_off + c1_len]
    c2_raw = raw[base_data + c2_off : base_data + c2_off + c2_len]

    ok0 = ((sum(c0_dec) + ck0) & 0xFFFFFFFF) == 0xFFFFFFFF
    ok1 = ((sum(c1_raw) + ck1) & 0xFFFFFFFF) == 0xFFFFFFFF
    ok2 = ((sum(c2_raw) + ck2) & 0xFFFFFFFF) == 0xFFFFFFFF

    print("=== 1. Container & Checksum Integrity ===")
    print(f"  File size  : {len(raw):,} bytes (0x{len(raw):x})  Version: {ver_maj}.{ver_min:02d}  Type: {hw_ver}")
    print(f"  Chunk 0    : file@0x{base_data+c0_off:x} len=0x{c0_len:x} (XOR 0xFF)  cksum=0x{ck0:08x}  OK={ok0}")
    print(f"  Chunk 1    : file@0x{base_data+c1_off:x} len=0x{c1_len:x} (raw)       cksum=0x{ck1:08x}  OK={ok1}")
    print(f"  Chunk 2    : file@0x{base_data+c2_off:x} len=0x{c2_len:x} (raw)       cksum=0x{ck2:08x}  OK={ok2}")

    # 2. Scan ALL Method-4 LZSS streams inside Chunk 0 (decoded)
    print("\n=== 2. Method-4 LZSS Stream Discovery & Decompression ===")
    mark = b"\x00\x40\x00\x00\x04\x00\x00\x00"
    pos = 12
    streams = []
    mv = memoryview(c0_dec)
    while pos + 8 <= len(c0_dec):
        hit = c0_dec.find(mark, pos)
        if hit == -1:
            break
        off = hit - 12
        try:
            decoded, meta = decompress_method4(mv, off)
            inner = parse_inner_header(decoded)
            out_file = WORK_DIR / f"stream_{len(streams):02d}_at_0x{off:06x}.bin"
            out_file.write_bytes(decoded)
            entry_info = {
                "index": len(streams),
                "chunk0_offset": hex(off),
                "file_offset": hex(base_data + off),
                "out_file": str(out_file),
                "meta": meta,
                "inner_header": inner,
            }
            streams.append((entry_info, decoded))
            print(
                f"  [Stream {len(streams)-1:02d}] chunk0@0x{off:06x} (file@0x{base_data+off:06x}) "
                f"packed=0x{meta['packed_size']:x} -> unpacked=0x{meta['unpacked_size']:x} "
                f"({meta['unpacked_size']/1024/1024:.2f} MiB, ratio={meta['ratio']}) inner={inner}"
            )
            pos = off + meta["packed_size"] + 12
        except Exception as exc:
            pos = hit + 1

    # Also scan for ALL 0xAAAAFFFF inner headers inside uncompressed Chunk 0 (Bootloaders/Loaders!)
    print("\n=== 3. Uncompressed 0xAAAAFFFF Modules in Chunk 0 ===")
    aa_pos = 0
    uncomp_mods = []
    while True:
        hit = c0_dec.find(b"\xff\xff\xaa\xaa", aa_pos)
        if hit == -1:
            break
        if hit >= 28:
            inner = parse_inner_header(c0_dec[hit - 28 : hit + 4])
            if inner:
                uncomp_mods.append({"chunk0_offset": hex(hit - 28), "inner": inner})
                print(f"  chunk0@0x{hit-28:06x}: {inner}")
        aa_pos = hit + 4

    # 4. Audit EVERY decompressed stream for Go/No-Go evidence!
    print("\n=== 4. Deep Go/No-Go Audit on Decompressed Main RTOS Streams ===")
    for info, data in streams:
        idx = info["index"]
        print(f"\n==================== STREAM {idx:02d} ({len(data):,} bytes, inner={info['inner_header']}) ====================")
        # Check ARM instructions & MOVW/MOVT count
        stmfd = data.count(b"\x2d\xe9")
        ldmfd = data.count(b"\xbd\xe8")
        # Count MOVW (0xe30.....) & MOVT (0xe34.....) roughly
        movw_cnt = sum(1 for i in range(3, len(data), 4) if data[i] == 0xE3 and (data[i - 1] & 0xF0) == 0x00)
        movt_cnt = sum(1 for i in range(3, len(data), 4) if data[i] == 0xE3 and (data[i - 1] & 0xF0) == 0x40)
        print(f"  ARM stats: STMFD={stmfd}, LDMFD={ldmfd}, MOVW~={movw_cnt}, MOVT~={movt_cnt}")

        strs = extract_strings(data, min_len=4)
        print(f"  Total ASCII strings (len>=4): {len(strs)}")

        # Category A: File paths & SD card files (A:\, B:\, C:\, *.DAT, *.BIN, *.SCR, *.S3, *.LOG, *.TXT, *.INI, *.CFG)
        file_pat = re.compile(
            r"([A-Za-z]:\\[^\x00-\x1f]{1,40}|FFBOOT|FFSYS|AUTO_ACT|DCAA|FPUPDATE|FWUP|"
            r"mujin|usbcont|ff80|WT_LOG|DEBUG|RAWDEBUG|EEPROM|BOOT|RECOVER|UPDATER|FIRMUP|"
            r"\.(BIN|SCR|DAT|LOG|TXT|S3|SCF|RAF|CFG|INI|ELF))",
            re.IGNORECASE,
        )
        file_hits = [(o, s) for o, s in strs if file_pat.search(s)]
        print(f"\n  [A. SD Files / Boot / Script / USB / Debug hits: {len(file_hits)}]")
        seen = set()
        shown = 0
        for o, s in file_hits:
            if s in seen:
                continue
            seen.add(s)
            print(f"    0x{o:06x}: {s[:100]}")
            shown += 1
            if shown >= 120:
                break

        # Category B: AUTO_ACT.SCR / Script command table & Fujifilm diagnostic commands!
        # Look around 'AUTO_ACT', 'mujin', 'WT_LOG', 'usbcont', 'RawDebug', 'KEY_LOG'
        for anchor in [b"AUTO_ACT", b"auto_act", b"mujin", b"WT_LOG", b"usbcont", b"FPUPDATE", b"RawDebug", b"ff80", b"FF80", b"S3", b"EEPROM"]:
            apos = data.find(anchor)
            if apos != -1:
                print(f"\n  [Context around '{anchor.decode()}' @ 0x{apos:06x}]")
                s_lo = max(0, apos - 0x200)
                s_hi = min(len(data), apos + 0x400)
                ctx_strs = extract_strings(data[s_lo:s_hi], min_len=2)
                joined = " | ".join(f"{hex(s_lo+o)}:{st}" for o, st in ctx_strs if sum(c.isalnum() for c in st) >= 2)
                print(f"    {joined[:900]}")

        # Category C: PTP / USB commands & Film Simulation / Video limits
        ptp_pat = re.compile(
            r"(PTP|MTP|USB_|VEND|CMD_|FUNC_|0x9[0-9a-f]{3}|PROVIA|VELVIA|ASTIA|FILM|SIM|"
            r"MONOCHROME|MOVIE_REC|REC_TIME|TIMELAPSE|EXR|KEY_|BTN_|OSD_|DISP_|LCD_)",
            re.IGNORECASE,
        )
        ptp_hits = [(o, s) for o, s in strs if ptp_pat.search(s)]
        print(f"\n  [B. PTP/USB/FilmSim/Video/Key/OSD hits: {len(ptp_hits)} (first 80 unique)]")
        seen2 = set()
        shown2 = 0
        for o, s in ptp_hits:
            if s in seen2 or len(s) > 100:
                continue
            seen2.add(s)
            print(f"    0x{o:06x}: {s}")
            shown2 += 1
            if shown2 >= 80:
                break

    # Save manifest
    manifest = {
        "firmware": str(RAW_PATH),
        "version": f"{ver_maj}.{ver_min:02d}",
        "checksums_ok": {"chunk0": ok0, "chunk1": ok1, "chunk2": ok2},
        "streams": [s[0] for s in streams],
        "uncompressed_modules": uncomp_mods,
    }
    (WORK_DIR / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"\n[Saved manifest to {WORK_DIR / 'manifest.json'}]")


if __name__ == "__main__":
    main()
