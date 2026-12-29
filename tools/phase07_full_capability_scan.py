#!/usr/bin/env python3
"""
Phase 0.7 Full Capability & Modernization Anchor Scanner for F800EXR (v1.02).
Probes binary evidence across 8 modernization domains inspired by
FujiMod, FujiHack, CHDK, Magic Lantern, OpenMemories, and Nikon Hacker:
  1. ISO table (100..12800) & Auto-ISO / RAW-at-high-ISO constraints
  2. Shutter speed / Long-exposure limits & AE Bracketing steps
  3. Zoom step table (4.6mm..92.0mm / 25mm..500mm) & MF / Snap Focus hooks
  4. Built-in Advanced Filters (Soft Focus / Toy Camera / Pop / Miniature DSP operators)
  5. JPEG compression / target size tables & H.264 video bitrates / audio params
  6. LiveView / Histogram / OSD / Grid / Custom Mode (C) / Language tables
  7. PTP DeviceProperties (around 0x00ef1aac) & Wi-Fi remote capabilities
  8. Internal 30MB+ Landmark / POI database structure (reclaimable / customizable storage)
"""

from __future__ import annotations

import re
import struct
from pathlib import Path

S0_PATH = Path(r"c:\cursor projects\cameras\work\f800exr_v102\stream_00_at_0x140000.bin")
S1_PATH = Path(r"c:\cursor projects\cameras\work\f800exr_v102\stream_01_at_0x260000.bin")
DEC_PATH = Path(r"c:\cursor projects\cameras\work\f800exr_v102_decoded.bin")


def find_all(data: bytes, pat: bytes, base: int = 0, limit: int = 8) -> list[str]:
    out = []
    pos = 0
    while len(out) < limit:
        idx = data.find(pat, pos)
        if idx == -1:
            break
        out.append(hex(base + idx))
        pos = idx + 2
    return out


def main() -> None:
    s0 = S0_PATH.read_bytes()
    s1 = S1_PATH.read_bytes()
    dec = DEC_PATH.read_bytes()
    ui = dec[0x500048:0x5B0000]
    mov = dec[0x5C0048:0x600000]

    b_s0, b_s1, b_ui = 0x00530400, 0x00D927C0, 0x01220000

    # 1. ISO Tables (100, 200, 400, 800, 1600, 3200, 6400, 12800) & 1/3-stop ISOs (125, 160, 250, 320...)
    print("=== 1. ISO Sensitivity Tables (100..12800 & 1/3-stop 100,125,160,200) ===")
    iso_1stop_u16 = struct.pack("<8H", 100, 200, 400, 800, 1600, 3200, 6400, 12800)
    iso_1stop_u32 = struct.pack("<8I", 100, 200, 400, 800, 1600, 3200, 6400, 12800)
    iso_3rd_u16 = struct.pack("<7H", 100, 125, 160, 200, 250, 320, 400)
    iso_3rd_u32 = struct.pack("<7I", 100, 125, 160, 200, 250, 320, 400)
    for nm, blob, base in [("s0", s0, b_s0), ("s1", s1, b_s1), ("ui", ui, b_ui)]:
        for pnm, pat in [("1stop_u16", iso_1stop_u16), ("1stop_u32", iso_1stop_u32), ("1/3stop_u16", iso_3rd_u16), ("1/3stop_u32", iso_3rd_u32)]:
            h = find_all(blob, pat, base)
            if h:
                print(f"  [{nm}] {pnm:<12}: {h}")

    # 2. Focal Length / Step Zoom Tables
    # F800EXR lens: f = 4.6 - 92.0 mm (equiv 25 - 500 mm)!
    # Check 46..920 (tenths of mm) or 460..9200 (hundredths of mm) or 25..500!
    print("\n=== 2. Zoom / Focal Length & Focus Tables (f=4.6-92.0mm / 25-500mm equiv) ===")
    for nm, blob, base in [("s0", s0, b_s0), ("s1", s1, b_s1), ("ui", ui, b_ui)]:
        for pnm, pat in [
            ("u16 46..920 check (46)", struct.pack("<H", 46)),
            ("u16 460,9200", struct.pack("<HH", 460, 9200)),
            ("u32 460..9200 (460)", struct.pack("<I", 460)),
        ]:
            pass
        # Search for arrays starting with 46 (4.6mm) and ending near 920 (92.0mm), or 460..9200!
        # Let's scan u16 sequence monotonic from 46 to 920 within 64 entries:
        u16s = memoryview(blob)[: (len(blob) // 2) * 2].cast("H")
        zoom_tables = []
        i = 0
        while i < len(u16s) - 16:
            if u16s[i] in (46, 460, 25):
                target_end = {46: 920, 460: 9200, 25: 500}[u16s[i]]
                seq = [u16s[i]]
                for j in range(1, 55):
                    v = u16s[i + j]
                    if seq[-1] < v <= target_end:
                        seq.append(v)
                        if v == target_end:
                            break
                    elif v == seq[-1]:
                        continue
                    else:
                        break
                if seq[-1] == target_end and len(seq) >= 8:
                    zoom_tables.append((hex(base + i * 2), len(seq), seq[:10] + ["..."] + seq[-4:]))
                    i += len(seq)
                    continue
            i += 1
        if zoom_tables:
            print(f"  [{nm}] Monotonic Zoom Step Tables found ({len(zoom_tables)}):")
            for off, ln, preview in zoom_tables[:6]:
                print(f"    @{off} ({ln} steps): {preview}")

    # 3. Shutter Speed Table (8s..1/2000s) & Bracketing (±1/3, ±2/3, ±1EV)
    print("\n=== 3. Shutter Speed, Long Exposure & Bracketing Strings/Tables ===")
    exp_re = re.compile(
        rb"(1/2000|1/4000|1/1000|BKT|BRACKET|AUTO ISO|MIN\.|SHUTTER|LONG EXP|"
        rb"BULB|6400|12800|3200|1600|1EV|1/3EV|2/3EV|HIGHLIGHT|SHADOW|TONE|"
        rb"DYNAMIC RANGE|DR100|DR200|DR400|DR800|EXR)",
        re.IGNORECASE,
    )
    for nm, blob, base in [("ui", ui, b_ui), ("s0", s0, b_s0), ("s1", s1, b_s1)]:
        hits = []
        seen = set()
        for m in re.finditer(rb"[\x20-\x7e]{3,42}", blob):
            st = m.group().decode("ascii")
            if exp_re.search(m.group()) and st not in seen:
                seen.add(st)
                hits.append((hex(base + m.start()), st))
        print(f"  [{nm}] Exposure/DR/Bracketing strings ({len(hits)}, sample 30):")
        for o, st in hits[:30]:
            print(f"    {o}: {st}")

    # 4. Built-in Advanced Filters (Adv. Filter DSP operators!) & Playback Retouch tools
    print("\n=== 4. Built-in Advanced Filters & In-Camera Image Processing Tools ===")
    flt_re = re.compile(
        rb"(TOY CAMERA|MINIATURE|POP COLOR|HIGH-KEY|HIGH KEY|LOW-KEY|SOFT FOCUS|"
        rb"PARTIAL COLOR|CROSS SCREEN|DYNAMIC TONE|ADV\.|FILTER|CROP|TRIM|RESIZE|"
        rb"ROTATE|RED EYE|REDEYE|PHOTOBOOK|SLIDESHOW|HISTOGRAM|SILENT|SOUND|BEEP|"
        rb"LANGUAGE|CUSTOM|RESET|FORMAT|POWER SAVE|QUICK|START|LANDMARK|GPS|GEOTAG)",
        re.IGNORECASE,
    )
    for nm, blob, base in [("ui", ui, b_ui), ("s1", s1, b_s1), ("s0", s0, b_s0)]:
        hits = []
        seen = set()
        for m in re.finditer(rb"[\x20-\x7e]{4,44}", blob):
            st = m.group().decode("ascii")
            if flt_re.search(m.group()) and st not in seen and not st.isupper() or (flt_re.search(m.group()) and len(st) < 28 and st not in seen):
                seen.add(st)
                hits.append((hex(base + m.start()), st))
        print(f"  [{nm}] Filter/Playback/System menu strings ({len(hits)}, sample 40):")
        for o, st in hits[:40]:
            print(f"    {o}: {st}")

    # 5. PTP DeviceInfo & DeviceProperties Table around stream01 @ 0x00ef1aac
    print("\n=== 5. PTP Supported Operations, Events & DeviceProperties (stream01 @ 0x00ef1a80..0x00ef1c20) ===")
    off_ptp = 0x00EF1A80 - b_s1
    u16_ptp = struct.unpack_from("<160H", s1, off_ptp)
    for row in range(0, 160, 16):
        addr = 0x00EF1A80 + row * 2
        vals = " ".join(f"{v:04x}" for v in u16_ptp[row : row + 16])
        print(f"  0x{addr:08x}: {vals}")

    # 6. H.264 Video Bitrate & Audio Codec Constants (search 8..25 Mbps & 48000/44100/32000 Hz)
    print("\n=== 6. Video Bitrate & Audio Sample Rate Candidates ===")
    for nm, blob, base in [("mov", mov, 0), ("s0", s0, b_s0), ("s1", s1, b_s1)]:
        # Search for common bitrates in bps (e.g. 10_000_000 .. 25_000_000 round numbers) & audio 48000/44100/16000
        u32s = memoryview(blob)[: (len(blob) // 4) * 4].cast("I")
        br_hits = []
        for idx, val in enumerate(u32s):
            if val in (
                8000000, 9000000, 10000000, 12000000, 13000000, 14000000,
                15000000, 16000000, 17000000, 18000000, 20000000, 24000000,
                8 * 1024 * 1024, 12 * 1024 * 1024, 16 * 1024 * 1024, 20 * 1024 * 1024,
            ):
                br_hits.append((hex(base + idx * 4), val))
        au_hits = []
        for sr in (48000, 44100, 32000, 22050, 16000, 11025):
            c = blob.count(struct.pack("<I", sr))
            if c:
                au_hits.append((sr, c))
        if br_hits or au_hits:
            print(f"  [{nm}] Bitrate candidates: {br_hits[:12]} | Audio sample rates: {au_hits}")

    # 7. Standard JPEG Quantization Table check (luminance zigzag/natural starts with 16,11,10,16 or scaled)
    print("\n=== 7. JPEG Quantization Tables & Target Size Anchors ===")
    std_q50_prefix = bytes([16, 11, 10, 16, 24, 40, 51, 61])
    std_q50_zz = bytes([16, 11, 12, 14, 12, 10, 16, 14])
    for nm, blob, base in [("mov", mov, 0), ("s0", s0, b_s0), ("s1", s1, b_s1)]:
        h1 = find_all(blob, std_q50_prefix, base)
        h2 = find_all(blob, std_q50_zz, base)
        if h1 or h2:
            print(f"  [{nm}] Std JPEG Q50 table: natural={h1} zigzag={h2}")

    # 8. Internal 30MB+ Partition Map (0x800000..0x4AE0000 in Chunk 0) — what exactly occupies the 75MB?
    print("\n=== 8. Full 74.88 MiB Flash Space Breakdown (Reclaimable / Moddable Partitions) ===")
    sq_off = 0x80AE24
    page_sz = struct.unpack_from(">H", dec, sq_off + 16)[0]
    db_pages = struct.unpack_from(">I", dec, sq_off + 28)[0]
    print(f"  SQLite3 DB @ chunk0 0x{sq_off:x}: page_size={page_sz}, pages={db_pages}, total_size={page_sz * db_pages:,} bytes")
    sq_strs = [m.group().decode("ascii") for m in re.finditer(rb"CREATE TABLE [\x20-\x7e]{10,200}", dec[sq_off : sq_off + 0x40000])]
    print(f"  SQLite3 schema: {sq_strs[:6]}")

    # 9. Full 38-step Zoom Focal Length Table @ s0 0x006a98c2 & All State/Menu Enums in s1 0x00e7eb00..0x00e7f400
    print("\n=== 9. Complete 38-Step Zoom Table (s0 @ 0x006a98c2) ===")
    z_off = 0x006A98C2 - b_s0
    z_vals = struct.unpack_from("<38H", s0, z_off)
    print("  35mm-equiv steps:", list(z_vals))

    print("\n=== 10. Camera Feature / Menu / Playback State Enums (s1 @ 0x00e7eb00..0x00e7f400) ===")
    enum_slice = s1[0x00E7EB00 - b_s1 : 0x00E7F400 - b_s1]
    enums = [m.group().decode("ascii") for m in re.finditer(rb"[A-Z0-9_]{4,36}", enum_slice)]
    print(f"  Found {len(enums)} state/feature enums:")
    for k in range(0, len(enums), 6):
        print("   ", ", ".join(enums[k : k + 6]))

    # 11. Scan UTF-16LE English UI Menu Strings in dec[0x0900000:0x2080000]
    print("\n=== 11. UTF-16LE English Menu & Hidden Option Strings (chunk0 0x0900000..0x2080000) ===")
    ui_res = dec[0x0900000:0x2080000]
    u16_matches = re.findall(rb"(?:[A-Za-z0-9 ./+\-()&:%]{1}\x00){5,40}", ui_res)
    u16_uniq = []
    seen16 = set()
    kw16 = re.compile(
        r"(ISO|FILM|PROVIA|VELVIA|ASTIA|CHROME|NEG|MONO|RAW|FINE|NORMAL|EXR|DYNAMIC|"
        r"FOCUS|SNAP|MACRO|ZOOM|SHUTTER|BRACKET|INTERVAL|TIME|MOVIE|SOUND|SILENT|"
        r"TOY|SOFT|MINIATURE|POP|HIGH|PARTIAL|HISTOGRAM|GRID|GUIDE|CUSTOM|SAVE|WIFI|GPS|wireless|battery)",
        re.IGNORECASE,
    )
    for raw_u16 in u16_matches:
        txt = raw_u16.decode("utf-16le", errors="ignore").strip()
        if kw16.search(txt) and txt not in seen16:
            seen16.add(txt)
            u16_uniq.append(txt)
    print(f"  Matched {len(u16_uniq)} UTF-16LE UI strings (sample 80):")
    for txt in u16_uniq[:80]:
        print(f"    {txt}")


if __name__ == "__main__":
    main()
