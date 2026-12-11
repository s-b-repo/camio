#!/usr/bin/env python3
"""
Minimal pure-Python ISO9660 (`CIDATA`) generator so QEMU nocloud Alpine VMs
boot and provision without external `genisoimage` / `xorriso` tools.
"""

import struct
import sys
from pathlib import Path

SECTOR = 2048


def pad_sector(buf: bytearray) -> bytes:
    rem = len(buf) % SECTOR
    if rem:
        buf.extend(b"\x00" * (SECTOR - rem))
    return bytes(buf)


def iso_dir_record(name_bytes: bytes, lba: int, size: int, is_dir: bool) -> bytes:
    flags = 0x02 if is_dir else 0x00
    date = bytes([126, 12, 7, 12, 0, 0, 0])
    rec_len = 33 + len(name_bytes)
    if rec_len % 2:
        rec_len += 1
    out = bytearray(rec_len)
    out[0] = rec_len
    out[1] = 0
    struct.pack_into("<I", out, 2, lba)
    struct.pack_into(">I", out, 6, lba)
    struct.pack_into("<I", out, 10, size)
    struct.pack_into(">I", out, 14, size)
    out[18:25] = date
    out[25] = flags
    struct.pack_into("<H", out, 28, 1)
    struct.pack_into(">H", out, 30, 1)
    out[32] = len(name_bytes)
    out[33 : 33 + len(name_bytes)] = name_bytes
    return bytes(out)


def build_iso(files: dict[str, bytes], volume_id: str = "CIDATA") -> bytes:
    # Layout:
    # Sectors 0..15: System area (zeros)
    # Sector 16: Primary Volume Descriptor
    # Sector 17: Volume Descriptor Set Terminator
    # Sector 18: Path Table LE
    # Sector 19: Path Table BE
    # Sector 20: Root Directory
    # Sectors 21+: File contents (sequential)
    next_lba = 21
    file_entries = []
    file_blocks = bytearray()
    for name, data in files.items():
        lba = next_lba
        padded = pad_sector(bytearray(data))
        sectors = max(1, len(padded) // SECTOR) if data else 1
        if not data:
            padded = b"\x00" * SECTOR
        file_blocks.extend(padded)
        next_lba += sectors
        file_entries.append((name, lba, len(data)))

    root_dir = bytearray()
    root_dir.extend(iso_dir_record(b"\x00", 20, SECTOR, True))
    root_dir.extend(iso_dir_record(b"\x01", 20, SECTOR, True))
    for name, lba, size in file_entries:
        # Both ISO uppercase/lowercase compatibility: Joliet isn't needed when
        # preserving exact Rock-Ridge-less lowercase `meta-data`/`user-data` OR
        # Alpine mounts `-t iso9660` with `map=normal`! Wait: without Rock Ridge,
        # Linux `mount -t iso9660` lowercases uppercase names automatically (`META_DATA`
        # breaks hyphens? No! Keep hyphens in ISO9660 d-characters or lowercase? Wait:
        # hyphens `-` are valid in Rock Ridge AND Linux iso9660 accepts `-` cleanly;
        # Linux maps ISO uppercase names to lowercase `meta-data` and `user-data`!).
        iso_name = (name.upper() + ";1").encode("ascii")
        root_dir.extend(iso_dir_record(iso_name, lba, size, False))
    root_dir_bytes = pad_sector(root_dir)
    root_size = len(root_dir_bytes)
    root_dir_rec = iso_dir_record(b"\x00", 20, root_size, True)

    pt_le = bytearray(SECTOR)
    pt_le[0] = 1
    pt_le[1] = 0
    struct.pack_into("<I", pt_le, 2, 20)
    struct.pack_into("<H", pt_le, 6, 1)
    pt_le[8] = 0

    pt_be = bytearray(SECTOR)
    pt_be[0] = 1
    pt_be[1] = 0
    struct.pack_into(">I", pt_be, 2, 20)
    struct.pack_into(">H", pt_be, 6, 1)
    pt_be[8] = 0

    total_sectors = next_lba
    pvd = bytearray(SECTOR)
    pvd[0] = 1
    pvd[1:6] = b"CD001"
    pvd[6] = 1
    pvd[8:40] = b"LINUX".ljust(32, b" ")
    pvd[40:72] = volume_id.upper().encode("ascii").ljust(32, b" ")[:32]
    struct.pack_into("<I", pvd, 80, total_sectors)
    struct.pack_into(">I", pvd, 84, total_sectors)
    struct.pack_into("<H", pvd, 120, 1)
    struct.pack_into(">H", pvd, 122, 1)
    struct.pack_into("<H", pvd, 124, 1)
    struct.pack_into(">H", pvd, 126, 1)
    struct.pack_into("<H", pvd, 128, SECTOR)
    struct.pack_into(">H", pvd, 130, SECTOR)
    struct.pack_into("<I", pvd, 132, 10)
    struct.pack_into(">I", pvd, 136, 10)
    struct.pack_into("<I", pvd, 140, 18)
    struct.pack_into(">I", pvd, 148, 19)
    pvd[156 : 156 + 34] = root_dir_rec[:34]
    pvd[881] = 1

    term = bytearray(SECTOR)
    term[0] = 255
    term[1:6] = b"CD001"
    term[6] = 1

    img = bytearray(16 * SECTOR)
    img.extend(pvd)
    img.extend(term)
    img.extend(pt_le)
    img.extend(pt_be)
    img.extend(root_dir_bytes)
    img.extend(file_blocks)
    return bytes(img)


def main():
    if len(sys.argv) < 3:
        print(f"usage: {sys.argv[0]} <out.iso> <src_dir>", file=sys.stderr)
        sys.exit(2)
    out = Path(sys.argv[1])
    src = Path(sys.argv[2])
    files = {}
    for p in sorted(src.iterdir()):
        if p.is_file():
            files[p.name] = p.read_bytes()
    out.write_bytes(build_iso(files))
    print(f"Built {out} ({out.stat().st_size} bytes, {len(files)} file(s))")


if __name__ == "__main__":
    main()
