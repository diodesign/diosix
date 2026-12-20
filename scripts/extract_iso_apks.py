#!/usr/bin/env python3
"""
Extract /apks/riscv64/*.apk and APKINDEX.tar.gz from an Alpine ISO.

Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
SPDX-License-Identifier: MIT
"""

import io
import os
import struct
import sys

SECTOR_SIZE = 2048
MAX_CE_HOPS = 16
MAX_CE_LEN = 4096
MAX_RR_NAME_LEN = 255


def parse_rr_name(fp, su_bytes, max_ce_entries=MAX_CE_HOPS):
    """Parse Rock Ridge NM/CE entries with strict cycle, hop, and length bounds."""
    parts = []
    name_len = 0
    stack = [su_bytes]
    visited_ce = set()
    ce_hops = 0

    fp.seek(0, os.SEEK_END)
    file_size = fp.tell()

    while stack:
        su = stack.pop(0)
        pos = 0
        while pos + 4 <= len(su):
            sig = su[pos : pos + 2]
            slen = su[pos + 2]
            if slen < 4 or pos + slen > len(su):
                break
            if sig == b"NM" and slen >= 5:
                chunk = su[pos + 5 : pos + slen].decode("utf-8", "replace")
                if name_len + len(chunk) > MAX_RR_NAME_LEN:
                    chunk = chunk[: MAX_RR_NAME_LEN - name_len]
                parts.append(chunk)
                name_len += len(chunk)
                if name_len >= MAX_RR_NAME_LEN:
                    return "".join(parts)
            elif sig == b"CE" and slen >= 28:
                ce_lba = struct.unpack("<I", su[pos + 4 : pos + 8])[0]
                ce_off = struct.unpack("<I", su[pos + 12 : pos + 16])[0]
                ce_len = struct.unpack("<I", su[pos + 20 : pos + 24])[0]
                key = (ce_lba, ce_off, ce_len)
                if (
                    ce_len == 0
                    or ce_len > MAX_CE_LEN
                    or ce_hops >= max_ce_entries
                    or key in visited_ce
                ):
                    break
                abs_off = ce_lba * SECTOR_SIZE + ce_off
                if abs_off < 0 or abs_off + ce_len > file_size:
                    break
                visited_ce.add(key)
                ce_hops += 1
                fp.seek(abs_off)
                stack.append(fp.read(ce_len))
            pos += slen
    return "".join(parts)


def list_iso_dir(fp, lba, size):
    fp.seek(lba * SECTOR_SIZE)
    buf = fp.read(size)
    pos = 0
    entries = {}
    while pos < len(buf):
        rlen = buf[pos]
        if rlen == 0:
            pos = ((pos // SECTOR_SIZE) + 1) * SECTOR_SIZE
            continue
        rec = buf[pos : pos + rlen]
        if len(rec) < 34:
            break
        elba = struct.unpack("<I", rec[2:6])[0]
        elen = struct.unpack("<I", rec[10:14])[0]
        flags = rec[25]
        nlen = rec[32]
        raw_name = rec[33 : 33 + nlen].decode("latin1")
        su_off = 33 + nlen + (1 if nlen % 2 == 0 else 0)
        rr_name = parse_rr_name(fp, rec[su_off:])
        fname = rr_name if rr_name else raw_name.split(";")[0]
        if fname not in ("\x00", "\x01", ".", "..") and "/" not in fname:
            entries[fname] = (elba, elen, bool(flags & 2))
        pos += rlen
    return entries


def extract_apks(iso_path, dest_dir):
    os.makedirs(dest_dir, exist_ok=True)
    with open(iso_path, "rb") as fp:
        fp.seek(16 * SECTOR_SIZE)
        pvd = fp.read(SECTOR_SIZE)
        if pvd[:6] != b"\x01CD001":
            raise RuntimeError("Not an ISO9660 image")
        rrec = pvd[156 : 156 + 34]
        root_lba, root_len = struct.unpack("<II", rrec[2:6] + rrec[10:14])
        root_ents = list_iso_dir(fp, root_lba, root_len)
        apks_ent = root_ents.get("apks")
        if not apks_ent or not apks_ent[2]:
            raise RuntimeError("ISO missing /apks directory")
        apks_ents = list_iso_dir(fp, apks_ent[0], apks_ent[1])
        arch_ent = apks_ents.get("riscv64")
        if not arch_ent or not arch_ent[2]:
            raise RuntimeError("ISO missing /apks/riscv64 directory")
        arch_ents = list_iso_dir(fp, arch_ent[0], arch_ent[1])
        count = 0
        for name, (lba, size, is_dir) in arch_ents.items():
            if is_dir:
                continue
            if name != "APKINDEX.tar.gz" and not name.endswith(".apk"):
                continue
            fp.seek(lba * SECTOR_SIZE)
            data = fp.read(size)
            out_path = os.path.join(dest_dir, name)
            with open(out_path, "wb") as out_f:
                out_f.write(data)
            count += 1
        return count


def _make_ce(lba, off, length):
    return (
        b"CE"
        + bytes([28, 1])
        + struct.pack("<I", lba)
        + struct.pack(">I", lba)
        + struct.pack("<I", off)
        + struct.pack(">I", off)
        + struct.pack("<I", length)
        + struct.pack(">I", length)
    )


def _make_nm(text):
    raw = text.encode("utf-8")
    return b"NM" + bytes([5 + len(raw), 1, 0]) + raw


def run_self_tests():
    """Verify DSX-122 Rock Ridge CE cycle, hop, and length bounds."""
    # 1. Self-referential CE cycle must terminate immediately.
    img = bytearray(SECTOR_SIZE * 4)
    nm = _make_nm("abc")
    ce_loop = _make_ce(1, 0, len(nm) + 28)
    img[SECTOR_SIZE : SECTOR_SIZE + len(nm) + len(ce_loop)] = nm + ce_loop
    got = parse_rr_name(io.BytesIO(img), _make_ce(1, 0, len(nm) + 28))
    assert got == "abc", f"CE cycle failed: {got!r}"

    # 2. Deep chain > MAX_CE_HOPS must stop at MAX_CE_HOPS.
    chain_img = bytearray(SECTOR_SIZE * (MAX_CE_HOPS + 8))
    for i in range(1, MAX_CE_HOPS + 6):
        entry = _make_nm("x") + _make_ce(i + 1, 0, 34)
        chain_img[i * SECTOR_SIZE : i * SECTOR_SIZE + len(entry)] = entry
    got_chain = parse_rr_name(io.BytesIO(chain_img), _make_ce(1, 0, 34))
    assert len(got_chain) == MAX_CE_HOPS, f"Hop cap failed: {len(got_chain)}"

    # 3. Oversized CE length (> MAX_CE_LEN) must be rejected.
    big_img = bytearray(SECTOR_SIZE * 10)
    big_img[SECTOR_SIZE : SECTOR_SIZE + 8] = _make_nm("big")
    got_big = parse_rr_name(
        io.BytesIO(big_img), _make_ce(1, 0, MAX_CE_LEN + 1)
    )
    assert got_big == "", f"Oversized CE not rejected: {got_big!r}"
    print("DSX-122 Rock Ridge CE bounds self-test PASSED.")


def main():
    if len(sys.argv) == 2 and sys.argv[1] == "--self-test":
        run_self_tests()
        return
    if len(sys.argv) != 3:
        print(
            f"Usage: {sys.argv[0]} <iso_path> <dest_dir> | --self-test",
            file=sys.stderr,
        )
        sys.exit(1)
    n = extract_apks(sys.argv[1], sys.argv[2])
    print(f"Extracted {n} APK repo files to {sys.argv[2]}")


if __name__ == "__main__":
    main()
