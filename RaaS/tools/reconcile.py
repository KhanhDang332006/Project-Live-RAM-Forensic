#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Đối chiếu 4 nguồn độc lập trong điều tra tống tiền kép (RaaS) — cảnh KẾT của demo.

Mỗi nguồn trả lời câu hỏi "bao nhiêu dữ liệu đã rời máy" theo một cách khác nhau,
độc lập với nhau. Khớp nhau -> khẳng định chắc chắn phạm vi rò rỉ, kể cả khi kẻ tấn
công đã xóa công cụ.

  1. Staging : thư mục gom trên victim (hoặc manifest của nó)  -> số file + tổng byte
  2. PCAP    : tổng byte các luồng SFTP (cổng 22) trong file bắt gói
  3. SRUM    : số byte rclone gửi đi, đọc từ CSV do SrumECmd xuất
  4. Đích    : thư mục nhận trên máy Kali                        -> số file + tổng byte

Các con số nào không tự trích được (vd chưa cài tshark) thì truyền thẳng bằng
--pcap-bytes / --srum-bytes. Script chỉ ĐỌC, không sửa gì.

    python3 tools/reconcile.py --staging /staging --received /received \\
        --srum SRUDB_output.csv --pcap raas_capture.pcap
    python3 tools/reconcile.py --staging /staging --received /received \\
        --srum-bytes 96502114 --pcap-bytes 99600000      # nhập số thẳng
"""
import argparse
import csv
import os
import shutil
import subprocess
import sys


def dir_stats(path):
    """Trả về (số file, tổng byte) của một thư mục; (None, None) nếu không có."""
    if not path or not os.path.isdir(path):
        return None, None
    n = total = 0
    for root, _, names in os.walk(path):
        for name in names:
            fp = os.path.join(root, name)
            if os.path.isfile(fp):
                n += 1
                total += os.path.getsize(fp)
    return n, total


def manifest_stats(path):
    """Đọc staging manifest (CSV có cột size) -> (số file, tổng byte)."""
    if not path or not os.path.isfile(path):
        return None, None
    n = total = 0
    with open(path, newline="", encoding="utf-8-sig") as f:
        for row in csv.DictReader(f):
            size = row.get("size") or row.get("Size") or row.get("bytes")
            if size and str(size).strip().isdigit():
                n += 1
                total += int(size)
    return (n, total) if n else (None, None)


def srum_bytes(path):
    """Tổng byte gửi đi của rclone, đọc từ CSV của SrumECmd (cột BytesSent)."""
    if not path or not os.path.isfile(path):
        return None
    total = 0
    found = False
    with open(path, newline="", encoding="utf-8-sig", errors="replace") as f:
        for row in csv.DictReader(f):
            exe = " ".join(str(v) for v in row.values()).lower()
            if "rclone" not in exe:
                continue
            for col in ("BytesSent", "bytesSent", "SentBytes", "BytesOut"):
                if row.get(col) and str(row[col]).strip().isdigit():
                    total += int(row[col])
                    found = True
                    break
    return total if found else None


def pcap_port_bytes(path, port=22):
    """Tổng byte các luồng TCP tới/từ một cổng, qua tshark (nếu có)."""
    if not path or not os.path.isfile(path):
        return None
    if not shutil.which("tshark"):
        print("  (bỏ qua pcap: không thấy tshark — dùng --pcap-bytes để nhập thẳng)")
        return None
    try:
        out = subprocess.run(
            ["tshark", "-r", path, "-q", "-z", "conv,tcp"],
            capture_output=True, text=True, timeout=120, check=True).stdout
    except (subprocess.SubprocessError, OSError) as e:
        print("  (tshark lỗi: %s)" % e)
        return None
    total = 0
    for line in out.splitlines():
        if (":%d " % port) not in line and (":%d<" % port) not in line:
            continue
        # cột "Bytes" tổng của mỗi hội thoại (gộp cả 2 chiều) — lấy số lớn nhất trên dòng
        nums = [int(x.replace(",", "")) for x in line.replace("<->", " ").split()
                if x.replace(",", "").isdigit()]
        if nums:
            total += max(nums)
    return total or None


def fmt_bytes(b):
    if b is None:
        return "—"
    return "%d byte (%.1f MB)" % (b, b / 1_000_000)


def fmt_count(n):
    return "—" if n is None else "%d file" % n


def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(description="Đối chiếu 4 nguồn rò rỉ dữ liệu (RaaS)")
    ap.add_argument("--staging", help="thư mục staging trên victim")
    ap.add_argument("--staging-manifest", help="hoặc manifest CSV của staging (cột size)")
    ap.add_argument("--received", help="thư mục nhận trên máy đích (Kali)")
    ap.add_argument("--pcap", help="file .pcap (cần tshark để tự đếm cổng 22)")
    ap.add_argument("--pcap-bytes", type=int, help="nhập thẳng tổng byte SFTP nếu không có tshark")
    ap.add_argument("--srum", help="CSV do SrumECmd xuất")
    ap.add_argument("--srum-bytes", type=int, help="nhập thẳng số byte rclone gửi")
    ap.add_argument("--port", type=int, default=22, help="cổng luồng tuồn (mặc định 22)")
    a = ap.parse_args()

    st_n, st_b = manifest_stats(a.staging_manifest)
    if st_n is None:
        st_n, st_b = dir_stats(a.staging)
    rc_n, rc_b = dir_stats(a.received)
    pcap_b = a.pcap_bytes if a.pcap_bytes is not None else pcap_port_bytes(a.pcap, a.port)
    srum_b = a.srum_bytes if a.srum_bytes is not None else srum_bytes(a.srum)

    rows = [
        ("Staging (victim)", fmt_count(st_n), fmt_bytes(st_b)),
        ("PCAP (mạng, SFTP :%d)" % a.port, "—", fmt_bytes(pcap_b)),
        ("SRUM (đĩa, rclone)", "—", fmt_bytes(srum_b)),
        ("Máy đích (Kali)", fmt_count(rc_n), fmt_bytes(rc_b)),
    ]
    w = max(len(r[0]) for r in rows)
    print("%-*s | %-10s | %s" % (w, "Nguồn", "Số file", "Khối lượng"))
    print("-" * (w + 3) + "+" + "-" * 12 + "+" + "-" * 24)
    for name, n, b in rows:
        print("%-*s | %-10s | %s" % (w, name, n, b))

    # nhận xét nhất quán
    counts = [c for c in (st_n, rc_n) if c is not None]
    byts = [b for b in (st_b, pcap_b, srum_b, rc_b) if b is not None]
    print()
    if counts and len(set(counts)) == 1:
        print("✔ Số file khớp tuyệt đối: %d file (staging = máy đích)." % counts[0])
    elif len(counts) >= 2:
        print("⚠ Số file lệch: %s — kiểm tra lại." % ", ".join(str(c) for c in counts))
    if len(byts) >= 2:
        lo, hi = min(byts), max(byts)
        spread = (hi - lo) / hi * 100 if hi else 0
        if spread <= 10:
            print("✔ Khối lượng 4 nguồn khớp trong %.1f%% (%.1f–%.1f MB) — chênh là overhead giao thức SFTP."
                  % (spread, lo / 1_000_000, hi / 1_000_000))
        else:
            print("⚠ Khối lượng lệch %.1f%% (%.1f–%.1f MB) — xem lại nguồn nào sai."
                  % (spread, lo / 1_000_000, hi / 1_000_000))


if __name__ == "__main__":
    main()
