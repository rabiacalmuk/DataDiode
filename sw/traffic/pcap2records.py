#!/usr/bin/env python3
"""pcap -> ozellik kayitlari CSV'si (FPGA'nin uretecegi kayitlarin aynisi, golden model ile).

<on_ek>.labels.csv varsa "label" sutunu eklenir.
Kullanim: python3 sw/traffic/pcap2records.py data/train
"""
import csv
import sys
from pathlib import Path

from scapy.utils import RawPcapReader

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from diode import FeatureModel          # noqa: E402


def main():
    prefix = sys.argv[1]
    labels = None
    lp = Path(prefix + ".labels.csv")
    if lp.exists():
        with open(lp) as f:
            labels = [r["label"] for r in csv.DictReader(f)]

    model, t0, n = FeatureModel(window_us=10000), None, 0
    with open(prefix + ".records.csv", "w", newline="") as f:
        w = None
        for data, meta in RawPcapReader(prefix + ".pcap"):
            ts = meta.sec * 1_000_000 + meta.usec
            t0 = ts if t0 is None else t0
            row = model.push(bytes(data).ljust(60, b"\x00"), ts - t0).as_row()   # MAC 60 bayta tamamlar
            if labels:
                row["label"] = labels[n]
            if w is None:
                w = csv.DictWriter(f, fieldnames=list(row))
                w.writeheader()
            w.writerow(row)
            n += 1
    print(f"{n} kayit -> {prefix}.records.csv")


if __name__ == "__main__":
    main()
