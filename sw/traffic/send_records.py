#!/usr/bin/env python3
"""Kartsiz deneme: FPGA'nin yerine kayit paketi gonderir.

Bir pcap dosyasindaki paketleri golden modelden (FPGA'nin aynisi) gecirip kayit uretir ve
rtl/rec_udp_tx.v ile ayni bicimde paketler: en fazla 40 kayit ya da 1 ms -> bir UDP paketi.
Paketler pcap'teki zamanlamaya gore gonderilir (--speed ile hizlandirilabilir).

Kullanim : python3 sw/traffic/send_records.py data/test                (127.0.0.1:50000'e, gercek zamanli)
           python3 sw/traffic/send_records.py data/test --speed 10     (10 kat hizli)
"""
import argparse
import socket
import sys
import time
from pathlib import Path

from scapy.utils import RawPcapReader

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from diode import FeatureModel          # noqa: E402

MAX_RECS, TIMEOUT_US = 40, 1000         # rec_udp_tx.v varsayilanlariyla ayni


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("prefix", help="pcap on eki, orn. data/test")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=50000)
    ap.add_argument("--speed", type=float, default=1.0, help="zaman olcegi (10 = 10 kat hizli)")
    a = ap.parse_args()

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    model, t0, wall0 = FeatureModel(window_us=10000), None, time.monotonic()
    batch, batch_t, n_pkts, n_recs = [], None, 0, 0

    def send():
        nonlocal batch, n_pkts
        if batch:
            sock.sendto(b"".join(batch), (a.host, a.port))
            n_pkts += 1
            batch = []

    for data, meta in RawPcapReader(a.prefix + ".pcap"):
        ts = meta.sec * 1_000_000 + meta.usec
        t0 = ts if t0 is None else t0
        rel = ts - t0
        if batch and rel - batch_t >= TIMEOUT_US:          # FPGA'deki zaman asimi
            send()
        delay = wall0 + rel / 1e6 / a.speed - time.monotonic()
        if delay > 0:
            time.sleep(delay)
        rec = model.push(bytes(data).ljust(60, b"\x00"), rel)
        if not batch:
            batch_t = rel
        batch.append(rec.pack())
        n_recs += 1
        if len(batch) == MAX_RECS:
            send()
    send()
    print(f"{n_recs} kayit, {n_pkts} UDP paketiyle {a.host}:{a.port}'e gonderildi")


if __name__ == "__main__":
    main()
