#!/usr/bin/env python3
"""Canli tespit: FPGA'nin B portundan gonderdigi kayit paketlerini (UDP) dinler.

Her UDP paketi art arda dizilmis 32 baytlik kayitlar tasir (rtl/rec_udp_tx.v, sw/diode/record.py).
Kayitlar kisa araliklarla (varsayilan 200 ms) toplanip detect.Detector'a verilir; olusan olaylar
diode.db'ye yazilir, API (api.py) ayni veritabanindan okur.

Ayrica kayip takibi yapar: kayitlarin seq numarasindaki bosluklar ve ST_DROP_BEFORE biti
(FPGA'de hat dolu oldugu icin dusen kayitlar) sayilir.

Kullanim : python3 sw/app/receiver.py                  (port 50000, Ctrl+C ile durur)
Kartsiz  : baska bir terminalde python3 sw/traffic/send_records.py data/test
"""
import argparse
import socket
import sys
import time
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "app"))
from diode import iter_records, SIZE            # noqa: E402
from diode.record import ST_DROP_BEFORE         # noqa: E402
from detect import Detector                     # noqa: E402
import store                                    # noqa: E402


class Receiver:
    def __init__(self, detector, db):
        self.det, self.db = detector, db
        self.rows = []
        self.last_seq = None
        self.last_ts = None           # son kaydin FPGA zaman damgasi (us)
        self.last_wall = None         # o kaydin geldigi an (bilgisayar saati)
        self.n_pkts = self.n_recs = self.n_bad = self.n_lost = self.n_events = 0

    def on_packet(self, data: bytes):
        if len(data) == 0 or len(data) % SIZE:
            self.n_bad += 1
            return
        try:
            recs = list(iter_records(data))
        except ValueError:                             # hatali magic vb.
            self.n_bad += 1
            return
        self.n_pkts += 1
        for r in recs:
            if self.last_ts is not None and r.ts_us < self.last_ts:   # FPGA reset / sayac basa dondu
                self.process()
                self._save(self.det.flush())
                self.last_seq = None
            if self.last_seq is not None:
                self.n_lost += (r.seq - self.last_seq - 1) & 0xFFFF       # seq 16 bit, basa doner
            elif r.seq != 0:
                print(f"[uyari] ilk kayit seq={r.seq}: dinleme baslamadan once {r.seq} kayit gonderilmis "
                      f"(ya da FPGA daha once calisiyordu)", flush=True)
            self.last_seq = r.seq
            self.last_ts = r.ts_us
            self.rows.append(r.as_row())
        self.n_recs += len(recs)
        self.last_wall = time.monotonic()

    def process(self):
        """Biriken kayitlari modele ver; sessiz kalan kaynaklarin olaylarini kapat."""
        if self.rows:
            df, self.rows = pd.DataFrame(self.rows), []
            self._save(self.det.process(df))
        if self.last_ts is not None:
            now_us = self.last_ts + int((time.monotonic() - self.last_wall) * 1e6)
            self._save(self.det.close_idle(now_us))

    def finish(self):
        self.process()
        self._save(self.det.flush())

    def _save(self, events):
        for ev in events:
            eid = store.add_event(self.db, ev)
            self.n_events += 1
            print(f"OLAY #{eid} {ev['kind']:10s} {ev['src_ip']:>15s} -> {ev['dst_ip']:<15s} "
                  f"{ev['packets']:6d} paket, {ev['dst_ports']:5d} port, "
                  f"{(ev['end_us'] - ev['start_us']) / 1e6:.2f} sn", flush=True)

    def status(self):
        return (f"[durum] {self.n_pkts} paket, {self.n_recs} kayit, {self.n_lost} kayip kayit, "
                f"{self.n_bad} hatali paket, {self.n_events} olay")


def main():
    ap = argparse.ArgumentParser(description="FPGA kayit paketlerini dinleyip canli anomali tespiti yapar")
    ap.add_argument("--port", type=int, default=50000)
    ap.add_argument("--batch-ms", type=int, default=200, help="kayitlar kac ms'de bir modele verilsin")
    ap.add_argument("--models", default="models")
    ap.add_argument("--db", default="diode.db")
    a = ap.parse_args()

    rx = Receiver(Detector(a.models), store.connect(a.db))     # once modeller: port hazir oldugunda her sey hazir
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)   # ani yuklerde kayip olmasin
    sock.bind(("", a.port))                                                   # broadcast dahil tum adresler
    sock.settimeout(0.05)

    print(f"UDP {a.port} dinleniyor (Ctrl+C ile durdur)...", flush=True)
    next_proc = next_stat = time.monotonic()
    shown = 0
    try:
        while True:
            try:
                data, _ = sock.recvfrom(65535)
                rx.on_packet(data)
            except socket.timeout:
                pass
            now = time.monotonic()
            if now >= next_proc:
                rx.process()
                next_proc = now + a.batch_ms / 1000
            if now >= next_stat and rx.n_pkts != shown:      # sadece yeni paket geldiyse yaz
                print(rx.status(), flush=True)
                shown, next_stat = rx.n_pkts, now + 5
    except KeyboardInterrupt:
        pass
    rx.finish()
    print(rx.status())


if __name__ == "__main__":
    main()
