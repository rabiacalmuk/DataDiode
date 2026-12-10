#!/usr/bin/env python3
"""Lab testi: bir pcap dosyasindaki trafigi (normal + saldirilar) gercek ag kartindan gonderir.

Arkadasinin bilgisayarinda (guvenli ag tarafi, FPGA'nin A portuna bagli) calisir.
Paketler pcap'teki zamanlamaya gore gonderilir; --speed ile yavaslatilip hizlandirilabilir.

Gereksinim: Python + scapy. Windows'ta ayrica Npcap gerekir (Wireshark ile birlikte kurulur).

Kullanim:
    python sw/traffic/replay_pcap.py --list                         (ag kartlarini listeler)
    python sw/traffic/replay_pcap.py data/test --iface "Ethernet 2" (gercek zamanli gonderir)
    python sw/traffic/replay_pcap.py data/test --iface "Ethernet 2" --speed 0.5   (yari hizda)
"""
import argparse
import time

from scapy.all import conf
from scapy.utils import RawPcapReader


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("prefix", nargs="?", help="pcap on eki, orn. data/test")
    ap.add_argument("--iface", help="gonderilecek ag karti (adi --list ile gorulur)")
    ap.add_argument("--speed", type=float, default=1.0, help="zaman olcegi (0.5 = yari hiz)")
    ap.add_argument("--list", action="store_true", help="ag kartlarini listele ve cik")
    a = ap.parse_args()

    if a.list or not a.prefix or not a.iface:
        print("Ag kartlari (--iface icin 'Name' sutununu kullan):")
        print(conf.ifaces)
        return

    sock = conf.L2socket(iface=a.iface)
    t0 = wall0 = None
    n = late = 0
    for data, meta in RawPcapReader(a.prefix + ".pcap"):
        ts = meta.sec + meta.usec / 1e6
        if t0 is None:
            t0, wall0 = ts, time.perf_counter()
        delay = wall0 + (ts - t0) / a.speed - time.perf_counter()
        if delay > 0:
            time.sleep(delay)
        elif delay < -0.05:
            late += 1                                  # bilgisayar istenen hiza yetisemedi
        sock.send(data)
        n += 1
        if n % 5000 == 0:
            print(f"{n} paket gonderildi...", flush=True)
    sock.close()
    dur = time.perf_counter() - wall0
    print(f"{n} paket {dur:.1f} sn'de gonderildi ({n / dur:.0f} paket/sn)")
    if late > n * 0.05:
        print(f"Not: {late} paket planlanandan gec gitti; yogun saldiri anlarinda bilgisayar "
              f"hiza yetisemiyor olabilir. Gerekirse --speed 0.5 ile tekrar dene.")


if __name__ == "__main__":
    main()
