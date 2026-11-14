#!/usr/bin/env python3
"""Senaryolu trafik uretici: etiketli pcap yazar.

Diyot tek yonlu oldugu icin "normal" trafik, ic agdan disari giden ve cevap
beklemeyen UDP akislaridir (telemetri, syslog, NTP). Asagidaki anormallikler eklenir:
  port_scan : bir ic makine, tek hedefin cok sayida TCP portuna SYN yollar
  syn_flood : tek hedef:80'e cok yuksek hizda SYN
  udp_flood : rastgele portlara buyuk UDP paketleri
  exfil     : alisilmadik bir hedefe surekli buyuk paketler (veri sizdirma)

Cikti: <out>.pcap ve <out>.labels.csv (paket sirasi -> etiket)
Kullanim: python3 sw/traffic/gen_traffic.py --out data/train --seconds 60 --seed 1
"""
import argparse
import csv
import random
from pathlib import Path

from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.utils import PcapWriter

SENSORS = [f"192.168.10.{i}" for i in range(11, 19)]     # ic agdaki 8 cihaz
IN_MAC, GW_MAC = "02:00:00:00:00:01", "02:00:00:00:00:fe"   # sabit MAC: scapy ARP cozmeye calismasin
COLLECTOR, SYSLOG, NTP = "10.0.0.5", "10.0.0.6", "10.0.0.7"


def normal(rng, t_end):
    ev = []
    for n, ip in enumerate(SENSORS):                      # periyodik telemetri (~20 Hz)
        t = rng.uniform(0, 0.05)
        while t < t_end:
            ev.append((t, Ether(src=IN_MAC, dst=GW_MAC) / IP(src=ip, dst=COLLECTOR) / UDP(sport=40000 + n, dport=5005)
                       / bytes(rng.randint(60, 180)), "normal"))
            t += rng.gauss(0.05, 0.005)
    t = 0.0
    while t < t_end:                                      # syslog: rastgele araliklarla
        t += rng.expovariate(15)
        ev.append((t, Ether(src=IN_MAC, dst=GW_MAC) / IP(src=rng.choice(SENSORS), dst=SYSLOG) / UDP(sport=514, dport=514)
                   / bytes(rng.randint(40, 300)), "normal"))
    for ip in SENSORS:                                    # NTP + ARP: seyrek
        t = rng.uniform(0, 8)
        while t < t_end:
            ev.append((t, Ether(src=IN_MAC, dst=GW_MAC) / IP(src=ip, dst=NTP) / UDP(sport=123, dport=123) / bytes(48), "normal"))
            ev.append((t + 0.001, Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(psrc=ip, pdst="192.168.10.1"), "normal"))
            t += rng.uniform(6, 10)
    return ev


def port_scan(rng, t0, dur):
    src, ports = rng.choice(SENSORS), rng.sample(range(1, 10000), 1500)
    return [(t0 + i * dur / len(ports),
             Ether(src=IN_MAC, dst=GW_MAC) / IP(src=src, dst="10.0.0.20") / TCP(sport=rng.randint(1024, 65535), dport=p, flags="S"),
             "port_scan") for i, p in enumerate(ports)]


def syn_flood(rng, t0, dur, rate=4000):
    src = rng.choice(SENSORS)
    return [(t0 + i / rate,
             Ether(src=IN_MAC, dst=GW_MAC) / IP(src=src, dst="10.0.0.30") / TCP(sport=rng.randint(1024, 65535), dport=80, flags="S"),
             "syn_flood") for i in range(int(dur * rate))]


def udp_flood(rng, t0, dur, rate=3000):
    src = rng.choice(SENSORS)
    return [(t0 + i / rate,
             Ether(src=IN_MAC, dst=GW_MAC) / IP(src=src, dst="10.0.0.40") / UDP(sport=rng.randint(1024, 65535), dport=rng.randint(1, 65535))
             / bytes(rng.randint(900, 1400)), "udp_flood") for i in range(int(dur * rate))]


def exfil(rng, t0, dur, rate=400):
    src, sport = rng.choice(SENSORS), rng.randint(1024, 65535)
    return [(t0 + i / rate + rng.uniform(0, 0.001),
             Ether(src=IN_MAC, dst=GW_MAC) / IP(src=src, dst="203.0.113.77") / UDP(sport=sport, dport=443) / bytes(1400),
             "exfil") for i in range(int(dur * rate))]


ATTACKS = [port_scan, syn_flood, udp_flood, exfil]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True, help="cikti on eki, orn. data/train")
    ap.add_argument("--seconds", type=float, default=60)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--no-attacks", action="store_true", help="sadece normal trafik")
    a = ap.parse_args()

    rng = random.Random(a.seed)
    ev = normal(rng, a.seconds)
    if not a.no_attacks:                                  # her saldiri turu, rastgele sirada, aralikli
        slot = a.seconds / (len(ATTACKS) + 1)
        for i, atk in enumerate(rng.sample(ATTACKS, len(ATTACKS))):
            ev += atk(rng, slot * (i + 0.6), rng.uniform(1.0, 2.0))
    ev = sorted((e for e in ev if e[0] < a.seconds), key=lambda e: e[0])

    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    w = PcapWriter(str(out) + ".pcap", linktype=1)
    with open(str(out) + ".labels.csv", "w", newline="") as f:
        lab = csv.writer(f)
        lab.writerow(["index", "label"])
        for i, (t, pkt, label) in enumerate(ev):
            pkt.time = t
            w.write(pkt)
            lab.writerow([i, label])
    w.close()
    counts = {}
    for _, _, label in ev:
        counts[label] = counts.get(label, 0) + 1
    print(f"{len(ev)} paket -> {out}.pcap", counts)


if __name__ == "__main__":
    main()
