"""Golden model: FPGA analiz yolunun (pkt_parser + feature_extractor) yazilim karsiligi.

Iki is gorur:
  1) Simulasyonda RTL ciktisini dogrulamak (sim/feature_path testi bununla karsilastirir).
  2) FPGA yokken pcap dosyalarindan AYNI kayitlari uretip ML egitmek (sw/traffic/pcap2records.py).

Donanimla ayni varsayimlar: VLAN yok, IPv4 IHL destekli, portlar sadece TCP/UDP'de,
tcp_flags sadece TCP'de, frame_len = MAC ciktisindaki bayt sayisi (FCS yok).
Not: RTL, cercevenin SON baytinda biten alanlari yakalamaz; gercek Ethernet'te
cerceve >= 60 bayt oldugu icin standart basliklarda bu durum olusmaz.
"""
from .record import Record, ST_IPV4, ST_TCP, ST_UDP, ST_FRAME_ERR, ST_RUNT


def parse_frame(frame: bytes, frame_err: bool = False) -> dict:
    """Tek cerceveden pencereden bagimsiz alanlari cikar."""
    n = len(frame)
    ethertype = int.from_bytes(frame[12:14], "big") if n >= 14 else 0
    f = dict(ethertype=ethertype, ip_proto=0, src_ip=0, dst_ip=0,
             src_port=0, dst_port=0, tcp_flags=0, frame_len=n)
    status = ST_IPV4 if ethertype == 0x0800 else 0      # RTL: sadece ethertype'a bakar
    if ethertype == 0x0800 and n >= 34:
        ihl = frame[14] & 0x0F
        l4 = 14 + ihl * 4
        f["ip_proto"] = frame[23]
        f["src_ip"] = int.from_bytes(frame[26:30], "big")
        f["dst_ip"] = int.from_bytes(frame[30:34], "big")
        if f["ip_proto"] in (6, 17) and n >= l4 + 4:
            f["src_port"] = int.from_bytes(frame[l4:l4 + 2], "big")
            f["dst_port"] = int.from_bytes(frame[l4 + 2:l4 + 4], "big")
        if f["ip_proto"] == 6:
            status |= ST_TCP
            if n > l4 + 13:
                f["tcp_flags"] = frame[l4 + 13]
        elif f["ip_proto"] == 17:
            status |= ST_UDP
    if frame_err:
        status |= ST_FRAME_ERR
    if n < 60:
        status |= ST_RUNT
    f["status"] = status
    return f


class FeatureModel:
    """Durumlu model: seq, pencere sayaclari. Her cerceve icin bir Record dondurur."""

    def __init__(self, window_us: int = 10000):
        self.window_us = window_us
        self.seq = 0
        self.win_id = None
        self.win_pkts = 0
        self.win_bytes = 0

    def push(self, frame: bytes, ts_us: int, frame_err: bool = False) -> Record:
        f = parse_frame(frame, frame_err)
        wid = ts_us // self.window_us
        if wid != self.win_id:
            self.win_id, self.win_pkts, self.win_bytes = wid, 0, 0
        self.win_pkts = min(self.win_pkts + 1, 0xFFFF)
        self.win_bytes = (self.win_bytes + f["frame_len"]) & 0xFFFFFFFF
        rec = Record(seq=self.seq, ts_us=ts_us & 0xFFFFFFFF,
                     win_pkts=self.win_pkts, win_bytes=self.win_bytes, **f)
        self.seq = (self.seq + 1) & 0xFFFF
        return rec
