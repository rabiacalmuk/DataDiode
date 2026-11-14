"""32 baytlik ozellik kaydi: FPGA (rtl/feature_extractor.v) ile Python arasindaki sozlesme.

Bu dosyadaki FORMAT degisirse feature_extractor.v'deki new_rec de ayni sekilde degismeli.
"""
import ipaddress
import struct
from dataclasses import dataclass, asdict

MAGIC = 0xD1
FORMAT = ">BBHIIIHHBBHHHI"          # big-endian, toplam 32 bayt
SIZE = struct.calcsize(FORMAT)
assert SIZE == 32

# status bitleri
ST_IPV4, ST_TCP, ST_UDP, ST_FRAME_ERR, ST_RUNT, ST_DROP_BEFORE = (1 << i for i in range(6))


@dataclass
class Record:
    status: int
    seq: int
    ts_us: int
    src_ip: int
    dst_ip: int
    src_port: int
    dst_port: int
    ip_proto: int
    tcp_flags: int
    frame_len: int
    ethertype: int
    win_pkts: int
    win_bytes: int

    def pack(self) -> bytes:
        return struct.pack(FORMAT, MAGIC, self.status, self.seq, self.ts_us,
                           self.src_ip, self.dst_ip, self.src_port, self.dst_port,
                           self.ip_proto, self.tcp_flags, self.frame_len,
                           self.ethertype, self.win_pkts, self.win_bytes)

    @classmethod
    def unpack(cls, data: bytes) -> "Record":
        if len(data) != SIZE:
            raise ValueError(f"kayit {SIZE} bayt olmali, {len(data)} geldi")
        magic, *fields = struct.unpack(FORMAT, data)
        if magic != MAGIC:
            raise ValueError(f"hatali magic: 0x{magic:02X}")
        return cls(*fields)

    def as_row(self) -> dict:
        """ML / CSV icin okunabilir satir."""
        d = asdict(self)
        d["src_ip"] = str(ipaddress.IPv4Address(self.src_ip))
        d["dst_ip"] = str(ipaddress.IPv4Address(self.dst_ip))
        return d


def iter_records(stream: bytes):
    """Ard arda gelen kayit baytlarini (UART dokumu vb.) Record'lara bol."""
    for i in range(0, len(stream) - SIZE + 1, SIZE):
        yield Record.unpack(stream[i:i + SIZE])
