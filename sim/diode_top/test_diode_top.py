"""diode_top testleri (cocotb + cocotbext-eth).

B portundan iki tur cerceve cikar:
  * iletilen trafik : A'dan gelen cercevelerin aynisi
  * kayit paketleri : FPGA'nin urettigi ozellik kayitlarini tasiyan UDP paketleri (rec_udp_tx)
Testler ikisini kaynak MAC + UDP portuna gore ayirir.

1) test_forward        : A'ya gonderilen her cerceve B'den bayt bayt ayni, gecerli FCS ile ve sirasi korunarak cikiyor mu?
2) test_line_rate      : Hat hizinda iletilen trafikte kayip yok mu? Kayitlar ya geliyor ya da dusuruldugu sayiliyor mu?
3) test_bad_fcs        : FCS'i bozuk cerceve dis aga (B) gecmiyor ve sayaca yaziliyor mu? Kaydinda hata biti var mi?
4) test_one_way        : B'den (dis ag) yogun trafik gelirken A'ya tek bir bit bile gidiyor mu? B'nin trafigi B'ye ya da kayitlara sizar mi?
5) test_records        : Kayit paketlerinin basliklari gecerli mi, icindeki her kayit golden model ile ayni mi?
6) test_rec_batching   : Paket basina en fazla 40 kayit; az kayit varsa zaman asiminda (testte 20 us) gonderiliyor mu?
"""
import logging
import random
import sys
from pathlib import Path

import cocotb
from cocotb.clock import Clock
from cocotb.triggers import ClockCycles, RisingEdge
from cocotbext.eth import GmiiFrame, GmiiSink, GmiiSource
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "sw"))
from diode import FeatureModel, iter_records, SIZE       # noqa: E402
from diode.record import ST_DROP_BEFORE, ST_FRAME_ERR     # noqa: E402

IN_MAC, GW_MAC = "02:00:00:00:00:01", "02:00:00:00:00:fe"
REC_SRC_MAC = bytes.fromhex("020000 00d10d".replace(" ", ""))
REC_PORT = 50000
REC_MAX = 40
WINDOW_US = 10000


def is_rec_packet(b: bytes) -> bool:
    return (len(b) >= 42 and b[6:12] == REC_SRC_MAC and b[12:14] == b"\x08\x00"
            and b[23] == 17 and int.from_bytes(b[36:38], "big") == REC_PORT)


def check_rec_packet(b: bytes):
    """Kayit paketinin basliklarini dogrula, icindeki kayitlari dondur."""
    assert b[0:6] == b"\xff" * 6, "hedef MAC broadcast degil"
    ip = b[14:34]
    assert ip[0] == 0x45, "IPv4/IHL=5 degil"
    s = sum(int.from_bytes(ip[i:i + 2], "big") for i in range(0, 20, 2))
    s = (s & 0xFFFF) + (s >> 16)
    assert s == 0xFFFF, "IPv4 baslik checksum hatali"
    ip_len = int.from_bytes(ip[2:4], "big")
    udp_len = int.from_bytes(b[38:40], "big")
    payload = b[42:42 + udp_len - 8]
    assert ip_len == 20 + udp_len and udp_len - 8 == len(payload), "uzunluk alanlari tutarsiz"
    assert len(payload) % SIZE == 0 and 0 < len(payload) // SIZE <= REC_MAX, f"yuk {len(payload)} bayt"
    assert b[40:42] == b"\x00\x00", "UDP checksum 0 olmali"
    return list(iter_records(payload))


class TB:
    def __init__(self, dut):
        self.dut = dut
        cocotb.start_soon(Clock(dut.clk, 8, unit="ns").start())             # 125 MHz
        self.a_src = GmiiSource(dut.a_gmii_rxd, dut.a_gmii_rx_er, dut.a_gmii_rx_dv, dut.clk, dut.rst)
        self.b_src = GmiiSource(dut.b_gmii_rxd, dut.b_gmii_rx_er, dut.b_gmii_rx_dv, dut.clk, dut.rst)
        self.b_sink = GmiiSink(dut.b_gmii_txd, dut.b_gmii_tx_er, dut.b_gmii_tx_en, dut.clk, dut.rst)
        for m in (self.a_src, self.b_src, self.b_sink):
            m.log.setLevel(logging.WARNING)                                   # her cerceveyi bayt bayt yazmasin
        self.data = []          # B'den cikan iletilmis cerceveler (GmiiFrame)
        self.rec_pkts = []      # B'den cikan kayit paketleri (bayt)

    async def reset(self):
        self.dut.rst.value = 1
        await ClockCycles(self.dut.clk, 10)
        self.dut.rst.value = 0
        await ClockCycles(self.dut.clk, 10)

    def _take(self, f):
        assert f.check_fcs(), "B cikisinda FCS gecersiz"
        b = bytes(f.get_payload())
        (self.rec_pkts if is_rec_packet(b) else self.data).append(b)

    async def recv_data(self, n, timeout_cycles=400_000):
        """B'den n iletilmis cerceve gelene kadar bekle (aradaki kayit paketleri ayrica toplanir)."""
        idle = 0
        while len(self.data) < n:
            if not self.b_sink.empty():
                self._take(await self.b_sink.recv())
                idle = 0
                continue
            await RisingEdge(self.dut.clk)
            idle += 1
            assert idle < timeout_cycles, f"B'den {len(self.data)}/{n} cerceve geldi, gerisi zaman asimi"
        return self.data[:n]

    async def drain(self, cycles=10000):
        """Kalan her seyi (gecikmeli kayit paketleri dahil) topla."""
        await ClockCycles(self.dut.clk, cycles)
        while not self.b_sink.empty():
            self._take(self.b_sink.recv_nowait())

    def records(self):
        return [r for p in self.rec_pkts for r in check_rec_packet(p)]


def sample_packets(rng, n):
    """Diyotun goreceginin tipik karisimi: telemetri, syslog, ARP, TCP SYN, buyuk paketler, rastgele boy."""
    pkts = []
    for i in range(n):
        k = i % 6
        if k == 0:
            p = Ether(src=IN_MAC, dst=GW_MAC) / IP(src="192.168.10.11", dst="10.0.0.5") / UDP(sport=40000, dport=5005) / bytes(rng.randint(60, 180))
        elif k == 1:
            p = Ether(src=IN_MAC, dst=GW_MAC) / IP(src="192.168.10.12", dst="10.0.0.6") / UDP(sport=514, dport=514) / bytes(rng.randint(40, 300))
        elif k == 2:
            p = Ether(dst="ff:ff:ff:ff:ff:ff", src=IN_MAC) / ARP(psrc="192.168.10.13", pdst="192.168.10.1")      # 42 bayt -> padding gerekir
        elif k == 3:
            p = Ether(src=IN_MAC, dst=GW_MAC) / IP(src="192.168.10.14", dst="10.0.0.30") / TCP(sport=rng.randint(1024, 65535), dport=80, flags="S")
        elif k == 4:
            p = Ether(src=IN_MAC, dst=GW_MAC) / IP(src="192.168.10.15", dst="10.0.0.5") / UDP(sport=41000, dport=6000) / bytes(rng.randint(900, 1472))
        else:
            p = Ether(src=IN_MAC, dst=GW_MAC) / IP(src="192.168.10.16", dst="10.0.0.5") / UDP(sport=40001, dport=5005) / bytes(rng.randrange(0, 1473))
        pkts.append(bytes(p))
    return pkts


def padded(b):
    """B verici 60 bayttan kisa cerceveleri sifirla doldurur (Ethernet minimumu, FCS haric)."""
    return b + bytes(max(0, 60 - len(b)))


def check_seq_and_drops(recs, total):
    """seq'ler artan olmali; her boslukta ST_DROP_BEFORE set olmali."""
    prev = -1
    for r in recs:
        gap = r.seq - prev - 1
        assert gap >= 0, "kayit sirasi bozuk"
        assert bool(r.status & ST_DROP_BEFORE) == (gap > 0), f"seq={r.seq} bosluk={gap} status={r.status:#x}"
        prev = r.seq
    assert prev < total


@cocotb.test()
async def test_forward(dut):
    tb = TB(dut)
    await tb.reset()
    pkts = sample_packets(random.Random(1), 60)
    for p in pkts:
        await tb.a_src.send(GmiiFrame.from_payload(p))
    got = await tb.recv_data(len(pkts))
    for i, (p, b) in enumerate(zip(pkts, got)):
        assert b == padded(p), f"cerceve {i}: icerik farkli ({len(p)} bayt)"
    await tb.drain()
    assert len(tb.data) == len(pkts), "B'den fazladan cerceve cikti"
    assert int(dut.cnt_rx_frames.value) == len(pkts)
    assert int(dut.cnt_fwd_frames.value) == len(pkts)
    assert int(dut.cnt_fwd_drop.value) == 0
    dut._log.info("%d cerceve (%d-%d bayt) B'ye bayt bayt ayni, gecerli FCS ile ve sirasi korunarak gecti; "
                  "yaninda %d kayit paketi", len(pkts), min(map(len, pkts)), max(map(len, pkts)), len(tb.rec_pkts))


@cocotb.test()
async def test_line_rate(dut):
    tb = TB(dut)
    await tb.reset()
    rng = random.Random(2)
    pkts = [bytes(rng.getrandbits(8) for _ in range(n)) for n in [60] * 150 + [1514] * 20 + [rng.randint(60, 1514) for _ in range(80)]]
    for p in pkts:
        await tb.a_src.send(GmiiFrame.from_payload(p))       # kaynak en kisa IFG (12 bayt) ile arka arkaya gonderir
    got = await tb.recv_data(len(pkts))
    assert got == pkts, "hat hizinda icerik/sira bozuldu"
    await tb.drain(20000)
    assert int(dut.cnt_fwd_drop.value) == 0, "hat hizinda iletim FIFO'su tasti (iletilen trafik oncelikli olmaliydi)"
    assert int(dut.cnt_feat_drop.value) == 0, "hat hizinda ozellik FIFO'su tasti"
    recs = tb.records()
    dropped = int(dut.cnt_rec_drop.value)
    assert len(recs) + dropped == len(pkts), f"{len(recs)} kayit geldi + {dropped} dustu != {len(pkts)}"
    check_seq_and_drops(recs, len(pkts))
    dut._log.info("%d cerceve, %d bayt hat hizinda kayipsiz iletildi; hat dolu oldugu icin %d kayit iletildi, "
                  "%d kayit dusuruldu ve isaretlendi", len(pkts), sum(map(len, pkts)), len(recs), dropped)


@cocotb.test()
async def test_bad_fcs(dut):
    tb = TB(dut)
    await tb.reset()
    pkts = sample_packets(random.Random(3), 12)
    bad = {2, 5, 9}
    for i, p in enumerate(pkts):
        f = GmiiFrame.from_payload(p)
        if i in bad:
            f.data[-1] ^= 0xFF                                # son FCS baytini boz
        await tb.a_src.send(f)
    good = [p for i, p in enumerate(pkts) if i not in bad]
    got = await tb.recv_data(len(good))
    assert got == [padded(p) for p in good]
    await tb.drain()
    assert len(tb.data) == len(good), "FCS'i bozuk bir cerceve B'ye gecti"
    assert int(dut.cnt_rx_bad.value) == len(bad), f"cnt_rx_bad={int(dut.cnt_rx_bad.value)}, beklenen {len(bad)}"
    recs = tb.records()
    assert len(recs) == len(pkts), "her cerceve (bozuklar dahil) icin bir kayit olmali"
    err = {r.seq for r in recs if r.status & ST_FRAME_ERR}
    assert err == bad, f"hata bitli kayitlar {sorted(err)}, beklenen {sorted(bad)}"
    dut._log.info("%d bozuk FCS'li cerceve dusuruldu, %d saglam cerceve gecti; bozuklarin kaydinda hata biti var",
                  len(bad), len(good))


@cocotb.test()
async def test_one_way(dut):
    tb = TB(dut)
    await tb.reset()

    a_tx_activity = []

    async def watch_a_tx():
        while True:
            await RisingEdge(dut.clk)
            if int(dut.a_gmii_tx_en.value) or int(dut.a_gmii_tx_er.value) or int(dut.a_gmii_txd.value):
                a_tx_activity.append(cocotb.utils.get_sim_time("ns"))

    cocotb.start_soon(watch_a_tx())

    # Dis agdan (B) yogun "saldiri" trafigi: geri donus yolu arayan cerceveler
    attacker = "203.0.113.66"
    attack = [bytes(Ether(src="02:00:00:00:00:66", dst=IN_MAC) / IP(src=attacker, dst="192.168.10.11")
                    / TCP(sport=4444, dport=22, flags="SA") / bytes(i % 50)) for i in range(150)]
    attack += [bytes(Ether(src="02:00:00:00:00:66", dst="ff:ff:ff:ff:ff:ff") / ARP(op=2, psrc="192.168.10.1", hwsrc="02:00:00:00:00:66"))] * 50

    async def push_b():
        for p in attack:
            await tb.b_src.send(GmiiFrame.from_payload(p))

    cocotb.start_soon(push_b())

    # Ayni anda A'dan normal trafik
    pkts = sample_packets(random.Random(4), 40)
    for p in pkts:
        await tb.a_src.send(GmiiFrame.from_payload(p))
    got = await tb.recv_data(len(pkts))
    await tb.drain(20000)

    assert not a_tx_activity, f"A portuna veri gitti! ilk an: {a_tx_activity[0]} ns"
    assert got == [padded(p) for p in pkts], "B cikisinda A'dan gelmeyen veri var"
    assert len(tb.data) == len(pkts), "B'den gelen trafik B cikisina sizdi"
    recs = tb.records()
    assert len(recs) == len(pkts), "kayitlar sadece A'nin trafiginden uretilmeli"
    assert all(r.src_ip != int.from_bytes(bytes(map(int, attacker.split("."))), "big") for r in recs), \
        "B'den gelen trafik icin kayit uretildi"
    dut._log.info("B'den %d cerceve gonderildi: A TX hic aktif olmadi, B cikisinda sadece A'nin %d cercevesi "
                  "ve bunlara ait %d kayit var", len(attack), len(pkts), len(recs))


@cocotb.test()
async def test_records(dut):
    tb = TB(dut)
    await tb.reset()
    rng = random.Random(5)
    pkts = sample_packets(rng, 30)
    for p in pkts:
        await tb.a_src.send(GmiiFrame.from_payload(p))
        await ClockCycles(dut.clk, rng.randint(0, 300))
    await tb.recv_data(len(pkts))
    await tb.drain()
    recs = tb.records()                                  # basliklar check_rec_packet ile dogrulanir
    assert len(recs) == len(pkts), f"{len(pkts)} cerceve icin {len(recs)} kayit geldi"
    assert [r.seq for r in recs] == list(range(len(pkts)))
    model = FeatureModel(window_us=WINDOW_US)
    for i, (p, r) in enumerate(zip(pkts, recs)):
        exp = model.push(padded(p), r.ts_us)              # hattaki cerceve en az 60 bayt; ts DUT.tan alinir
        assert r == exp, f"kayit {i} farkli:\n RTL : {r}\n BEKL: {exp}"
    assert int(dut.cnt_rec_drop.value) == 0
    assert int(dut.cnt_rec_pkts.value) == len(tb.rec_pkts)
    dut._log.info("%d cerceve -> %d UDP kayit paketinde %d kayit; basliklar gecerli, kayitlar golden modelle ayni",
                  len(pkts), len(tb.rec_pkts), len(recs))


@cocotb.test()
async def test_rec_batching(dut):
    tb = TB(dut)
    await tb.reset()
    # 1) Cok kayit: paket basina en fazla REC_MAX
    pkt = bytes(Ether(src=IN_MAC, dst=GW_MAC) / IP(src="192.168.10.11", dst="10.0.0.5") / UDP(sport=40000, dport=5005) / bytes(100))
    n = 100
    for _ in range(n):
        await tb.a_src.send(GmiiFrame.from_payload(pkt))
    await tb.recv_data(n)
    await tb.drain()
    sizes = [len(check_rec_packet(p)) for p in tb.rec_pkts]
    assert sum(sizes) == n and max(sizes) == REC_MAX, f"paket basina kayit: {sizes}"
    # 2) Az kayit: zaman asiminda tek pakette gonderilmeli
    tb.rec_pkts.clear()
    for _ in range(3):
        await tb.a_src.send(GmiiFrame.from_payload(pkt))
    await tb.recv_data(n + 3)
    await tb.drain(6000)                                 # 20 us zaman asimi + gonderim
    sizes2 = [len(check_rec_packet(p)) for p in tb.rec_pkts]
    assert sizes2 == [3], f"3 kayit tek pakette bekleniyordu: {sizes2}"
    dut._log.info("100 kayit %s seklinde paketlendi; 3 kayit zaman asiminda tek pakette geldi", sizes)
