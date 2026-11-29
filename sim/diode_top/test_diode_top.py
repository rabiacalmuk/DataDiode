"""diode_top testleri (cocotb + cocotbext-eth).

1) test_forward        : A'ya gonderilen her cerceve B'den bayt bayt ayni ve gecerli FCS ile cikiyor mu, sira korunuyor mu?
2) test_line_rate      : Hat hizinda (1 Gb/s, en kisa bosluk) arka arkaya cercevelerde hic kayip var mi?
3) test_bad_fcs        : FCS'i bozuk cerceve dis aga (B) gecmiyor ve sayaca yaziliyor mu?
4) test_one_way        : B'den (dis ag) yogun trafik gelirken A'ya tek bir bit bile gidiyor mu? B'den gelen veri B cikisina sizar mi?
5) test_records        : Her gecerli cerceve icin feature_path bir ozellik kaydi uretiyor mu?
"""
import logging
import random

import cocotb
from cocotb.clock import Clock
from cocotb.triggers import ClockCycles, RisingEdge, Timer
from cocotbext.axi import AxiStreamBus, AxiStreamSink
from cocotbext.eth import GmiiFrame, GmiiSink, GmiiSource
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether

IN_MAC, GW_MAC = "02:00:00:00:00:01", "02:00:00:00:00:fe"


class TB:
    def __init__(self, dut):
        self.dut = dut
        cocotb.start_soon(Clock(dut.clk, 8, unit="ns").start())             # 125 MHz
        self.a_src = GmiiSource(dut.a_gmii_rxd, dut.a_gmii_rx_er, dut.a_gmii_rx_dv, dut.clk, dut.rst)
        self.b_src = GmiiSource(dut.b_gmii_rxd, dut.b_gmii_rx_er, dut.b_gmii_rx_dv, dut.clk, dut.rst)
        self.b_sink = GmiiSink(dut.b_gmii_txd, dut.b_gmii_tx_er, dut.b_gmii_tx_en, dut.clk, dut.rst)
        self.rec_sink = AxiStreamSink(AxiStreamBus.from_prefix(dut, "rec"), dut.clk, dut.rst)
        for m in (self.a_src, self.b_src, self.b_sink, self.rec_sink):
            m.log.setLevel(logging.WARNING)                                   # her cerceveyi bayt bayt yazmasin

    async def reset(self):
        self.dut.rst.value = 1
        await ClockCycles(self.dut.clk, 10)
        self.dut.rst.value = 0
        await ClockCycles(self.dut.clk, 10)

    async def recv_all(self, n, timeout_cycles=400_000):
        out = []
        for _ in range(n):
            for _ in range(timeout_cycles):
                if not self.b_sink.empty():
                    break
                await RisingEdge(self.dut.clk)
            assert not self.b_sink.empty(), f"B'den {len(out)}/{n} cerceve geldi, gerisi zaman asimi"
            out.append(await self.b_sink.recv())
        return out

    async def drain(self, cycles=3000):
        await ClockCycles(self.dut.clk, cycles)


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


@cocotb.test()
async def test_forward(dut):
    tb = TB(dut)
    await tb.reset()
    pkts = sample_packets(random.Random(1), 60)
    for p in pkts:
        await tb.a_src.send(GmiiFrame.from_payload(p))
    got = await tb.recv_all(len(pkts))
    for i, (p, f) in enumerate(zip(pkts, got)):
        assert f.check_fcs(), f"cerceve {i}: B cikisinda FCS gecersiz"
        assert f.get_payload() == padded(p), f"cerceve {i}: icerik farkli ({len(p)} bayt)"
    await tb.drain()
    assert tb.b_sink.empty(), "B'den fazladan cerceve cikti"
    assert int(dut.cnt_rx_frames.value) == len(pkts)
    assert int(dut.cnt_fwd_frames.value) == len(pkts)
    assert int(dut.cnt_fwd_drop.value) == 0
    dut._log.info("%d cerceve (%d-%d bayt) B'ye bayt bayt ayni, gecerli FCS ile ve sirasi korunarak gecti",
                  len(pkts), min(map(len, pkts)), max(map(len, pkts)))


@cocotb.test()
async def test_line_rate(dut):
    tb = TB(dut)
    await tb.reset()
    rng = random.Random(2)
    pkts = [bytes(rng.getrandbits(8) for _ in range(n)) for n in [60] * 150 + [1514] * 20 + [rng.randint(60, 1514) for _ in range(80)]]
    for p in pkts:
        await tb.a_src.send(GmiiFrame.from_payload(p))       # kaynak en kisa IFG (12 bayt) ile arka arkaya gonderir
    got = await tb.recv_all(len(pkts))
    assert [f.get_payload() for f in got] == pkts, "hat hizinda icerik/sira bozuldu"
    assert int(dut.cnt_fwd_drop.value) == 0, "hat hizinda iletim FIFO'su tasti"
    assert int(dut.cnt_feat_drop.value) == 0, "hat hizinda ozellik FIFO'su tasti"
    dut._log.info("%d cerceve, %d bayt hat hizinda kayipsiz iletildi", len(pkts), sum(map(len, pkts)))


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
    got = await tb.recv_all(len(good))
    assert [f.get_payload() for f in got] == [padded(p) for p in good]
    await tb.drain()
    assert tb.b_sink.empty(), "FCS'i bozuk bir cerceve B'ye gecti"
    assert int(dut.cnt_rx_bad.value) == len(bad), f"cnt_rx_bad={int(dut.cnt_rx_bad.value)}, beklenen {len(bad)}"
    dut._log.info("%d bozuk FCS'li cerceve dusuruldu, %d saglam cerceve gecti", len(bad), len(good))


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
    attack = [bytes(Ether(src="02:00:00:00:00:66", dst=IN_MAC) / IP(src="203.0.113.66", dst="192.168.10.11")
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
    got = await tb.recv_all(len(pkts))
    await tb.drain(20000)

    assert not a_tx_activity, f"A portuna veri gitti! ilk an: {a_tx_activity[0]} ns"
    assert [f.get_payload() for f in got] == [padded(p) for p in pkts], "B cikisinda A'dan gelmeyen veri var"
    assert tb.b_sink.empty(), "B'den gelen trafik B cikisina sizdi"
    dut._log.info("B'den %d cerceve gonderildi: A TX hic aktif olmadi, B cikisinda sadece A'nin %d cercevesi var",
                  len(attack), len(pkts))


@cocotb.test()
async def test_records(dut):
    tb = TB(dut)
    await tb.reset()
    pkts = sample_packets(random.Random(5), 30)
    for p in pkts:
        await tb.a_src.send(GmiiFrame.from_payload(p))
    await tb.recv_all(len(pkts))
    await tb.drain(20000)
    recs = []
    while not tb.rec_sink.empty():
        recs.append(await tb.rec_sink.recv())
    assert len(recs) == len(pkts), f"{len(pkts)} cerceve icin {len(recs)} kayit geldi"
    assert int(dut.cnt_rec_drop.value) == 0
    lens = sorted({len(r.tdata) for r in recs})
    dut._log.info("%d cerceve -> %d ozellik kaydi (kayit boyu: %s bayt)", len(pkts), len(recs), lens)
