"""feature_path (pkt_parser + feature_extractor) testi.

RTL'in urettigi her 32B kaydi, sw/diode/golden.py'deki yazilim modeliyle alan alan karsilastirir.
Pencere testte kucuk tutulur (Makefile: WINDOW_US=2) ki birkac pencere gecisi gorulsun.
"""
import random
import sys
from pathlib import Path

import cocotb
from cocotb.clock import Clock
from cocotb.triggers import RisingEdge, ClockCycles
from cocotbext.axi import AxiStreamBus, AxiStreamSource, AxiStreamSink, AxiStreamFrame

from scapy.layers.l2 import Ether, ARP
from scapy.layers.inet import IP, UDP, TCP, ICMP

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "sw"))
from diode import Record, FeatureModel, SIZE          # noqa: E402
from diode.record import ST_DROP_BEFORE               # noqa: E402

WINDOW_US = 2   # Makefile'daki parametreyle ayni olmali


def pad60(pkt) -> bytes:
    """Gercek MAC ciktisi gibi: cerceve en az 60 bayt (FCS haric)."""
    return bytes(pkt).ljust(60, b"\x00")


def random_frame(rng: random.Random) -> bytes:
    ip = lambda: f"10.{rng.randint(0, 3)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
    kind = rng.choice(["udp", "tcp", "tcp", "tcp_opt", "icmp", "arp"])
    payload = bytes(rng.randint(0, 255) for _ in range(rng.randint(0, 120)))
    if kind == "udp":
        p = Ether() / IP(src=ip(), dst=ip()) / UDP(sport=rng.randint(1, 65535), dport=rng.choice([53, 123, 514])) / payload
    elif kind == "tcp":
        p = Ether() / IP(src=ip(), dst=ip()) / TCP(sport=rng.randint(1024, 65535), dport=rng.choice([22, 80, 443]),
                                                   flags=rng.choice(["S", "SA", "A", "PA", "F", "R"])) / payload
    elif kind == "tcp_opt":   # IHL=6: IP opsiyonlu baslik (parser'in IHL destegi)
        p = Ether() / IP(src=ip(), dst=ip(), options=b"\x01\x01\x01\x00") / TCP(sport=1234, dport=8080, flags="S") / payload
    elif kind == "icmp":
        p = Ether() / IP(src=ip(), dst=ip()) / ICMP() / payload
    else:
        p = Ether() / ARP(psrc=ip(), pdst=ip())
    return pad60(p)


async def setup(dut, sink_pause=False):
    cocotb.start_soon(Clock(dut.clk, 8, unit="ns").start())          # 125 MHz
    src = AxiStreamSource(AxiStreamBus.from_prefix(dut, "s_axis"), dut.clk, dut.rst)
    sink = AxiStreamSink(AxiStreamBus.from_prefix(dut, "m_axis"), dut.clk, dut.rst)
    sink.pause = sink_pause
    dut.s_axis_tuser.value = 0
    dut.rst.value = 1
    await ClockCycles(dut.clk, 5)
    dut.rst.value = 0
    await RisingEdge(dut.clk)
    return src, sink


async def collect(sink, n):
    out = []
    for _ in range(n):
        fr = await sink.recv()
        assert len(fr.tdata) == SIZE, f"kayit {len(fr.tdata)} bayt"
        out.append(Record.unpack(bytes(fr.tdata)))
    return out


@cocotb.test()
async def test_mixed_traffic_matches_golden(dut):
    """Karisik trafik: her kayit golden modelle birebir ayni olmali."""
    rng = random.Random(42)
    src, sink = await setup(dut)
    frames = [random_frame(rng) for _ in range(150)]

    async def sender():
        for f in frames:
            await src.send(AxiStreamFrame(f))
            await ClockCycles(dut.clk, rng.randint(12, 200))   # IFG + rastgele bosluk
    cocotb.start_soon(sender())

    recs = await collect(sink, len(frames))
    model = FeatureModel(window_us=WINDOW_US)
    windows = set()
    for i, (f, r) in enumerate(zip(frames, recs)):
        exp = model.push(f, r.ts_us)      # ts'yi DUT'tan al, gerisini model hesaplasin
        assert r == exp, f"kayit {i} farkli:\n RTL : {r}\n BEKL: {exp}"
        windows.add(r.ts_us // WINDOW_US)
        if i:
            assert r.ts_us >= recs[i - 1].ts_us, "zaman damgasi geri gitti"
    assert int(dut.drop_count.value) == 0
    assert len(windows) > 5, "test birkac pencere gecisini kapsamali"
    dut._log.info("%d kayit golden modelle ayni, %d pencere gecildi", len(recs), len(windows))


@cocotb.test()
async def test_backpressure_drops_are_visible(dut):
    """Cikis tikaninca kayit duser; seq boslugu ve status biti bunu gostermeli."""
    src, sink = await setup(dut, sink_pause=True)
    pkt = pad60(Ether() / IP(src="1.1.1.1", dst="2.2.2.2") / UDP(sport=1, dport=2))
    n = 10
    for _ in range(n):
        await src.send(AxiStreamFrame(pkt))
    await src.wait()
    await ClockCycles(dut.clk, 50)
    sink.pause = False
    await ClockCycles(dut.clk, 100)
    await src.send(AxiStreamFrame(pkt))        # tikanma bittikten sonra bir cerceve daha
    await ClockCycles(dut.clk, 200)

    recs = []
    while not sink.empty():
        recs.append(Record.unpack(bytes(sink.recv_nowait().tdata)))
    drops = int(dut.drop_count.value)
    # cikis 1 kayit tutabiliyor: ilki bekler, sonraki n-1 tanesi duser
    assert drops == n - 1, f"drops={drops}"
    assert len(recs) + drops == n + 1
    # her seq boslugundan sonraki kayitta drop biti set olmali
    prev = -1
    for r in recs:
        gap = r.seq - prev - 1
        assert bool(r.status & ST_DROP_BEFORE) == (gap > 0), f"seq={r.seq} gap={gap} status={r.status:#x}"
        prev = r.seq
    assert [r.seq for r in recs] == [0, n]
    dut._log.info("%d kayit iletildi, %d dustu; seq bosluklari ve drop biti tutarli", len(recs), drops)


@cocotb.test()
async def test_window_counters(dut):
    """Golden modelden bagimsiz kontrol: her pencerede win_pkts 1,2,3...; win_bytes kumulatif."""
    src, sink = await setup(dut)
    lens = [60, 100, 200, 64, 60, 60, 300, 60]
    frames = [pad60(Ether() / IP() / UDP() / (b"z" * (L - 42))) for L in lens]
    for f in frames:
        await src.send(AxiStreamFrame(f))
    recs = await collect(sink, len(frames))
    assert [r.frame_len for r in recs] == lens
    win, pkts, nbytes, multi = None, 0, 0, False
    for r in recs:
        w = r.ts_us // WINDOW_US
        if w != win:
            win, pkts, nbytes = w, 0, 0
        pkts += 1
        nbytes += r.frame_len
        multi |= pkts > 1
        assert (r.win_pkts, r.win_bytes) == (pkts, nbytes), f"seq={r.seq}: {r.win_pkts},{r.win_bytes} != {pkts},{nbytes}"
    assert multi, "en az bir pencerede birden fazla cerceve olmali"
