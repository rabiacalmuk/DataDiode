import ipaddress

import cocotb
from cocotb.clock import Clock
from cocotb.triggers import RisingEdge, ReadOnly
from cocotbext.axi import AxiStreamBus, AxiStreamSource, AxiStreamFrame

from scapy.layers.l2 import Ether
from scapy.layers.inet import IP, UDP, TCP


def ip2int(s):
    return int(ipaddress.IPv4Address(s))


async def setup(dut):
    cocotb.start_soon(Clock(dut.clk, 8, unit="ns").start())
    src = AxiStreamSource(AxiStreamBus.from_prefix(dut, "s_axis"), dut.clk, dut.rst)
    dut.rst.value = 1
    for _ in range(5):
        await RisingEdge(dut.clk)
    dut.rst.value = 0
    await RisingEdge(dut.clk)
    return src


async def wait_feat(dut, timeout=2000):
    for _ in range(timeout):
        await RisingEdge(dut.clk)
        await ReadOnly()
        if dut.feat_valid.value == 1:
            return
    raise AssertionError("feat_valid hic gelmedi")


@cocotb.test()
async def test_udp(dut):
    src = await setup(dut)
    pkt = (Ether(dst="11:22:33:44:55:66", src="aa:bb:cc:dd:ee:ff")
           / IP(src="192.168.1.10", dst="10.0.0.5")
           / UDP(sport=5000, dport=53)
           / (b"x" * 30))
    data = bytes(pkt)
    await src.send(AxiStreamFrame(data))
    await wait_feat(dut)

    assert int(dut.dst_mac.value) == 0x112233445566
    assert int(dut.src_mac.value) == 0xAABBCCDDEEFF
    assert int(dut.ethertype.value) == 0x0800
    assert int(dut.ip_proto.value) == 17
    assert int(dut.src_ip.value) == ip2int("192.168.1.10")
    assert int(dut.dst_ip.value) == ip2int("10.0.0.5")
    assert int(dut.src_port.value) == 5000
    assert int(dut.dst_port.value) == 53
    assert int(dut.ip_total_len.value) == 20 + 8 + 30
    assert int(dut.frame_len.value) == len(data)
    dut._log.info("UDP paketi dogru parse edildi")


@cocotb.test()
async def test_tcp_syn(dut):
    src = await setup(dut)
    pkt = (Ether()
           / IP(src="172.16.0.1", dst="8.8.8.8")
           / TCP(sport=40000, dport=80, flags="S")
           / (b"y" * 20))
    await src.send(AxiStreamFrame(bytes(pkt)))
    await wait_feat(dut)

    assert int(dut.ip_proto.value) == 6
    assert int(dut.src_port.value) == 40000
    assert int(dut.dst_port.value) == 80
    assert int(dut.tcp_flags.value) == 0x02
    dut._log.info("TCP SYN dogru parse edildi")


@cocotb.test()
async def test_non_ip(dut):
    src = await setup(dut)
    pkt = Ether(type=0x0806) / (b"\x00" * 46)
    await src.send(AxiStreamFrame(bytes(pkt)))
    await wait_feat(dut)

    assert int(dut.ethertype.value) == 0x0806
    assert int(dut.ip_proto.value) == 0
    assert int(dut.src_port.value) == 0
    assert int(dut.dst_port.value) == 0
    dut._log.info("IP olmayan cerceve dogru islendi")


@cocotb.test()
async def test_back_to_back(dut):
    src = await setup(dut)
    p1 = Ether() / IP(src="1.1.1.1", dst="2.2.2.2") / UDP(sport=1111, dport=2222) / (b"a" * 30)
    p2 = Ether() / IP(src="3.3.3.3", dst="4.4.4.4") / TCP(sport=3333, dport=4444) / (b"b" * 30)
    await src.send(AxiStreamFrame(bytes(p1)))
    await src.send(AxiStreamFrame(bytes(p2)))

    await wait_feat(dut)
    assert int(dut.src_port.value) == 1111
    assert int(dut.src_ip.value) == ip2int("1.1.1.1")

    await wait_feat(dut)
    assert int(dut.src_port.value) == 3333
    assert int(dut.src_ip.value) == ip2int("3.3.3.3")
    dut._log.info("Arka arkaya paketler dogru")
