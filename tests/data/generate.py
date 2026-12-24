#!/usr/bin/env python3
"""Writes the capture files that the tests read.

The packets are synthetic: every address and name comes from the ranges reserved for documentation. Scapy encodes them
independently of the decoder under test.

    pip install scapy && python3 tests/data/generate.py
"""

from pathlib import Path

from scapy.all import (
    ARP,
    DNS,
    DNSQR,
    DNSRR,
    ICMP,
    IP,
    TCP,
    UDP,
    Dot1Q,
    Ether,
    ICMPv6EchoRequest,
    ICMPv6ND_NA,
    ICMPv6ND_NS,
    ICMPv6NDOptDstLLAddr,
    IPv6,
    IPv6ExtHdrFragment,
    IPv6ExtHdrHopByHop,
    Raw,
    fragment,
    raw,
)
from scapy.utils import PcapWriter

HERE = Path(__file__).parent
START = 1700000000  # 2023-11-14 22:13:20 UTC
LAPTOP, PHONE, ROUTER = "00:00:5e:00:53:01", "00:00:5e:00:53:02", "00:00:5e:00:53:ff"
LAPTOP4, PHONE4, ROUTER4 = "192.0.2.10", "192.0.2.11", "192.0.2.1"
WEB4, WEB6 = "198.51.100.20", "2001:db8:1::20"
LAPTOP6 = "2001:db8::10"


def write(name, packets, linktype=1, **options):
    with PcapWriter(str(HERE / name), linktype=linktype, sync=True, **options) as writer:
        for number, packet in enumerate(packets):
            packet.time = START + number * 0.125
            writer.write(packet)


def home():
    """A bit of everything that is seen in a home network."""
    up = Ether(src=LAPTOP, dst=ROUTER)
    down = Ether(src=ROUTER, dst=LAPTOP)
    question = DNSQR(qname="www.example.com", qtype="A")
    answers = DNSRR(rrname="www.example.com", type="CNAME", ttl=300, rdata="cdn.example.net") / DNSRR(
        rrname="cdn.example.net", type="A", ttl=60, rdata=WEB4
    )
    out = {"sport": 50000, "dport": 443}
    back = {"sport": 443, "dport": 50000}
    big = IP(src=PHONE4, dst=LAPTOP4, id=7) / UDP(sport=4000, dport=4001) / Raw(b"x" * 2000)
    return [
        Ether(src=LAPTOP, dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, hwsrc=LAPTOP, psrc=LAPTOP4, pdst=ROUTER4),
        down / ARP(op=2, hwsrc=ROUTER, psrc=ROUTER4, hwdst=LAPTOP, pdst=LAPTOP4),
        up / IP(src=LAPTOP4, dst=ROUTER4) / UDP(sport=40000, dport=53) / DNS(id=4660, rd=1, qd=question),
        down
        / IP(src=ROUTER4, dst=LAPTOP4)
        / UDP(sport=53, dport=40000)
        / DNS(id=4660, qr=1, rd=1, ra=1, qd=question, an=answers),
        up / IP(src=LAPTOP4, dst=WEB4) / TCP(**out, flags="S", seq=1000, options=[("MSS", 1460), ("WScale", 7)]),
        down / IP(src=WEB4, dst=LAPTOP4) / TCP(**back, flags="SA", seq=5000, ack=1001, options=[("MSS", 1460)]),
        up / IP(src=LAPTOP4, dst=WEB4) / TCP(**out, flags="A", seq=1001, ack=5001),
        up / IP(src=LAPTOP4, dst=WEB4) / TCP(**out, flags="PA", seq=1001, ack=5001) / Raw(b"hello"),
        down / IP(src=WEB4, dst=LAPTOP4) / TCP(**back, flags="PA", seq=5001, ack=1006) / Raw(b"\x16\x03\x03" * 400),
        down / IP(src=WEB4, dst=LAPTOP4) / TCP(**back, flags="R", seq=6201),
        up / IP(src=LAPTOP4, dst=WEB4) / ICMP(type=8, id=77, seq=1) / Raw(b"ping" * 14),
        down / IP(src=WEB4, dst=LAPTOP4) / ICMP(type=0, id=77, seq=1) / Raw(b"ping" * 14),
        down / IP(src=ROUTER4, dst=LAPTOP4) / ICMP(type=3, code=3) / IP(src=LAPTOP4, dst=ROUTER4) / UDP(dport=9),
        Ether(src=LAPTOP, dst="33:33:ff:00:00:01")
        / IPv6(src="fe80::1", dst="ff02::1:ff00:1", hlim=255)
        / ICMPv6ND_NS(tgt="2001:db8::1"),
        down
        / IPv6(src="fe80::2", dst="fe80::1", hlim=255)
        / ICMPv6ND_NA(tgt="2001:db8::1")
        / ICMPv6NDOptDstLLAddr(lladdr=ROUTER),
        up / IPv6(src=LAPTOP6, dst=WEB6) / UDP(sport=50001, dport=443) / Raw(b"q" * 1200),
        up / IPv6(src=LAPTOP6, dst=WEB6) / IPv6ExtHdrHopByHop() / ICMPv6EchoRequest(id=5, seq=6),
        up
        / IPv6(src=LAPTOP6, dst=WEB6)
        / IPv6ExtHdrFragment(offset=0, m=1, id=9)
        / UDP(sport=1, dport=2, len=2008, chksum=1)
        / Raw(b"f" * 1000),
        *[Ether(src=PHONE, dst=LAPTOP) / part for part in fragment(big, 1480)],
        Ether(src=PHONE, dst="01:00:5e:00:00:fb")
        / IP(src=PHONE4, dst="224.0.0.251", ttl=255)
        / UDP(sport=5353, dport=5353)
        / DNS(
            qr=1,
            aa=1,
            qd=None,
            an=DNSRR(rrname="_http._tcp.local", type="PTR", ttl=120, rdata="Phone._http._tcp.local"),
        ),
        Ether(src=PHONE, dst=ROUTER)
        / Dot1Q(vlan=20)
        / IP(src=PHONE4, dst=ROUTER4)
        / UDP(sport=68, dport=67)
        / Raw(b"d" * 20),
        Ether(src=ROUTER, dst="01:80:c2:00:00:0e", type=0x88CC) / Raw(b"\x02\x07\x04lldp12"),
        Ether(src=PHONE, dst="01:00:5e:00:00:16")
        / IP(src=PHONE4, dst="224.0.0.22", proto=2, ttl=1)
        / Raw(b"\x22\0\0\0\0\0\0\0"),
        up / IP(src=LAPTOP4, dst=WEB4, chksum=0xBAD) / UDP(sport=1, dport=2) / Raw(b"bad"),
    ]


def main():
    packets = home()
    write("home.pcap", packets)
    write("home-big-endian-nano.pcap", packets, endianness=">", nano=True)
    # tcpdump filters do not look behind VLAN tags and IPv6 extension headers.
    write("for-tcpdump.pcap", [p for p in packets if not p.haslayer(Dot1Q) and not p.haslayer(IPv6ExtHdrHopByHop)])
    write("raw.pcap", [packets[2].payload, packets[13].payload], linktype=101)
    # As if captured with a snapshot length of 60 bytes.
    short = []
    for packet in packets:
        data = raw(packet)
        cut = Ether(data[:60])
        cut.wirelen = len(data)
        short.append(cut)
    write("snaplen.pcap", short)


if __name__ == "__main__":
    main()
