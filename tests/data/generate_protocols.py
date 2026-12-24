#!/usr/bin/env python3
"""Writes the capture file with protocols above TCP and UDP.

As in generate.py, addresses and names are reserved for documentation. OpenSSL makes the TLS messages
and aioquic the QUIC ones, so they are what real programs send. Passwords and tokens are planted
wherever a protocol has them: the tests check that none of them is ever shown.

    pip install scapy aioquic && python3 tests/data/generate_protocols.py
"""

import contextlib
import ssl
from pathlib import Path

from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection
from aioquic.quic.packet import QuicProtocolVersion
from scapy.all import (
    BOOTP,
    DHCP,
    DNS,
    DNSQR,
    IP,
    TCP,
    UDP,
    DHCP6_Solicit,
    DHCP6OptClientFQDN,
    DHCP6OptClientId,
    Ether,
    IPv6,
    NBNSHeader,
    NBNSQueryRequest,
    NTPHeader,
    Raw,
)
from scapy.contrib.mqtt import MQTT, MQTTConnect, MQTTPublish
from scapy.layers.dhcp6 import DUID_LL
from scapy.layers.snmp import SNMP, SNMPget
from scapy.utils import PcapWriter

HERE = Path(__file__).parent
START = 1700000000
CLIENT, ROUTER = "00:00:5e:00:53:01", "00:00:5e:00:53:ff"
CLIENT4, ROUTER4, SERVER4 = "192.0.2.10", "192.0.2.1", "198.51.100.20"
NOBODY = "0.0.0.0"  # noqa: S104
SECRET = "hunter2"  # noqa: S105


def up(port, payload, source=50000, flags="PA", seq=1000):
    packet = Ether(src=CLIENT, dst=ROUTER) / IP(src=CLIENT4, dst=SERVER4)
    return packet / TCP(sport=source, dport=port, flags=flags, seq=seq, ack=1) / Raw(payload)


def down(port, payload, source=50000):
    packet = Ether(src=ROUTER, dst=CLIENT) / IP(src=SERVER4, dst=CLIENT4)
    return packet / TCP(sport=port, dport=source, flags="PA", seq=1, ack=2000) / Raw(payload)


def udp(port, payload, source=50000, destination=SERVER4):
    return Ether(src=CLIENT, dst=ROUTER) / IP(src=CLIENT4, dst=destination) / UDP(sport=source, dport=port) / payload


def dhcp():
    name = [("hostname", "laptop"), ("vendor_class_id", SECRET), "end"]
    discover = [("message-type", "discover"), ("requested_addr", CLIENT4), *name]
    request = BOOTP(chaddr=bytes.fromhex(CLIENT.replace(":", "")), xid=7)
    broadcast = Ether(src=CLIENT, dst="ff:ff:ff:ff:ff:ff") / IP(src=NOBODY, dst="255.255.255.255")
    yield broadcast / UDP(sport=68, dport=67) / request / DHCP(options=discover)
    answer = BOOTP(op=2, chaddr=bytes.fromhex(CLIENT.replace(":", "")), xid=7, yiaddr=CLIENT4)
    options = [("message-type", "ack"), ("lease_time", 3600), "end"]
    home = Ether(src=ROUTER, dst=CLIENT) / IP(src=ROUTER4, dst=CLIENT4)
    yield home / UDP(sport=67, dport=68) / answer / DHCP(options=options)
    solicit = DHCP6_Solicit(trid=5) / DHCP6OptClientId(duid=DUID_LL(lladdr=CLIENT))
    solicit /= DHCP6OptClientFQDN(fqdn="laptop.example.com")
    yield (
        Ether(src=CLIENT, dst="33:33:00:01:00:02")
        / IPv6(src="fe80::1", dst="ff02::1:2")
        / UDP(sport=546, dport=547)
        / solicit
    )


def tls_hello(name, protocols, version=None):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.set_alpn_protocols(protocols)
    if version:
        context.maximum_version = version
    outgoing = ssl.MemoryBIO()
    connection = context.wrap_bio(ssl.MemoryBIO(), outgoing, server_hostname=name)
    with contextlib.suppress(ssl.SSLWantReadError):
        connection.do_handshake()
    return outgoing.read()


def quic(name, version):
    configuration = QuicConfiguration(is_client=True, alpn_protocols=["h3"], server_name=name)
    configuration.original_version = version
    configuration.supported_versions = [version]
    connection = QuicConnection(configuration=configuration)
    connection.connect(("192.0.2.1", 443), now=0)
    return [data for data, _ in connection.datagrams_to_send(now=0)]


def packets():
    yield from dhcp()

    hello = tls_hello("www.example.com", ["h2", "http/1.1"])
    yield up(443, hello)
    # OpenSSL needs a certificate to answer, so the answer is written by hand.
    extensions = bytes.fromhex("002b0002030400330004001d0000")
    answer = bytes.fromhex("0303") + bytes(32) + b"\x20" + bytes(32) + bytes.fromhex("130100")
    answer += len(extensions).to_bytes(2, "big") + extensions
    answer = b"\x02" + len(answer).to_bytes(3, "big") + answer
    yield down(443, bytes.fromhex("160303") + len(answer).to_bytes(2, "big") + answer)
    yield down(443, bytes.fromhex("1703030010") + bytes(16))
    old = tls_hello("old.example.com", ["http/1.1"], ssl.TLSVersion.TLSv1_2)
    yield up(8443, old[:60], source=50001)
    yield up(8443, old[60:], source=50001, seq=1060)

    for source, name, version in (
        (50002, "video.example.com", QuicProtocolVersion.VERSION_1),
        (50003, "video2.example.com", QuicProtocolVersion.VERSION_2),
    ):
        for datagram in quic(name, version):
            yield udp(443, Raw(datagram), source=source)

    request = f"GET /login?password={SECRET} HTTP/1.1\r\nHost: shop.example.com\r\n"
    request += f"Cookie: {SECRET}\r\nAuthorization: Basic {SECRET}\r\n\r\n"
    yield up(80, request)
    yield down(80, f"HTTP/1.1 302 Found\r\nSet-Cookie: {SECRET}\r\nLocation: /{SECRET}\r\n\r\n{SECRET}")
    yield up(80, f"POST http://user:{SECRET}@shop.example.com/buy HTTP/1.1\r\nHost: shop.example.com\r\n\r\n{SECRET}")
    yield up(554, f"DESCRIBE rtsp://admin:{SECRET}@192.0.2.30/stream RTSP/1.0\r\nCSeq: 2\r\n\r\n")
    yield up(22, b"SSH-2.0-OpenSSH_9.6\r\n")

    dns = bytes(DNS(id=9, rd=1, qd=DNSQR(qname="big.example.com", qtype="TXT")))
    yield up(53, len(dns).to_bytes(2, "big") + dns)

    search = (
        'M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: "ssdp:discover"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n'
    )
    yield udp(1900, Raw(search), destination="239.255.255.250")
    notify = "NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nNT: upnp:rootdevice\r\nNTS: ssdp:alive\r\n\r\n"
    yield udp(1900, Raw(notify), destination="239.255.255.250")

    yield udp(123, NTPHeader(version=4, mode=3), source=123)
    yield udp(123, NTPHeader(version=4, mode=4, stratum=2), source=123)
    yield udp(137, NBNSHeader() / NBNSQueryRequest(QUESTION_NAME="FILESERVER"), source=137, destination="192.0.2.255")
    yield udp(161, SNMP(version=1, community=SECRET, PDU=SNMPget()))
    yield udp(514, Raw(f"<30>Nov 14 22:13:20 router daemon: {SECRET}"))
    invite = f"INVITE sip:alice:{SECRET}@pbx.example.com;transport=udp SIP/2.0\r\nTo: {SECRET}\r\n\r\n"
    yield udp(5060, Raw(invite), source=5060)
    yield udp(5060, Raw(f"SIP/2.0 180 Ringing\r\nTo: {SECRET}\r\n\r\n"), source=5060)
    yield udp(3478, Raw(bytes.fromhex("000100002112a442") + bytes(12)))
    yield udp(51820, Raw(bytes.fromhex("01000000") + bytes(144)))
    yield udp(51820, Raw(bytes.fromhex("04000000") + bytes(76)))

    connect = MQTTConnect(
        protoname="MQTT",
        protolevel=4,
        usernameflag=1,
        passwordflag=1,
        clientId="sensor",
        username=SECRET,
        password=SECRET,
    )
    yield up(1883, bytes(MQTT(type=1) / connect))
    yield up(1883, bytes(MQTT(type=3) / MQTTPublish(topic="home/temperature", value=SECRET)))
    header = bytes.fromhex("fe534d42 4000 0000 00000000 0500 0100 00000000") + bytes(40)
    yield up(445, len(header).to_bytes(4, "big") + header)
    yield down(445, bytes.fromhex("00000040fd534d42") + bytes(60))


def main():
    with PcapWriter(str(HERE / "protocols.pcap"), linktype=1, sync=True) as writer:
        for number, packet in enumerate(packets()):
            packet.time = START + number * 0.125
            writer.write(packet)


if __name__ == "__main__":
    main()
