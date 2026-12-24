// Ethernet: IEEE 802.3, 802.1Q. ARP: RFC 826. IPv4: RFC 791. IPv6: RFC 8200. ICMP: RFC 792. ICMPv6:
// RFC 4443, 4861. UDP: RFC 768. TCP: RFC 9293. Linux cooked headers: tcpdump.org/linktypes.

#include "sniffer/packet.hpp"

#include <algorithm>

namespace sniffer
{

namespace
{

constexpr std::size_t wordSize = 4;

void stop(Packet& packet, Problem problem, std::string_view layer)
{
    packet.problem = problem;
    packet.problemLayer = layer;
}

/// Ones' complement sum over a whole IPv4 header, checksum included, is 0xFFFF when it is intact.
bool checksumMatches(Bytes header)
{
    std::uint32_t sum = 0;
    Reader reader(header);
    while(reader.remaining() > 0)
    {
        sum += reader.u16();
    }
    sum = (sum & 0xFFFFU) + (sum >> 16U);
    sum = (sum & 0xFFFFU) + (sum >> 16U);
    return sum == 0xFFFFU;
}

void decodeTcp(Packet& packet, const Ip& ip)
{
    constexpr std::size_t minimumHeader = 20;
    Reader reader(packet.payload);
    Tcp tcp;
    tcp.sourcePort = reader.u16();
    tcp.destinationPort = reader.u16();
    tcp.sequence = reader.u32();
    tcp.acknowledgment = reader.u32();
    const std::size_t headerLength = (reader.u8() >> 4U) * wordSize;
    tcp.flags = reader.u8();
    tcp.window = reader.u16();
    reader.skip(4); // checksum, urgent pointer
    if(!reader.ok())
    {
        return stop(packet, Problem::Truncated, "tcp");
    }
    if(headerLength < minimumHeader || headerLength > ip.payloadLength)
    {
        return stop(packet, Problem::Malformed, "tcp");
    }
    tcp.payloadLength = ip.payloadLength - static_cast<std::uint32_t>(headerLength);
    packet.transport = tcp;
    // Options may be cut off; the fixed part is still worth showing.
    packet.payload = packet.payload.subspan(std::min(headerLength, packet.payload.size()));
}

void decodeUdp(Packet& packet, const Ip& ip)
{
    constexpr std::uint32_t headerLength = 8;
    Reader reader(packet.payload);
    Udp udp;
    udp.sourcePort = reader.u16();
    udp.destinationPort = reader.u16();
    std::uint32_t length = reader.u16();
    reader.skip(2); // checksum
    if(!reader.ok())
    {
        return stop(packet, Problem::Truncated, "udp");
    }
    if(length == 0) // jumbogram, or a segment the network card will split
    {
        length = ip.payloadLength;
    }
    // Only the first fragment has this header, and its length covers the whole datagram.
    if(length < headerLength || (length > ip.payloadLength && !ip.isFragment()))
    {
        return stop(packet, Problem::Malformed, "udp");
    }
    udp.payloadLength = length - headerLength;
    packet.transport = udp;
    packet.payload = reader.rest().first(std::min<std::size_t>(udp.payloadLength, reader.remaining()));
}

void decodeIcmp(Packet& packet, const Ip& ip)
{
    constexpr std::uint8_t neighborSolicitation = 135;
    constexpr std::uint8_t neighborAdvertisement = 136;
    Reader reader(packet.payload);
    Icmp icmp;
    icmp.type = reader.u8();
    icmp.code = reader.u8();
    reader.skip(2); // checksum
    icmp.identifier = reader.u16();
    icmp.sequence = reader.u16();
    if(!reader.ok())
    {
        return stop(packet, Problem::Truncated, "icmp");
    }
    if(ip.protocol == ip_protocol::icmpV6 &&
       (icmp.type == neighborSolicitation || icmp.type == neighborAdvertisement))
    {
        const Bytes target = reader.take(IpAddress::v6Size);
        if(!reader.ok())
        {
            return stop(packet, Problem::Truncated, "icmp");
        }
        icmp.target = IpAddress(target);
    }
    packet.transport = icmp;
    packet.payload = reader.rest();
}

void decodeTransport(Packet& packet, const Ip& ip)
{
    if(ip.fragmentOffset != 0)
    {
        return; // the transport header is in the first fragment
    }
    if(ip.protocol == ip_protocol::tcp)
    {
        decodeTcp(packet, ip);
    }
    else if(ip.protocol == ip_protocol::udp)
    {
        decodeUdp(packet, ip);
    }
    else if(ip.protocol == (ip.source.isV4() ? ip_protocol::icmp : ip_protocol::icmpV6))
    {
        decodeIcmp(packet, ip);
    }
}

void decodeIpV4(Packet& packet)
{
    constexpr std::size_t minimumHeader = 20;
    const Bytes data = packet.payload;
    Reader reader(data);
    Ip ip;
    const std::uint8_t versionAndLength = reader.u8();
    reader.skip(1); // type of service
    std::size_t totalLength = reader.u16();
    reader.skip(2); // identification
    const std::uint16_t fragment = reader.u16();
    ip.hopLimit = reader.u8();
    ip.protocol = reader.u8();
    reader.skip(2); // checksum
    ip.source = IpAddress(reader.take(IpAddress::v4Size));
    ip.destination = IpAddress(reader.take(IpAddress::v4Size));
    if(!reader.ok())
    {
        return stop(packet, Problem::Truncated, "ip");
    }
    const std::size_t headerLength = (versionAndLength & 0x0FU) * wordSize;
    if(totalLength == 0) // a segment the network card will split
    {
        totalLength = data.size();
    }
    if(versionAndLength >> 4U != 4 || headerLength < minimumHeader || totalLength < headerLength)
    {
        return stop(packet, Problem::Malformed, "ip");
    }
    ip.payloadLength = static_cast<std::uint32_t>(totalLength - headerLength);
    ip.moreFragments = (fragment & 0x2000U) != 0;
    ip.fragmentOffset = (fragment & 0x1FFFU) * 8U;
    if(data.size() < headerLength)
    {
        packet.network = ip;
        packet.payload = {};
        return stop(packet, Problem::Truncated, "ip");
    }
    ip.checksumOk = checksumMatches(data.first(headerLength));
    packet.network = ip;
    // Short frames are padded to the Ethernet minimum; the padding is not payload.
    packet.payload = data.first(std::min(totalLength, data.size())).subspan(headerLength);
    decodeTransport(packet, ip);
}

bool isExtensionHeader(std::uint8_t protocol)
{
    return protocol == ip_protocol::hopByHop || protocol == ip_protocol::routing ||
           protocol == ip_protocol::fragment || protocol == ip_protocol::authentication ||
           protocol == ip_protocol::destinationOptions;
}

void decodeIpV6(Packet& packet)
{
    Reader reader(packet.payload);
    Ip ip;
    const std::uint32_t versionAndFlow = reader.u32();
    ip.payloadLength = reader.u16();
    ip.protocol = reader.u8();
    ip.hopLimit = reader.u8();
    ip.source = IpAddress(reader.take(IpAddress::v6Size));
    ip.destination = IpAddress(reader.take(IpAddress::v6Size));
    if(!reader.ok())
    {
        return stop(packet, Problem::Truncated, "ip6");
    }
    if(versionAndFlow >> 28U != 6)
    {
        return stop(packet, Problem::Malformed, "ip6");
    }
    if(ip.payloadLength == 0 && ip.protocol != ip_protocol::noNextHeader) // jumbogram or an unsplit segment
    {
        ip.payloadLength = static_cast<std::uint32_t>(reader.remaining());
    }

    Reader extensions(reader.rest().first(std::min<std::size_t>(ip.payloadLength, reader.remaining())));
    while(isExtensionHeader(ip.protocol) && ip.fragmentOffset == 0)
    {
        const std::size_t start = extensions.offset();
        const std::uint8_t current = ip.protocol;
        const std::uint8_t next = extensions.u8();
        const std::size_t length = extensions.u8();
        if(current == ip_protocol::fragment)
        {
            const std::uint16_t fragment = extensions.u16();
            extensions.skip(4); // identification
            ip.fragmentOffset = fragment & 0xFFF8U;
            ip.moreFragments = (fragment & 1U) != 0;
        }
        else if(current == ip_protocol::authentication)
        {
            extensions.skip((length + 2) * wordSize - 2);
        }
        else
        {
            extensions.skip((length + 1) * 8 - 2);
        }
        if(!extensions.ok())
        {
            packet.network = ip;
            packet.payload = {};
            return stop(packet, Problem::Truncated, "ip6");
        }
        ip.protocol = next;
        ip.payloadLength -= static_cast<std::uint32_t>(extensions.offset() - start);
    }
    packet.network = ip;
    packet.payload = extensions.rest();
    decodeTransport(packet, ip);
}

void decodeArp(Packet& packet)
{
    constexpr std::uint16_t ethernetHardware = 1;
    Reader reader(packet.payload);
    const std::uint16_t hardware = reader.u16();
    const std::uint16_t protocol = reader.u16();
    const std::uint8_t hardwareSize = reader.u8();
    const std::uint8_t protocolSize = reader.u8();
    Arp arp;
    arp.operation = reader.u16();
    arp.senderMac = MacAddress(reader.take(MacAddress::size));
    arp.senderIp = IpAddress(reader.take(IpAddress::v4Size));
    arp.targetMac = MacAddress(reader.take(MacAddress::size));
    arp.targetIp = IpAddress(reader.take(IpAddress::v4Size));
    if(!reader.ok())
    {
        return stop(packet, Problem::Truncated, "arp");
    }
    if(hardware != ethernetHardware || protocol != ether_type::ipv4 || hardwareSize != MacAddress::size ||
       protocolSize != IpAddress::v4Size)
    {
        return stop(packet, Problem::Malformed, "arp");
    }
    packet.network = arp;
    packet.payload = {};
}

void decodeNetwork(Packet& packet)
{
    if(packet.link.type == ether_type::ipv4)
    {
        decodeIpV4(packet);
    }
    else if(packet.link.type == ether_type::ipv6)
    {
        decodeIpV6(packet);
    }
    else if(packet.link.type == ether_type::arp)
    {
        decodeArp(packet);
    }
}

/// Reads VLAN tags, of which QinQ has two. `packet.link.type` holds the type read so far.
bool decodeVlanTags(Packet& packet, Reader& reader)
{
    while(packet.link.type == ether_type::vlan || packet.link.type == ether_type::serviceVlan)
    {
        const std::uint16_t tag = reader.u16();
        packet.link.type = reader.u16();
        if(!reader.ok())
        {
            stop(packet, Problem::Truncated, "vlan");
            return false;
        }
        if(!packet.link.vlan)
        {
            packet.link.vlan = tag & 0x0FFFU;
        }
    }
    return true;
}

void decodeEthernet(Packet& packet)
{
    Reader reader(packet.frame.data);
    const MacAddress destination(reader.take(MacAddress::size));
    const MacAddress source(reader.take(MacAddress::size));
    packet.link.type = reader.u16();
    if(!reader.ok())
    {
        return stop(packet, Problem::Truncated, "ether");
    }
    packet.link.destination = destination;
    packet.link.source = source;
    const bool complete = decodeVlanTags(packet, reader);
    packet.payload = reader.rest();
    if(complete)
    {
        decodeNetwork(packet);
    }
}

void decodeCooked(Packet& packet)
{
    Reader reader(packet.frame.data);
    std::uint16_t addressSize = 0;
    Bytes address;
    if(packet.frame.linkType == LinkType::LinuxSll2)
    {
        packet.link.type = reader.u16();
        reader.skip(9); // reserved, interface index, hardware type, packet type
        addressSize = reader.u8();
        address = reader.take(8);
    }
    else
    {
        reader.skip(4); // packet type, hardware type
        addressSize = reader.u16();
        address = reader.take(8);
        packet.link.type = reader.u16();
    }
    if(!reader.ok())
    {
        packet.link.type = 0;
        return stop(packet, Problem::Truncated, "cooked");
    }
    if(addressSize == MacAddress::size)
    {
        packet.link.source = MacAddress(address);
    }
    const bool complete = decodeVlanTags(packet, reader);
    packet.payload = reader.rest();
    if(complete)
    {
        decodeNetwork(packet);
    }
}

/// IP without a link type field: the version tells IPv4 from IPv6.
void decodeRaw(Packet& packet, std::size_t headerLength)
{
    Reader reader(packet.frame.data);
    reader.skip(headerLength);
    const std::uint8_t version = Reader(reader.rest()).u8() >> 4U;
    if(!reader.ok() || reader.remaining() == 0)
    {
        return stop(packet, Problem::Truncated, "raw");
    }
    packet.payload = reader.rest();
    if(version != 4 && version != 6)
    {
        return stop(packet, Problem::Malformed, "raw");
    }
    packet.link.type = version == 4 ? ether_type::ipv4 : ether_type::ipv6;
    decodeNetwork(packet);
}

} // namespace

Packet decode(const Frame& frame)
{
    constexpr std::size_t loopbackHeader = 4;
    Packet packet;
    packet.frame = frame;
    packet.payload = frame.data;
    switch(frame.linkType)
    {
    case LinkType::Ethernet:
        decodeEthernet(packet);
        break;
    case LinkType::LinuxSll:
    case LinkType::LinuxSll2:
        decodeCooked(packet);
        break;
    case LinkType::Raw:
        decodeRaw(packet, 0);
        break;
    case LinkType::Null:
    case LinkType::Loop:
        decodeRaw(packet, loopbackHeader);
        break;
    }
    return packet;
}

} // namespace sniffer
