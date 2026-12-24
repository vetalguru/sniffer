#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string_view>
#include <variant>

#include "sniffer/address.hpp"
#include "sniffer/bytes.hpp"

namespace sniffer
{

using Timestamp = std::chrono::sys_time<std::chrono::nanoseconds>;

/// What the first byte of a captured frame belongs to. Values are the LINKTYPE_ numbers of pcap files.
enum class LinkType : std::uint16_t
{
    Null = 0,        ///< BSD loopback: four bytes of address family, then IP
    Ethernet = 1,    ///< Ethernet II or 802.3
    Raw = 101,       ///< IPv4 or IPv6 without a link header, as on a WireGuard interface
    Loop = 108,      ///< OpenBSD loopback, same layout as Null
    LinuxSll = 113,  ///< "tcpdump -i any", first version
    LinuxSll2 = 276, ///< "tcpdump -i any", second version
};

/// A frame as it came from an interface or a file.
struct Frame
{
    Timestamp time;
    LinkType linkType = LinkType::Ethernet;
    /// Length on the wire. It exceeds data.size() when the capture kept only the start of the frame.
    std::uint32_t originalLength = 0;
    Bytes data;
};

namespace ether_type
{
constexpr std::uint16_t ipv4 = 0x0800;
constexpr std::uint16_t arp = 0x0806;
constexpr std::uint16_t vlan = 0x8100;
constexpr std::uint16_t ipv6 = 0x86DD;
constexpr std::uint16_t serviceVlan = 0x88A8;
/// Smaller values are the length of an 802.3 frame, not a type.
constexpr std::uint16_t firstType = 0x0600;
} // namespace ether_type

namespace ip_protocol
{
constexpr std::uint8_t hopByHop = 0;
constexpr std::uint8_t icmp = 1;
constexpr std::uint8_t igmp = 2;
constexpr std::uint8_t tcp = 6;
constexpr std::uint8_t udp = 17;
constexpr std::uint8_t routing = 43;
constexpr std::uint8_t fragment = 44;
constexpr std::uint8_t esp = 50;
constexpr std::uint8_t authentication = 51;
constexpr std::uint8_t icmpV6 = 58;
constexpr std::uint8_t noNextHeader = 59;
constexpr std::uint8_t destinationOptions = 60;
} // namespace ip_protocol

struct Link
{
    std::optional<MacAddress> source;
    std::optional<MacAddress> destination;
    /// VLAN number of the outer 802.1Q or 802.1ad tag.
    std::optional<std::uint16_t> vlan;
    /// EtherType after all VLAN tags, or the length of an 802.3 frame.
    std::uint16_t type = 0;
};

struct Arp
{
    static constexpr std::uint16_t request = 1;
    static constexpr std::uint16_t reply = 2;

    std::uint16_t operation = 0;
    MacAddress senderMac;
    IpAddress senderIp;
    MacAddress targetMac;
    IpAddress targetIp;
};

struct Ip
{
    IpAddress source;
    IpAddress destination;
    /// Protocol of the payload, after IPv6 extension headers.
    std::uint8_t protocol = 0;
    /// TTL of IPv4, hop limit of IPv6.
    std::uint8_t hopLimit = 0;
    /// Length on the wire of what follows the IP headers.
    std::uint32_t payloadLength = 0;
    std::uint32_t fragmentOffset = 0;
    bool moreFragments = false;
    /// False only when the whole IPv4 header was captured and its checksum is wrong.
    bool checksumOk = true;

    [[nodiscard]] bool isFragment() const { return moreFragments || fragmentOffset != 0; }
};

struct Tcp
{
    static constexpr std::uint8_t fin = 0x01;
    static constexpr std::uint8_t syn = 0x02;
    static constexpr std::uint8_t rst = 0x04;
    static constexpr std::uint8_t psh = 0x08;
    static constexpr std::uint8_t ack = 0x10;
    static constexpr std::uint8_t urg = 0x20;
    static constexpr std::uint8_t ece = 0x40;
    static constexpr std::uint8_t cwr = 0x80;

    std::uint16_t sourcePort = 0;
    std::uint16_t destinationPort = 0;
    std::uint32_t sequence = 0;
    std::uint32_t acknowledgment = 0;
    std::uint8_t flags = 0;
    std::uint16_t window = 0;
    /// Payload length on the wire.
    std::uint32_t payloadLength = 0;
};

struct Udp
{
    std::uint16_t sourcePort = 0;
    std::uint16_t destinationPort = 0;
    /// Payload length on the wire.
    std::uint32_t payloadLength = 0;
};

/// ICMP and ICMPv6.
struct Icmp
{
    std::uint8_t type = 0;
    std::uint8_t code = 0;
    /// Meaningful for echo messages only.
    std::uint16_t identifier = 0;
    std::uint16_t sequence = 0;
    /// Address a neighbor solicitation or advertisement is about.
    std::optional<IpAddress> target;
};

/// Why decoding stopped before the end of the headers.
enum class Problem : std::uint8_t
{
    None,
    Truncated, ///< the capture ends inside a header
    Malformed, ///< a header contradicts itself
};

/// A decoded frame. It refers to the frame's bytes, so it must not outlive them.
struct Packet
{
    Frame frame;
    Link link;
    std::variant<std::monostate, Arp, Ip> network;
    std::variant<std::monostate, Tcp, Udp, Icmp> transport;
    /// Captured bytes after the last decoded header.
    Bytes payload;
    Problem problem = Problem::None;
    /// Header in which the problem was met, such as "tcp".
    std::string_view problemLayer;

    [[nodiscard]] const Arp* arp() const { return std::get_if<Arp>(&network); }
    [[nodiscard]] const Ip* ip() const { return std::get_if<Ip>(&network); }
    [[nodiscard]] const Tcp* tcp() const { return std::get_if<Tcp>(&transport); }
    [[nodiscard]] const Udp* udp() const { return std::get_if<Udp>(&transport); }
    [[nodiscard]] const Icmp* icmp() const { return std::get_if<Icmp>(&transport); }
};

/// Decodes as many headers as the frame holds. Never fails: what could not be decoded is in `problem`.
Packet decode(const Frame& frame);

} // namespace sniffer
