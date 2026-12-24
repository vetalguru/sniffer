#pragma once

#include <cstddef>
#include <cstdint>
#include <string_view>
#include <vector>

#include "sniffer/address.hpp"
#include "sniffer/packet.hpp"

namespace sniffer
{

/// Packet filter in a subset of the tcpdump language, for example "tcp port 443 and not host 192.0.2.1".
///
/// It works on decoded packets, so unlike in tcpdump it sees through VLAN tags and IPv6 extension headers.
class Filter
{
public:
    /// Accepts every packet.
    Filter() = default;

    /// Throws Error that explains the first mistake. An empty text accepts every packet.
    explicit Filter(std::string_view text);

    [[nodiscard]] bool matches(const Packet& packet) const;

private:
    friend class FilterParser;

    enum class Protocol : std::uint8_t
    {
        Any,
        Ether,
        Arp,
        Ip,
        Ip6,
        Tcp,
        Udp,
        Icmp,
        Icmp6,
        Igmp,
    };

    enum class Direction : std::uint8_t
    {
        Either,
        Source,
        Destination,
    };

    enum class Operation : std::uint8_t
    {
        TestProtocol,
        TestNetwork,
        TestMac,
        TestPorts,
        TestVlan,
        TestBroadcast,
        TestMulticast,
        TestLess,
        TestGreater,
        Negate,
        JumpIfFalse,
        JumpIfTrue,
    };

    /// The filter is a small program with one boolean register: a test sets it, a jump skips the rest of an
    /// "and" or an "or" whose outcome is known. Running it needs neither recursion nor memory.
    struct Instruction
    {
        Operation operation = Operation::TestProtocol;
        Protocol protocol = Protocol::Any;
        Direction direction = Direction::Either;
        IpNetwork network{{}, 0};
        MacAddress mac;
        /// Range of ports or VLAN numbers; the limit for "less" and "greater".
        std::uint32_t first = 0;
        std::uint32_t last = 0;
        /// Index of the instruction to go to.
        std::size_t target = 0;
    };

    static bool matchesProtocol(const Packet& packet, Protocol protocol);
    static bool test(const Packet& packet, const Instruction& instruction);

    std::vector<Instruction> m_program;
};

} // namespace sniffer
