#include "sniffer/text.hpp"

#include <algorithm>

#include "sniffer/packet.hpp"

namespace sniffer
{

std::string_view findName(std::span<const Name> names, unsigned number)
{
    for(const Name& name : names)
    {
        if(name.number == number)
        {
            return name.text;
        }
    }
    return {};
}

std::string makePrintable(std::string_view text)
{
    std::string result(text);
    std::ranges::replace_if(
        result,
        [](char c)
        {
            return c < ' ' || c > '~';
        },
        '?');
    return result;
}

std::string ipProtocolName(std::uint8_t protocol)
{
    static constexpr std::array<Name, 16> names{{{ip_protocol::hopByHop, "hop-by-hop options"},
                                                 {ip_protocol::routing, "routing header"},
                                                 {ip_protocol::fragment, "fragment header"},
                                                 {ip_protocol::authentication, "authentication header"},
                                                 {ip_protocol::destinationOptions, "destination options"},
                                                 {ip_protocol::icmp, "ICMP"},
                                                 {ip_protocol::igmp, "IGMP"},
                                                 {ip_protocol::tcp, "TCP"},
                                                 {ip_protocol::udp, "UDP"},
                                                 {47, "GRE"},
                                                 {ip_protocol::esp, "ESP"},
                                                 {ip_protocol::icmpV6, "ICMP6"},
                                                 {ip_protocol::noNextHeader, "no next header"},
                                                 {89, "OSPF"},
                                                 {112, "VRRP"},
                                                 {132, "SCTP"}}};
    const std::string_view name = findName(names, protocol);
    return name.empty() ? "protocol " + std::to_string(protocol) : std::string(name);
}

} // namespace sniffer
