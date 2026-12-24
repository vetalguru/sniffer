#include "sniffer/printer.hpp"

#include <algorithm>
#include <array>
#include <cstdio>
#include <ctime>
#include <span>
#include <string_view>

#include "sniffer/dns.hpp"

namespace sniffer
{

namespace
{

/// printf into a string, for numbers in a fixed layout.
template <typename... Arguments>
std::string format(const char* pattern, Arguments... arguments)
{
    std::array<char, 64> buffer{};
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg,cert-err33-c): the results are short
    std::snprintf(buffer.data(), buffer.size(), pattern, arguments...);
    return buffer.data();
}

struct Name
{
    unsigned number;
    std::string_view text;
};

/// Finds the text for a number, or an empty string.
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

std::string etherTypeName(std::uint16_t type)
{
    static constexpr std::array<Name, 8> names{{{ether_type::ipv4, "IPv4"},
                                                {ether_type::arp, "ARP"},
                                                {ether_type::ipv6, "IPv6"},
                                                {0x8863, "PPPoE discovery"},
                                                {0x8864, "PPPoE"},
                                                {0x888E, "802.1X"},
                                                {0x88CC, "LLDP"},
                                                {0x893A, "IEEE 1905.1"}}};
    if(type < ether_type::firstType)
    {
        return "802.3";
    }
    const std::string_view name = findName(names, type);
    return "ethertype " + (name.empty() ? format("0x%04x", type) : std::string(name));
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

std::string optionalAddress(const std::optional<MacAddress>& address)
{
    return address ? address->toString() : "unknown";
}

std::string describeArp(const Arp& arp)
{
    if(arp.operation == Arp::request)
    {
        return "ARP who-has " + arp.targetIp.toString() + " tell " + arp.senderIp.toString();
    }
    if(arp.operation == Arp::reply)
    {
        return "ARP " + arp.senderIp.toString() + " is-at " + arp.senderMac.toString();
    }
    return "ARP operation " + std::to_string(arp.operation);
}

std::string describeTcp(const Tcp& tcp)
{
    // tcpdump writes ACK as a dot.
    static constexpr std::array<std::pair<std::uint8_t, char>, 8> letters{{{Tcp::fin, 'F'},
                                                                           {Tcp::syn, 'S'},
                                                                           {Tcp::rst, 'R'},
                                                                           {Tcp::psh, 'P'},
                                                                           {Tcp::ack, '.'},
                                                                           {Tcp::urg, 'U'},
                                                                           {Tcp::ece, 'E'},
                                                                           {Tcp::cwr, 'W'}}};
    std::string text = "Flags [";
    for(const auto& [flag, letter] : letters)
    {
        if((tcp.flags & flag) != 0)
        {
            text += letter;
        }
    }
    text += tcp.flags == 0 ? "none]" : "]";
    text += ", seq " + std::to_string(tcp.sequence);
    if((tcp.flags & Tcp::ack) != 0)
    {
        text += ", ack " + std::to_string(tcp.acknowledgment);
    }
    return text + ", win " + std::to_string(tcp.window) + ", length " + std::to_string(tcp.payloadLength);
}

std::string responseCodeName(std::uint8_t code)
{
    static constexpr std::array<Name, 5> names{
        {{1, "FormErr"}, {2, "ServFail"}, {3, "NXDomain"}, {4, "NotImp"}, {5, "Refused"}}};
    const std::string_view name = findName(names, code);
    return name.empty() ? "error " + std::to_string(code) : std::string(name);
}

std::string describeAnswers(const DnsMessage& message)
{
    if(message.responseCode != 0)
    {
        return ' ' + responseCodeName(message.responseCode);
    }
    std::string text;
    for(const DnsRecord& record : message.answers)
    {
        text += text.empty() ? " " : ", ";
        if(message.questions.empty()) // mDNS answers do not repeat the question
        {
            text += record.name + ' ';
        }
        text += dnsTypeName(record.type);
        if(!record.text.empty())
        {
            text += ' ' + record.text;
        }
    }
    return text.empty() && message.complete ? " no answer" : text;
}

std::string describeDns(const DnsMessage& message, std::uint32_t length)
{
    std::string text = "DNS " + std::to_string(message.identifier);
    if(!message.response && message.recursionDesired)
    {
        text += '+';
    }
    for(const DnsQuestion& question : message.questions)
    {
        text += ' ' + dnsTypeName(question.type) + "? " + question.name;
    }
    if(message.response)
    {
        text += " ->" + describeAnswers(message);
    }
    if(message.truncated || !message.complete)
    {
        text += " [incomplete]";
    }
    return text + " (" + std::to_string(length) + ')';
}

std::string describeUdp(const Udp& udp, Bytes payload)
{
    if(isDnsPort(udp.sourcePort) || isDnsPort(udp.destinationPort))
    {
        const auto message = parseDns(payload);
        if(message)
        {
            return describeDns(*message, udp.payloadLength);
        }
    }
    return "UDP, length " + std::to_string(udp.payloadLength);
}

std::string describeIcmpType(const Icmp& icmp, bool v4)
{
    static constexpr std::array<Name, 9> typesV4{{{0, "echo reply"},
                                                  {3, "unreachable"},
                                                  {4, "source quench"},
                                                  {5, "redirect"},
                                                  {8, "echo request"},
                                                  {9, "router advertisement"},
                                                  {10, "router solicitation"},
                                                  {11, "time exceeded"},
                                                  {12, "parameter problem"}}};
    static constexpr std::array<Name, 6> unreachableV4{{{0, "net unreachable"},
                                                        {1, "host unreachable"},
                                                        {2, "protocol unreachable"},
                                                        {3, "port unreachable"},
                                                        {4, "fragmentation needed"},
                                                        {13, "administratively prohibited"}}};
    static constexpr std::array<Name, 13> typesV6{{{1, "unreachable"},
                                                   {2, "packet too big"},
                                                   {3, "time exceeded"},
                                                   {4, "parameter problem"},
                                                   {128, "echo request"},
                                                   {129, "echo reply"},
                                                   {130, "multicast listener query"},
                                                   {131, "multicast listener report"},
                                                   {133, "router solicitation"},
                                                   {134, "router advertisement"},
                                                   {135, "neighbor solicitation"},
                                                   {136, "neighbor advertisement"},
                                                   {143, "multicast listener report"}}};
    static constexpr std::array<Name, 4> unreachableV6{{{0, "no route"},
                                                        {1, "administratively prohibited"},
                                                        {3, "host unreachable"},
                                                        {4, "port unreachable"}}};
    std::string_view name;
    if(v4 && icmp.type == 3)
    {
        name = findName(unreachableV4, icmp.code);
    }
    if(!v4 && icmp.type == 1)
    {
        name = findName(unreachableV6, icmp.code);
    }
    if(name.empty())
    {
        name = v4 ? findName(typesV4, icmp.type) : findName(typesV6, icmp.type);
    }
    return name.empty() ? "type " + std::to_string(icmp.type) + " code " + std::to_string(icmp.code)
                        : std::string(name);
}

std::string describeIcmp(const Icmp& icmp, const Ip& ip)
{
    const bool v4 = ip.source.isV4();
    std::string text = (v4 ? "ICMP " : "ICMP6 ") + describeIcmpType(icmp, v4);
    if(v4 ? icmp.type == 0 || icmp.type == 8 : icmp.type == 128 || icmp.type == 129)
    {
        text += ", id " + std::to_string(icmp.identifier) + ", seq " + std::to_string(icmp.sequence);
    }
    if(icmp.target)
    {
        text += ", target " + icmp.target->toString();
    }
    return text + ", length " + std::to_string(ip.payloadLength);
}

std::string describeIp(const Packet& packet, const Ip& ip)
{
    std::string source = ip.source.toString();
    std::string destination = ip.destination.toString();
    std::string text;
    if(const Tcp* tcp = packet.tcp())
    {
        source += '.' + std::to_string(tcp->sourcePort);
        destination += '.' + std::to_string(tcp->destinationPort);
        text = describeTcp(*tcp);
    }
    else if(const Udp* udp = packet.udp())
    {
        source += '.' + std::to_string(udp->sourcePort);
        destination += '.' + std::to_string(udp->destinationPort);
        text = describeUdp(*udp, packet.payload);
    }
    else if(const Icmp* icmp = packet.icmp())
    {
        text = describeIcmp(*icmp, ip);
    }
    else
    {
        text = ipProtocolName(ip.protocol) + ", length " + std::to_string(ip.payloadLength);
    }
    std::string result = ip.source.isV4() ? "IP " : "IP6 ";
    result += source;
    result += " > ";
    result += destination;
    result += ": ";
    result += text;
    if(ip.isFragment())
    {
        result += ", fragment at " + std::to_string(ip.fragmentOffset) + (ip.moreFragments ? "+" : "");
    }
    if(!ip.checksumOk)
    {
        result += " [bad ip checksum]";
    }
    return result;
}

std::string linkAddresses(const Link& link)
{
    if(!link.source && !link.destination)
    {
        return "no link addresses";
    }
    std::string text = optionalAddress(link.source) + " > " + optionalAddress(link.destination);
    if(link.vlan)
    {
        text += ", vlan " + std::to_string(*link.vlan);
    }
    return text;
}

} // namespace

std::string formatTime(Timestamp time, bool utc)
{
    const auto sinceEpoch = time.time_since_epoch();
    const auto seconds = std::chrono::floor<std::chrono::seconds>(sinceEpoch);
    const auto microseconds = std::chrono::floor<std::chrono::microseconds>(sinceEpoch - seconds);
    const auto clock = static_cast<std::time_t>(seconds.count());
    std::tm parts{};
    if(utc)
    {
        gmtime_r(&clock, &parts);
    }
    else
    {
        localtime_r(&clock, &parts);
    }
    return format("%02d:%02d:%02d.%06d", parts.tm_hour, parts.tm_min, parts.tm_sec,
                  static_cast<int>(microseconds.count()));
}

std::string describe(const Packet& packet)
{
    std::string text;
    if(const Ip* ip = packet.ip())
    {
        text = describeIp(packet, *ip);
    }
    else if(const Arp* arp = packet.arp())
    {
        text = describeArp(*arp);
    }
    else
    {
        text = linkAddresses(packet.link) + ", " + etherTypeName(packet.link.type) + ", length " +
               std::to_string(packet.frame.originalLength);
    }
    if(packet.problem != Problem::None)
    {
        text += packet.problem == Problem::Truncated ? " [truncated " : " [malformed ";
        text += packet.problemLayer;
        text += ']';
    }
    return text;
}

std::string hexDump(Bytes data)
{
    constexpr std::size_t width = 16;
    std::string text;
    for(std::size_t start = 0; start < data.size(); start += width)
    {
        const Bytes line = data.subspan(start, std::min(width, data.size() - start));
        text += format("        0x%04x: ", static_cast<unsigned>(start));
        std::string characters;
        for(std::size_t i = 0; i < width; ++i)
        {
            if(i % 2 == 0)
            {
                text += ' ';
            }
            text += i < line.size() ? format("%02x", line[i]) : "  ";
            if(i < line.size())
            {
                characters += line[i] >= 0x20 && line[i] < 0x7F ? static_cast<char>(line[i]) : '.';
            }
        }
        text += "  " + characters + '\n';
    }
    return text;
}

std::string formatPacket(const Packet& packet, const PrintOptions& options)
{
    std::string text = formatTime(packet.frame.time, options.utc) + ' ';
    if(options.linkHeader && (packet.ip() != nullptr || packet.arp() != nullptr))
    {
        text += linkAddresses(packet.link) + ", " + etherTypeName(packet.link.type) + ", length " +
                std::to_string(packet.frame.originalLength) + ": ";
    }
    text += describe(packet) + '\n';
    if(options.hexDump)
    {
        text += hexDump(packet.frame.data);
    }
    return text;
}

} // namespace sniffer
