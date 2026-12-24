#include "sniffer/filter.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <limits>
#include <optional>
#include <string>
#include <utility>

#include "sniffer/error.hpp"

namespace sniffer
{

namespace
{

constexpr std::uint32_t maximumPort = 0xFFFF;
constexpr std::uint32_t maximumVlan = 0x0FFF;

std::optional<std::uint32_t> parseNumber(std::string_view text, std::uint32_t maximum)
{
    std::uint32_t value = 0;
    const char* end = text.data() + text.size();
    const auto [stop, error] = std::from_chars(text.data(), end, value);
    if(error != std::errc{} || stop != end || value > maximum)
    {
        return std::nullopt;
    }
    return value;
}

std::vector<std::string_view> split(std::string_view text)
{
    constexpr std::string_view spaces = " \t\n";
    constexpr std::string_view single = "()!";
    constexpr std::string_view separators = " \t\n()!";
    std::vector<std::string_view> words;
    std::size_t position = 0;
    while((position = text.find_first_not_of(spaces, position)) != std::string_view::npos)
    {
        std::size_t end = position + 1;
        if(single.find(text[position]) == std::string_view::npos)
        {
            end = std::min(text.find_first_of(separators, position), text.size());
        }
        words.push_back(text.substr(position, end - position));
        position = end;
    }
    return words;
}

/// Applies `matches` to the ends of a packet that the direction asks for.
template <typename Direction, typename Value, typename Predicate>
bool matchesEnds(Direction direction, const Value& source, const Value& destination, const Predicate& matches)
{
    return (direction != Direction::Destination && matches(source)) ||
           (direction != Direction::Source && matches(destination));
}

} // namespace

/// Recursive descent parser that emits the program as it goes.
///
///     expression = factor { ( "and" | "or" ) factor }
///     factor     = "not" factor | "(" expression ")" | primitive
///
/// As in tcpdump, "and" and "or" have the same precedence and are taken from left to right.
class FilterParser
{
public:
    FilterParser(std::string_view text, std::vector<Filter::Instruction>& program)
        : m_words(split(text))
        , m_program(program)
    {
    }

    void parse()
    {
        if(m_words.empty())
        {
            return;
        }
        parseExpression();
        if(m_position != m_words.size())
        {
            fail("\"" + std::string(peek()) + "\" is out of place");
        }
    }

private:
    using Protocol = Filter::Protocol;
    using Direction = Filter::Direction;
    using Operation = Filter::Operation;

    [[noreturn]] static void fail(const std::string& problem) { throw Error("filter: " + problem); }

    /// The next word, or an empty one at the end.
    [[nodiscard]] std::string_view peek() const
    {
        return m_position < m_words.size() ? m_words[m_position] : std::string_view();
    }

    bool accept(std::string_view word)
    {
        const bool found = peek() == word && !word.empty();
        m_position += found ? 1 : 0;
        return found;
    }

    /// Takes the next word, which has to be there.
    std::string_view take(const char* expected)
    {
        if(m_position == m_words.size())
        {
            fail(std::string(expected) + " is missing at the end");
        }
        return m_words[m_position++];
    }

    void parseExpression()
    {
        parseFactor();
        for(;;)
        {
            Filter::Instruction jump;
            if(accept("and") || accept("&&"))
            {
                jump.operation = Operation::JumpIfFalse;
            }
            else if(accept("or") || accept("||"))
            {
                jump.operation = Operation::JumpIfTrue;
            }
            else
            {
                return;
            }
            const std::size_t position = m_program.size();
            m_program.push_back(jump);
            parseFactor();
            m_program[position].target = m_program.size();
        }
    }

    void parseFactor()
    {
        constexpr int maximumDepth = 100;
        if(++m_depth > maximumDepth)
        {
            fail("it is nested too deeply");
        }
        if(accept("not") || accept("!"))
        {
            parseFactor();
            Filter::Instruction negate;
            negate.operation = Operation::Negate;
            m_program.push_back(negate);
        }
        else if(accept("("))
        {
            parseExpression();
            if(!accept(")"))
            {
                fail("\")\" is missing");
            }
        }
        else
        {
            parsePrimitive();
        }
        --m_depth;
    }

    void parsePrimitive()
    {
        Filter::Instruction instruction;
        if(parseSimple(instruction))
        {
            m_program.push_back(instruction);
            return;
        }
        const bool hasProtocol = parseProtocol(instruction);
        const bool hasDirection = parseDirection(instruction);
        if(parseTyped(instruction, hasDirection))
        {
            m_previous = instruction;
        }
        else if(!hasProtocol)
        {
            // "port 80 or 443": a lone value repeats the words before the previous one.
            const std::string word(take("a condition"));
            if(!m_previous)
            {
                fail("\"" + word + "\" is not known");
            }
            instruction = *m_previous;
            setValue(instruction, word);
        }
        m_program.push_back(instruction);
    }

    /// Conditions that take no protocol and no direction.
    bool parseSimple(Filter::Instruction& instruction)
    {
        constexpr std::uint32_t maximum = std::numeric_limits<std::uint32_t>::max();
        if(accept("vlan"))
        {
            instruction.operation = Operation::TestVlan;
            instruction.last = maximumVlan;
            if(const auto number = parseNumber(peek(), maximumVlan))
            {
                ++m_position;
                instruction.first = *number;
                instruction.last = *number;
            }
            return true;
        }
        if(accept("broadcast"))
        {
            instruction.operation = Operation::TestBroadcast;
            return true;
        }
        if(accept("multicast"))
        {
            instruction.operation = Operation::TestMulticast;
            return true;
        }
        const bool less = accept("less");
        if(!less && !accept("greater"))
        {
            return false;
        }
        instruction.operation = less ? Operation::TestLess : Operation::TestGreater;
        const std::string_view word = take("a length");
        const auto length = parseNumber(word, maximum);
        if(!length)
        {
            fail("\"" + std::string(word) + "\" is not a length");
        }
        instruction.first = *length;
        return true;
    }

    bool parseProtocol(Filter::Instruction& instruction)
    {
        static constexpr std::array<std::pair<std::string_view, Protocol>, 9> names{{
            {"ether", Protocol::Ether},
            {"arp", Protocol::Arp},
            {"ip", Protocol::Ip},
            {"ip6", Protocol::Ip6},
            {"tcp", Protocol::Tcp},
            {"udp", Protocol::Udp},
            {"icmp", Protocol::Icmp},
            {"icmp6", Protocol::Icmp6},
            {"igmp", Protocol::Igmp},
        }};
        for(const auto& [name, protocol] : names)
        {
            if(accept(name))
            {
                instruction.protocol = protocol;
                return true;
            }
        }
        return false;
    }

    bool parseDirection(Filter::Instruction& instruction)
    {
        if(accept("src"))
        {
            instruction.direction = Direction::Source;
            return true;
        }
        if(accept("dst"))
        {
            instruction.direction = Direction::Destination;
            return true;
        }
        return false;
    }

    /// Reads "host", "net", "port" or "portrange" with its value. After a direction "host" may be left out.
    bool parseTyped(Filter::Instruction& instruction, bool hasDirection)
    {
        const bool ether = instruction.protocol == Protocol::Ether;
        if(accept("net"))
        {
            instruction.operation = Operation::TestNetwork;
            m_expected = "a network";
        }
        else if(accept("port"))
        {
            instruction.operation = Operation::TestPorts;
            m_expected = "a port";
        }
        else if(accept("portrange"))
        {
            instruction.operation = Operation::TestPorts;
            m_expected = "a port range";
        }
        else if(accept("host") || hasDirection)
        {
            instruction.operation = ether ? Operation::TestMac : Operation::TestNetwork;
            m_expected = "an address";
        }
        else if(ether)
        {
            fail(R"("ether" needs "host", "src" or "dst")");
        }
        else
        {
            return false;
        }
        checkProtocol(instruction);
        setValue(instruction, take(m_expected));
        return true;
    }

    /// Refuses combinations that could never match, such as "arp port 53".
    static void checkProtocol(const Filter::Instruction& instruction)
    {
        const Protocol protocol = instruction.protocol;
        const bool transport = protocol == Protocol::Tcp || protocol == Protocol::Udp;
        const bool network =
            protocol == Protocol::Ip || protocol == Protocol::Ip6 || protocol == Protocol::Arp;
        const bool fits = protocol == Protocol::Any ||
                          (instruction.operation == Operation::TestPorts && transport) ||
                          (instruction.operation == Operation::TestNetwork && network) ||
                          (instruction.operation == Operation::TestMac && protocol == Protocol::Ether);
        if(!fits)
        {
            fail("this protocol does not have such a property");
        }
    }

    /// Reads the value that the operation of the instruction needs.
    void setValue(Filter::Instruction& instruction, std::string_view word)
    {
        bool valid = false;
        if(instruction.operation == Operation::TestPorts)
        {
            const std::size_t dash = word.find('-');
            const auto first = parseNumber(word.substr(0, dash), maximumPort);
            const auto last =
                dash == std::string_view::npos ? first : parseNumber(word.substr(dash + 1), maximumPort);
            valid = first && last && *first <= *last;
            instruction.first = first.value_or(0);
            instruction.last = last.value_or(0);
        }
        else if(instruction.operation == Operation::TestMac)
        {
            const auto mac = MacAddress::parse(word);
            valid = mac.has_value();
            instruction.mac = mac.value_or(MacAddress());
        }
        else if(const auto network = IpNetwork::parse(word))
        {
            valid = true;
            instruction.network = *network;
        }
        if(!valid)
        {
            fail("\"" + std::string(word) + "\" is not " + m_expected);
        }
    }

    std::vector<std::string_view> m_words;
    std::size_t m_position = 0;
    int m_depth = 0;
    /// What the last typed condition wants, for messages.
    const char* m_expected = "a condition";
    std::optional<Filter::Instruction> m_previous;
    std::vector<Filter::Instruction>& m_program;
};

Filter::Filter(std::string_view text)
{
    FilterParser(text, m_program).parse();
}

bool Filter::matchesProtocol(const Packet& packet, Protocol protocol)
{
    const Ip* ip = packet.ip();
    const auto carries = [ip](std::uint8_t number)
    {
        return ip != nullptr && ip->protocol == number;
    };
    const bool v4 = ip != nullptr && ip->source.isV4();
    switch(protocol)
    {
    case Protocol::Any:
    case Protocol::Ether:
        break;
    case Protocol::Arp:
        return packet.arp() != nullptr;
    case Protocol::Ip:
        return v4;
    case Protocol::Ip6:
        return ip != nullptr && !v4;
    case Protocol::Tcp:
        return carries(ip_protocol::tcp);
    case Protocol::Udp:
        return carries(ip_protocol::udp);
    case Protocol::Icmp:
        return v4 && carries(ip_protocol::icmp);
    case Protocol::Icmp6:
        return !v4 && carries(ip_protocol::icmpV6);
    case Protocol::Igmp:
        return v4 && carries(ip_protocol::igmp);
    }
    return true;
}

bool Filter::test(const Packet& packet, const Instruction& instruction)
{
    if(!matchesProtocol(packet, instruction.protocol))
    {
        return false;
    }
    const auto inRange = [&](std::uint32_t value)
    {
        return value >= instruction.first && value <= instruction.last;
    };
    const auto inNetwork = [&](const IpAddress& address)
    {
        return instruction.network.contains(address);
    };
    const auto isMac = [&](const std::optional<MacAddress>& mac)
    {
        return mac == instruction.mac;
    };
    const Link& link = packet.link;
    switch(instruction.operation)
    {
    case Operation::TestNetwork:
        if(const Arp* arp = packet.arp())
        {
            return matchesEnds(instruction.direction, arp->senderIp, arp->targetIp, inNetwork);
        }
        if(const Ip* ip = packet.ip())
        {
            return matchesEnds(instruction.direction, ip->source, ip->destination, inNetwork);
        }
        return false;
    case Operation::TestMac:
        return matchesEnds(instruction.direction, link.source, link.destination, isMac);
    case Operation::TestPorts:
        if(const Tcp* tcp = packet.tcp())
        {
            return matchesEnds(instruction.direction, tcp->sourcePort, tcp->destinationPort, inRange);
        }
        if(const Udp* udp = packet.udp())
        {
            return matchesEnds(instruction.direction, udp->sourcePort, udp->destinationPort, inRange);
        }
        return false;
    case Operation::TestVlan:
        return link.vlan && inRange(*link.vlan);
    case Operation::TestBroadcast:
        return link.destination && link.destination->isBroadcast();
    case Operation::TestMulticast:
        return link.destination && link.destination->isGroup();
    case Operation::TestLess:
        return packet.frame.originalLength <= instruction.first;
    case Operation::TestGreater:
        return packet.frame.originalLength >= instruction.first;
    default:
        return true; // the protocol was all there was to test
    }
}

bool Filter::matches(const Packet& packet) const
{
    bool result = true;
    for(std::size_t position = 0; position < m_program.size(); ++position)
    {
        const Instruction& instruction = m_program[position];
        switch(instruction.operation)
        {
        case Operation::Negate:
            result = !result;
            break;
        case Operation::JumpIfFalse:
        case Operation::JumpIfTrue:
            if(result == (instruction.operation == Operation::JumpIfTrue))
            {
                position = instruction.target - 1;
            }
            break;
        default:
            result = test(packet, instruction);
        }
    }
    return result;
}

} // namespace sniffer
