// NTP: RFC 5905. STUN: RFC 8489, TURN: RFC 8656. WireGuard: wireguard.com/protocol. NetBIOS: RFC 1002. SNMP:
// RFC 1157, 3416, 3412. MQTT: OASIS 3.1.1 and 5.0. SMB: MS-SMB2, MS-CIFS. Syslog: RFC 5424. SSH: RFC 4253.

#include <algorithm>
#include <string_view>

#include "sniffer/protocols.hpp"
#include "sniffer/text.hpp"

namespace sniffer
{

namespace
{

std::string toText(Bytes bytes)
{
    return makePrintable(std::string(bytes.begin(), bytes.end()));
}

/// Name for a number, or "<what> <number>".
std::string nameOrNumber(std::span<const Name> names, unsigned number, std::string_view what)
{
    const std::string_view name = findName(names, number);
    return name.empty() ? std::string(what) + ' ' + std::to_string(number) : std::string(name);
}

} // namespace

std::string describeNtp(Bytes data)
{
    static constexpr std::array<Name, 5> modes{
        {{1, "symmetric active"}, {2, "symmetric passive"}, {3, "client"}, {4, "server"}, {5, "broadcast"}}};
    constexpr std::size_t headerSize = 48;
    constexpr unsigned server = 4;
    if(data.size() < headerSize)
    {
        return {};
    }
    const unsigned version = (data[0] >> 3U) & 0x07U;
    const unsigned mode = data[0] & 0x07U;
    const std::string_view name = findName(modes, mode);
    if(version == 0 || version > 4 || name.empty())
    {
        return {};
    }
    std::string text = "NTPv" + std::to_string(version) + ' ' + std::string(name);
    if(mode == server)
    {
        text += ", stratum " + std::to_string(data[1]);
    }
    return text;
}

std::string describeStun(Bytes data)
{
    static constexpr std::array<Name, 8> methods{{{1, "binding"},
                                                  {3, "allocate"},
                                                  {4, "refresh"},
                                                  {6, "send"},
                                                  {7, "data"},
                                                  {8, "create permission"},
                                                  {9, "channel bind"},
                                                  {10, "connect"}}};
    static constexpr std::array<std::string_view, 4> classes{"request", "indication", "success", "error"};
    constexpr std::uint32_t magic = 0x2112A442;
    constexpr std::size_t headerSize = 20;
    Reader reader(data);
    const std::uint16_t type = reader.u16();
    const std::uint16_t length = reader.u16();
    if(reader.u32() != magic || type >= 0x4000U || length % 4 != 0 || data.size() < headerSize)
    {
        return {};
    }
    // The two bits of the class lie between the bits of the method.
    const unsigned kind = ((type >> 7U) & 2U) | ((type >> 4U) & 1U);
    const unsigned method = (type & 0x0FU) | ((type >> 1U) & 0x70U) | ((type >> 2U) & 0xF80U);
    return "STUN " + nameOrNumber(methods, method, "method") + ' ' + std::string(classes.at(kind));
}

std::string describeWireGuard(Bytes data)
{
    constexpr std::size_t initiationSize = 148;
    constexpr std::size_t responseSize = 92;
    constexpr std::size_t cookieSize = 64;
    constexpr std::size_t smallestData = 32;
    if(data.size() < smallestData || data[1] != 0 || data[2] != 0 || data[3] != 0)
    {
        return {};
    }
    if(data[0] == 1 && data.size() == initiationSize)
    {
        return "WireGuard handshake initiation";
    }
    if(data[0] == 2 && data.size() == responseSize)
    {
        return "WireGuard handshake response";
    }
    if(data[0] == 3 && data.size() == cookieSize)
    {
        return "WireGuard cookie reply";
    }
    if(data[0] == 4 && data.size() % 16 == 0)
    {
        return data.size() == smallestData ? "WireGuard keepalive" : "WireGuard data";
    }
    return {};
}

std::string describeNetbiosName(Bytes data)
{
    static constexpr std::array<Name, 5> operations{
        {{0, "query"}, {5, "registration"}, {6, "release"}, {7, "wait"}, {8, "refresh"}}};
    constexpr std::uint8_t encodedSize = 32;
    constexpr std::size_t visibleSize = 15;
    Reader reader(data);
    reader.skip(2); // transaction
    const std::uint16_t flags = reader.u16();
    reader.skip(8); // counts
    const std::uint8_t nameSize = reader.u8();
    const Bytes encoded = reader.take(encodedSize);
    if(!reader.ok() || nameSize != encodedSize)
    {
        return {};
    }
    std::string name;
    for(std::size_t i = 0; i < visibleSize; ++i)
    {
        // Each half of a byte is written as a letter from A to P.
        const unsigned high = encoded[2 * i] - unsigned{'A'};
        const unsigned low = encoded[2 * i + 1] - unsigned{'A'};
        if(high > 15 || low > 15)
        {
            return {};
        }
        name += static_cast<char>((high << 4U) | low);
    }
    name.erase(name.find_last_not_of(std::string_view(" \0", 2)) + 1);
    const std::string operation = nameOrNumber(operations, (flags >> 11U) & 0x0FU, "operation");
    return "NetBIOS name " + operation + ((flags & 0x8000U) != 0 ? " response " : " ") + makePrintable(name);
}

std::string describeSnmp(Bytes data)
{
    static constexpr std::array<Name, 9> operations{{{0xA0, "get"},
                                                     {0xA1, "get next"},
                                                     {0xA2, "response"},
                                                     {0xA3, "set"},
                                                     {0xA4, "trap"},
                                                     {0xA5, "get bulk"},
                                                     {0xA6, "inform"},
                                                     {0xA7, "trap"},
                                                     {0xA8, "report"}}};
    constexpr std::uint8_t sequence = 0x30;
    constexpr std::uint8_t integer = 0x02;
    constexpr std::uint8_t octetString = 0x04;
    Reader reader(data);
    const auto readLength = [&reader]
    {
        std::size_t length = reader.u8();
        if(length >= 0x80U) // the length of the length
        {
            const std::size_t count = length & 0x7FU;
            length = 0;
            for(std::size_t i = 0; i < count && reader.ok(); ++i)
            {
                length = (length << 8U) | reader.u8();
            }
        }
        return length;
    };
    const bool isSequence = reader.u8() == sequence;
    readLength();
    const bool isInteger = reader.u8() == integer && readLength() == 1;
    const unsigned version = reader.u8();
    if(!reader.ok() || !isSequence || !isInteger)
    {
        return {};
    }
    if(version == 3)
    {
        return "SNMPv3";
    }
    // The community string is a password, so it is not shown.
    const bool isString = reader.u8() == octetString;
    reader.take(readLength());
    const std::string_view operation = findName(operations, reader.u8());
    if(!reader.ok() || !isString || version > 1 || operation.empty())
    {
        return {};
    }
    return (version == 0 ? "SNMPv1 " : "SNMPv2c ") + std::string(operation);
}

std::string describeSyslog(Bytes data)
{
    static constexpr std::array<std::string_view, 24> facilities{
        "kern",   "user",   "mail",     "daemon", "auth",   "syslog",   "lpr",     "news",
        "uucp",   "cron",   "authpriv", "ftp",    "ntp",    "security", "console", "clock",
        "local0", "local1", "local2",   "local3", "local4", "local5",   "local6",  "local7"};
    static constexpr std::array<std::string_view, 8> severities{"emerg",   "alert",  "crit", "err",
                                                                "warning", "notice", "info", "debug"};
    // "<30>" and then the message, which is not shown.
    unsigned priority = 0;
    std::size_t digits = 0;
    while(digits < 3 && digits + 1 < data.size() && data[digits + 1] >= '0' && data[digits + 1] <= '9')
    {
        priority = priority * 10 + data[digits + 1] - '0';
        ++digits;
    }
    if(digits == 0 || digits + 1 >= data.size() || data[0] != '<' || data[digits + 1] != '>' ||
       priority / 8 >= facilities.size())
    {
        return {};
    }
    return "syslog " + std::string(facilities.at(priority / 8)) + '.' +
           std::string(severities.at(priority % 8));
}

std::string describeSsh(Bytes data)
{
    constexpr std::string_view mark = "SSH-";
    constexpr std::size_t maximumSize = 255;
    if(!std::ranges::equal(data.first(std::min(mark.size(), data.size())), mark))
    {
        return {};
    }
    const auto end = std::ranges::find_if(data,
                                          [](std::uint8_t byte)
                                          {
                                              return byte == '\r' || byte == '\n';
                                          });
    const auto size = static_cast<std::size_t>(end - data.begin());
    return "SSH banner " + toText(data.first(std::min(size, maximumSize)));
}

std::string describeSmb(Bytes data)
{
    static constexpr std::array<Name, 19> commands{{{0, "negotiate"},
                                                    {1, "session setup"},
                                                    {2, "logoff"},
                                                    {3, "tree connect"},
                                                    {4, "tree disconnect"},
                                                    {5, "create"},
                                                    {6, "close"},
                                                    {7, "flush"},
                                                    {8, "read"},
                                                    {9, "write"},
                                                    {10, "lock"},
                                                    {11, "ioctl"},
                                                    {12, "cancel"},
                                                    {13, "echo"},
                                                    {14, "query directory"},
                                                    {15, "change notify"},
                                                    {16, "query info"},
                                                    {17, "set info"},
                                                    {18, "oplock break"}}};
    constexpr std::uint32_t name = 0x534D42; // "SMB"
    Reader reader(data);
    reader.skip(4); // length of the message
    const std::uint32_t mark = reader.u32();
    if((mark & 0xFFFFFFU) != name)
    {
        return {};
    }
    switch(mark >> 24U)
    {
    case 0xFF:
        return "SMB1";
    case 0xFC:
        return "SMB3 compressed";
    case 0xFD:
        return "SMB3 encrypted";
    case 0xFE:
        break;
    default:
        return {};
    }
    reader.skip(8); // size of the header, credits, status
    // These numbers are little endian.
    const std::uint8_t command = reader.u8();
    reader.skip(3);
    const bool response = (reader.u8() & 1U) != 0;
    if(!reader.ok())
    {
        return "SMB2";
    }
    return "SMB2 " + nameOrNumber(commands, command, "command") + (response ? " response" : " request");
}

std::string describeMqtt(Bytes data, bool onMqttPort)
{
    static constexpr std::array<Name, 15> types{{{1, "connect"},
                                                 {2, "connect acknowledgment"},
                                                 {3, "publish"},
                                                 {4, "publish acknowledgment"},
                                                 {5, "publish received"},
                                                 {6, "publish release"},
                                                 {7, "publish complete"},
                                                 {8, "subscribe"},
                                                 {9, "subscribe acknowledgment"},
                                                 {10, "unsubscribe"},
                                                 {11, "unsubscribe acknowledgment"},
                                                 {12, "ping request"},
                                                 {13, "ping response"},
                                                 {14, "disconnect"},
                                                 {15, "authentication"}}};
    static constexpr std::array<Name, 3> versions{{{3, " 3.1"}, {4, " 3.1.1"}, {5, " 5.0"}}};
    constexpr unsigned connect = 1;
    constexpr unsigned publish = 3;
    Reader reader(data);
    const std::uint8_t first = reader.u8();
    const unsigned type = first >> 4U;
    // Length in seven bits a byte, the lowest first, up to four bytes.
    std::size_t length = 0;
    std::uint8_t part = 0x80;
    for(unsigned shift = 0; shift < 28 && (part & 0x80U) != 0; shift += 7)
    {
        part = reader.u8();
        length |= std::size_t{part & 0x7FU} << shift;
    }
    const std::string_view name = findName(types, type);
    // The flags are fixed in all messages but one. This tells most of what is not the start of a message.
    const bool acknowledged = type == 6 || type == 8 || type == 10;
    const bool validFlags = type == publish || (first & 0x0FU) == (acknowledged ? 2U : 0U);
    if(!reader.ok() || name.empty() || !validFlags)
    {
        return {};
    }
    if(type == connect)
    {
        // The name of the user and the password come later in this message. They are not shown.
        const std::string protocol = toText(reader.take(reader.u16()));
        const std::string_view version = findName(versions, reader.u8());
        return protocol == "MQTT" || protocol == "MQIsdp" ? "MQTT" + std::string(version) + " connect"
                                                          : std::string();
    }
    if(!onMqttPort)
    {
        return {}; // the other messages have nothing to know them by
    }
    std::string text = "MQTT " + std::string(name);
    if(type == publish)
    {
        const Bytes topic = reader.take(reader.u16());
        if(topic.empty() || topic.size() + 2 > length)
        {
            return {}; // the middle of a message, which is not to be shown
        }
        text += ' ' + toText(topic);
    }
    return text;
}

} // namespace sniffer
