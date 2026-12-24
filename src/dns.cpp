// DNS: RFC 1035, 3596 (AAAA), 2782 (SRV), 9460 (SVCB, HTTPS). mDNS: RFC 6762.

#include "sniffer/dns.hpp"

#include <algorithm>
#include <array>
#include <string_view>
#include <utility>

#include "sniffer/text.hpp"

namespace sniffer
{

namespace
{

constexpr std::size_t maximumNameLength = 255;

/// Appends a byte, escaping what would confuse a reader or a terminal, as zone files do.
void appendEscaped(std::string& text, std::uint8_t byte, std::string_view special)
{
    constexpr std::uint8_t firstPrintable = 0x21;
    constexpr std::uint8_t lastPrintable = 0x7E;
    const char character = static_cast<char>(byte);
    if(byte < firstPrintable || byte > lastPrintable)
    {
        text += '\\';
        text += static_cast<char>('0' + byte / 100);
        text += static_cast<char>('0' + byte / 10 % 10);
        text += static_cast<char>('0' + byte % 10);
        return;
    }
    if(special.find(character) != std::string_view::npos)
    {
        text += '\\';
    }
    text += character;
}

/// Reads a possibly compressed name at `reader` and moves the reader past it.
///
/// A pointer may only lead to an earlier place than the previous one, so a malicious chain always ends.
std::optional<std::string> readName(Bytes message, Reader& reader)
{
    constexpr std::uint8_t pointerMark = 0xC0;
    std::string name;
    std::size_t length = 0;
    std::size_t limit = reader.offset();
    Reader current = reader;
    bool jumped = false;
    for(;;)
    {
        const std::uint8_t size = current.u8();
        if((size & pointerMark) == pointerMark)
        {
            const std::size_t target = ((size & 0x3FU) << 8U) | current.u8();
            if(!jumped)
            {
                reader = current;
                jumped = true;
            }
            if(!current.ok() || target >= limit)
            {
                return std::nullopt;
            }
            limit = target;
            current = Reader(message);
            current.skip(target);
            continue;
        }
        const Bytes label = current.take(size);
        length += label.size() + 1;
        if(!current.ok() || (size & pointerMark) != 0 || length > maximumNameLength)
        {
            return std::nullopt;
        }
        if(label.empty())
        {
            break;
        }
        for(const std::uint8_t byte : label)
        {
            appendEscaped(name, byte, ".\\");
        }
        name += '.';
    }
    if(!jumped)
    {
        reader = current;
    }
    return name.empty() ? "." : name;
}

std::optional<std::string> readText(Reader& data)
{
    std::string text;
    while(data.remaining() > 0)
    {
        const Bytes part = data.take(data.u8());
        if(!data.ok())
        {
            return std::nullopt;
        }
        text += text.empty() ? "\"" : " \"";
        for(const std::uint8_t byte : part)
        {
            if(byte == ' ')
            {
                text += ' ';
            }
            else
            {
                appendEscaped(text, byte, "\"\\");
            }
        }
        text += '"';
    }
    return text;
}

/// Reads "number name" data, such as the priority and the host of an MX record.
std::optional<std::string> readNumberAndName(Bytes message, Reader& data)
{
    const std::uint16_t number = data.u16();
    auto name = readName(message, data);
    if(!name)
    {
        return std::nullopt;
    }
    return std::to_string(number) + ' ' + *name;
}

/// Fills address and text. `data` starts at the record data and ends with it.
bool readRecordData(DnsRecord& record, Bytes message, Reader& data)
{
    std::optional<std::string> text;
    switch(record.type)
    {
    case dns_type::a:
    case dns_type::aaaa:
    {
        const Bytes bytes = data.rest();
        if(bytes.size() != (record.type == dns_type::a ? IpAddress::v4Size : IpAddress::v6Size))
        {
            return false;
        }
        record.address = IpAddress(bytes);
        text = record.address->toString();
        break;
    }
    case dns_type::ns:
    case dns_type::cname:
    case dns_type::ptr:
    case dns_type::soa:
        text = readName(message, data);
        break;
    case dns_type::mx:
    case dns_type::svcb:
    case dns_type::https:
        text = readNumberAndName(message, data);
        break;
    case dns_type::srv:
    {
        data.skip(4); // priority, weight
        const std::uint16_t port = data.u16();
        text = readName(message, data);
        if(text)
        {
            *text += ':' + std::to_string(port);
        }
        break;
    }
    case dns_type::txt:
        text = readText(data);
        break;
    default:
        return true;
    }
    if(!text)
    {
        return false;
    }
    record.text = std::move(*text);
    return true;
}

std::optional<DnsQuestion> readQuestion(Bytes message, Reader& reader)
{
    auto name = readName(message, reader);
    if(!name)
    {
        return std::nullopt;
    }
    DnsQuestion question{.name = std::move(*name), .type = reader.u16()};
    reader.skip(2); // class
    return reader.ok() ? std::optional(std::move(question)) : std::nullopt;
}

std::optional<DnsRecord> readRecord(Bytes message, Reader& reader)
{
    auto name = readName(message, reader);
    if(!name)
    {
        return std::nullopt;
    }
    DnsRecord record;
    record.name = std::move(*name);
    record.type = reader.u16();
    reader.skip(2); // class
    record.ttl = reader.u32();
    const std::size_t size = reader.u16();
    const std::size_t start = reader.offset();
    reader.skip(size);
    if(!reader.ok())
    {
        return std::nullopt;
    }
    // Offsets of names count from the start of the message, so the data keeps everything before it.
    Reader data(message.first(start + size));
    data.skip(start);
    if(!readRecordData(record, message, data))
    {
        return std::nullopt;
    }
    return record;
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

} // namespace

std::optional<DnsMessage> parseDns(Bytes data)
{
    Reader reader(data);
    DnsMessage message;
    message.identifier = reader.u16();
    const std::uint16_t flags = reader.u16();
    const std::uint16_t questionCount = reader.u16();
    const std::uint16_t answerCount = reader.u16();
    message.authorityCount = reader.u16();
    message.additionalCount = reader.u16();
    if(!reader.ok())
    {
        return std::nullopt;
    }
    message.response = (flags & 0x8000U) != 0;
    message.operation = (flags >> 11U) & 0x0FU;
    message.authoritative = (flags & 0x0400U) != 0;
    message.truncated = (flags & 0x0200U) != 0;
    message.recursionDesired = (flags & 0x0100U) != 0;
    message.recursionAvailable = (flags & 0x0080U) != 0;
    message.responseCode = flags & 0x0FU;

    for(std::uint16_t i = 0; i < questionCount; ++i)
    {
        auto question = readQuestion(data, reader);
        if(!question)
        {
            message.complete = false;
            return message;
        }
        message.questions.push_back(std::move(*question));
    }
    for(std::uint16_t i = 0; i < answerCount; ++i)
    {
        auto record = readRecord(data, reader);
        if(!record)
        {
            message.complete = false;
            return message;
        }
        message.answers.push_back(std::move(*record));
    }
    return message;
}

std::optional<std::string> parseDnsName(Bytes data)
{
    Reader reader(data);
    return readName(data, reader);
}

std::string describeDns(const DnsMessage& message)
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
    return text;
}

std::string dnsTypeName(std::uint16_t type)
{
    static constexpr std::array<std::pair<std::uint16_t, std::string_view>, 13> names{{
        {dns_type::a, "A"},
        {dns_type::ns, "NS"},
        {dns_type::cname, "CNAME"},
        {dns_type::soa, "SOA"},
        {dns_type::ptr, "PTR"},
        {dns_type::mx, "MX"},
        {dns_type::txt, "TXT"},
        {dns_type::aaaa, "AAAA"},
        {dns_type::srv, "SRV"},
        {dns_type::opt, "OPT"},
        {dns_type::svcb, "SVCB"},
        {dns_type::https, "HTTPS"},
        {dns_type::any, "ANY"},
    }};
    const auto* const found =
        std::ranges::find(names, type, &std::pair<std::uint16_t, std::string_view>::first);
    return found != names.end() ? std::string(found->second) : "TYPE" + std::to_string(type);
}

} // namespace sniffer
