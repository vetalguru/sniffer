// TLS 1.3: RFC 8446. SNI: RFC 6066. ALPN: RFC 7301.

#include <algorithm>

#include "sniffer/protocols.hpp"
#include "sniffer/text.hpp"

namespace sniffer
{

namespace
{

constexpr std::uint8_t handshakeRecord = 22;
constexpr std::uint8_t clientHello = 1;
constexpr std::uint8_t serverHello = 2;
constexpr std::uint16_t serverNameExtension = 0;
constexpr std::uint16_t protocolsExtension = 16;
constexpr std::uint16_t versionsExtension = 43;
constexpr std::uint16_t tls12 = 0x0303;
constexpr std::uint16_t tls13 = 0x0304;

std::string toText(Bytes bytes)
{
    return makePrintable(std::string(bytes.begin(), bytes.end()));
}

std::string versionName(std::uint16_t version)
{
    static constexpr std::array<Name, 5> names{{{0x0300, "SSL 3.0"},
                                                {0x0301, "TLS 1.0"},
                                                {0x0302, "TLS 1.1"},
                                                {tls12, "TLS 1.2"},
                                                {tls13, "TLS 1.3"}}};
    const std::string_view name = findName(names, version);
    return name.empty() ? format("version 0x%04x", version) : std::string(name);
}

/// Clients mix in meaningless values such as 0x1A1A, so that servers learn to ignore what they do not know.
bool isGrease(std::uint16_t value)
{
    return (value & 0x0F0FU) == 0x0A0A && (value >> 8U) == (value & 0xFFU);
}

struct Record
{
    std::uint8_t type = 0;
    std::uint16_t version = 0;
    std::size_t length = 0;
};

std::optional<Record> readRecordHeader(Reader& reader)
{
    constexpr std::uint8_t firstType = 20;
    constexpr std::uint8_t lastType = 24;
    constexpr std::size_t maximumLength = 16384 + 256;
    Record record;
    record.type = reader.u8();
    record.version = reader.u16();
    record.length = reader.u16();
    const bool valid = reader.ok() && record.type >= firstType && record.type <= lastType &&
                       record.version >= 0x0300 && record.version <= tls13 && record.length > 0 &&
                       record.length <= maximumLength;
    return valid ? std::optional(record) : std::nullopt;
}

void readExtension(ClientHello& hello, std::uint16_t type, Reader data)
{
    if(type == serverNameExtension)
    {
        data.skip(2); // length of the list, which has one name in practice
        const bool isHostName = data.u8() == 0;
        const Bytes name = data.take(data.u16());
        if(isHostName)
        {
            hello.serverName = toText(name);
        }
    }
    else if(type == protocolsExtension)
    {
        data.skip(2);
        while(data.ok() && data.remaining() > 0)
        {
            const Bytes name = data.take(data.u8());
            const bool grease = name.size() == 2 && name[0] == name[1];
            if(!name.empty() && !grease)
            {
                hello.protocols.push_back(toText(name));
            }
        }
    }
    else if(type == versionsExtension)
    {
        data.skip(1);
        while(data.remaining() >= 2)
        {
            const std::uint16_t version = data.u16();
            if(!isGrease(version))
            {
                hello.version = std::max(hello.version, version);
            }
        }
    }
}

/// Version that a server chose; since TLS 1.3 it is in an extension.
std::string describeServerHello(Reader reader)
{
    reader.skip(3); // length
    std::uint16_t version = reader.u16();
    reader.skip(32); // random
    reader.skip(reader.u8());
    reader.skip(3); // cipher suite, compression
    reader.skip(2); // length of the extensions
    while(reader.ok() && reader.remaining() > 0)
    {
        const std::uint16_t type = reader.u16();
        Reader data(reader.take(reader.u16()));
        if(type == versionsExtension && data.remaining() == 2)
        {
            version = data.u16();
        }
    }
    return "TLS ServerHello, " + versionName(version);
}

} // namespace

std::optional<ClientHello> parseClientHello(Bytes message)
{
    Reader reader(message);
    const std::uint8_t type = reader.u8();
    const std::size_t length = (std::size_t{reader.u8()} << 16U) | reader.u16();
    if(!reader.ok() || type != clientHello)
    {
        return std::nullopt;
    }
    ClientHello hello;
    hello.complete = reader.remaining() >= length;
    Reader body(reader.rest().first(std::min(length, reader.remaining())));
    hello.version = body.u16();
    body.skip(32);         // random
    body.skip(body.u8());  // session
    body.skip(body.u16()); // cipher suites
    body.skip(body.u8());  // compression
    body.skip(2);          // length of the extensions
    while(body.ok() && body.remaining() > 0)
    {
        const std::uint16_t extension = body.u16();
        const Bytes data = body.take(body.u16());
        if(body.ok())
        {
            readExtension(hello, extension, Reader(data));
        }
    }
    return hello;
}

std::string describeClientHello(const ClientHello& hello)
{
    std::string text = "ClientHello";
    if(!hello.serverName.empty())
    {
        text += ' ' + hello.serverName;
    }
    // The highest version comes in an extension, so before the end only the latest one is sure to be it.
    if(hello.version == tls13 || (hello.complete && hello.version != 0))
    {
        text += ", " + versionName(hello.version);
    }
    for(std::size_t i = 0; i < hello.protocols.size(); ++i)
    {
        text += (i == 0 ? ", ALPN " : " ") + hello.protocols[i];
    }
    return text + (hello.complete ? "" : ", continued");
}

std::string describeTlsRecord(Bytes data)
{
    static constexpr std::array<Name, 5> records{{{20, "TLS change cipher spec"},
                                                  {21, "TLS alert"},
                                                  {handshakeRecord, "TLS handshake"},
                                                  {23, "TLS application data"},
                                                  {24, "TLS heartbeat"}}};
    Reader reader(data);
    const auto record = readRecordHeader(reader);
    if(!record)
    {
        return {};
    }
    if(record->type == handshakeRecord && Reader(reader.rest()).u8() == serverHello)
    {
        reader.skip(1);
        return describeServerHello(
            Reader(reader.rest().first(std::min(record->length - 1, reader.remaining()))));
    }
    return std::string(findName(records, record->type));
}

std::optional<TlsHandshake> extractClientHello(Bytes data)
{
    TlsHandshake handshake;
    Reader reader(data);
    std::size_t needed = 4;
    // A ClientHello is one message, but it may be spread over records.
    while(handshake.data.size() < needed)
    {
        const auto record = readRecordHeader(reader);
        if(!record)
        {
            break;
        }
        if(record->type != handshakeRecord)
        {
            return std::nullopt;
        }
        const Bytes part = reader.take(std::min(record->length, reader.remaining()));
        handshake.data.insert(handshake.data.end(), part.begin(), part.end());
        if(handshake.data.size() >= 4)
        {
            Reader message(handshake.data);
            needed = 4 + (message.u32() & 0xFFFFFFU);
        }
    }
    if(handshake.data.empty() || handshake.data.front() != clientHello)
    {
        return std::nullopt;
    }
    handshake.complete = handshake.data.size() >= needed;
    return handshake;
}

} // namespace sniffer
