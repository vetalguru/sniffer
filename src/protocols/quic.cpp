// QUIC: RFC 9000, 9001. Version 2: RFC 9369.

#include <algorithm>

#include "sniffer/protocols.hpp"
#include "sniffer/text.hpp"

namespace sniffer
{

namespace
{

constexpr std::uint32_t version1 = 0x00000001;
constexpr std::uint32_t version2 = 0x6B3343CF;

/// Number of one, two, four or eight bytes; the first two bits tell which.
std::uint64_t readNumber(Reader& reader)
{
    const std::uint8_t first = reader.u8();
    std::uint64_t value = first & 0x3FU;
    for(unsigned left = (1U << (first >> 6U)) - 1; left > 0; --left)
    {
        value = (value << 8U) | reader.u8();
    }
    return value;
}

/// Bytes of a length that the packet claims, which may be larger than any memory.
Bytes takeClaimed(Reader& reader, std::uint64_t size)
{
    return reader.take(static_cast<std::size_t>(std::min<std::uint64_t>(size, reader.remaining() + 1)));
}

/// Undoes the protection of an Initial packet. `start` is where its packet number is in `packet`.
std::vector<std::uint8_t> removeProtection(Bytes packet, std::size_t start, const QuicKeys& keys)
{
    constexpr std::size_t sampleOffset = 4;
    constexpr std::size_t tagSize = 16;
    std::array<std::uint8_t, 16> sample{};
    if(packet.size() < start + sampleOffset + sample.size())
    {
        return {};
    }
    std::ranges::copy(packet.subspan(start + sampleOffset, sample.size()), sample.begin());
    const auto mask = encryptAes128(keys.headerProtection, sample);
    const std::size_t numberSize = ((packet[0] ^ mask[0]) & 0x03U) + 1;

    // AES in counter mode. The tag at the end would tell if the packet is genuine; for showing it that does
    // not matter.
    std::array<std::uint8_t, 16> counter{};
    std::ranges::copy(keys.iv, counter.begin());
    for(std::size_t i = 0; i < numberSize; ++i)
    {
        counter[keys.iv.size() - numberSize + i] ^=
            static_cast<std::uint8_t>(packet[start + i] ^ mask[i + 1]);
    }
    const Bytes protectedPart = packet.subspan(start + numberSize);
    std::vector<std::uint8_t> plain(protectedPart.begin(), protectedPart.end() - tagSize);
    std::uint32_t block = 2;
    for(std::size_t position = 0; position < plain.size(); position += counter.size(), ++block)
    {
        for(unsigned i = 0; i < 4; ++i)
        {
            counter[12 + i] = static_cast<std::uint8_t>(block >> (24 - 8 * i));
        }
        const auto stream = encryptAes128(keys.key, counter);
        const std::size_t size = std::min(stream.size(), plain.size() - position);
        for(std::size_t i = 0; i < size; ++i)
        {
            plain[position + i] ^= stream[i];
        }
    }
    return plain;
}

/// Collects the CRYPTO frames. Whatever else a client may send in an Initial packet is skipped or ends the
/// search.
std::vector<QuicPacket::Crypto> readFrames(Bytes plain)
{
    constexpr std::uint8_t padding = 0;
    constexpr std::uint8_t ping = 1;
    constexpr std::uint8_t acknowledgment = 2;
    constexpr std::uint8_t cryptoFrame = 6;
    constexpr std::uint64_t maximumOffset = 65536;
    std::vector<QuicPacket::Crypto> pieces;
    Reader reader(plain);
    while(reader.ok() && reader.remaining() > 0)
    {
        const std::uint8_t type = reader.u8();
        if(type == cryptoFrame)
        {
            const std::uint64_t offset = readNumber(reader);
            const Bytes data = takeClaimed(reader, readNumber(reader));
            if(reader.ok() && offset < maximumOffset)
            {
                pieces.push_back(
                    {.offset = static_cast<std::size_t>(offset), .data = {data.begin(), data.end()}});
            }
        }
        else if(type == acknowledgment)
        {
            readNumber(reader); // largest number
            readNumber(reader); // delay
            const std::uint64_t ranges = readNumber(reader);
            readNumber(reader); // first range
            for(std::uint64_t i = 0; i < ranges && reader.ok(); ++i)
            {
                readNumber(reader); // gap
                readNumber(reader); // range
            }
        }
        else if(type != padding && type != ping)
        {
            break;
        }
    }
    return pieces;
}

QuicPacket::Type typeOf(std::uint8_t firstByte, std::uint32_t version)
{
    static constexpr std::array order{QuicPacket::Type::Initial, QuicPacket::Type::ZeroRtt,
                                      QuicPacket::Type::Handshake, QuicPacket::Type::Retry};
    const unsigned bits = (firstByte >> 4U) & 0x03U;
    return order[version == version2 ? (bits + 3) % 4 : bits]; // version 2 has them shifted by one
}

} // namespace

std::optional<QuicPacket> parseQuic(Bytes data)
{
    constexpr std::uint8_t longHeader = 0x80;
    constexpr std::uint8_t fixedBit = 0x40;
    constexpr std::size_t maximumIdSize = 20;
    Reader reader(data);
    const std::uint8_t first = reader.u8();
    QuicPacket packet;
    packet.version = reader.u32();
    const Bytes destination = reader.take(reader.u8());
    const Bytes source = reader.take(reader.u8());
    if(!reader.ok() || (first & longHeader) == 0 || destination.size() > maximumIdSize ||
       source.size() > maximumIdSize)
    {
        return std::nullopt;
    }
    if(packet.version == 0)
    {
        packet.type = QuicPacket::Type::VersionNegotiation;
        return packet;
    }
    if((first & fixedBit) == 0)
    {
        return std::nullopt;
    }
    if(packet.version != version1 && packet.version != version2)
    {
        // Drafts of the IETF and versions of Google. Anything else is hardly QUIC.
        const bool known = packet.version >> 8U == 0xFF0000U || packet.version >> 24U == 'Q';
        packet.type = QuicPacket::Type::OtherVersion;
        return known ? std::optional(packet) : std::nullopt;
    }
    packet.type = typeOf(first, packet.version);
    if(packet.type != QuicPacket::Type::Initial)
    {
        return packet;
    }
    takeClaimed(reader, readNumber(reader)); // token
    const std::uint64_t length = readNumber(reader);
    const std::size_t start = reader.offset();
    // More packets may follow in the same datagram. A packet that was cut off cannot be shorter than its
    // length says.
    const std::size_t size = takeClaimed(reader, length).size();
    if(reader.ok())
    {
        packet.crypto = readFrames(
            removeProtection(data.first(start + size), start, deriveQuicKeys(packet.version, destination)));
    }
    return packet;
}

std::string describeQuic(const QuicPacket& packet)
{
    switch(packet.type)
    {
    case QuicPacket::Type::Initial:
        return "QUIC Initial";
    case QuicPacket::Type::ZeroRtt:
        return "QUIC 0-RTT";
    case QuicPacket::Type::Handshake:
        return "QUIC Handshake";
    case QuicPacket::Type::Retry:
        return "QUIC Retry";
    case QuicPacket::Type::VersionNegotiation:
        return "QUIC version negotiation";
    case QuicPacket::Type::OtherVersion:
        break;
    }
    return format("QUIC version 0x%08x", packet.version);
}

} // namespace sniffer
