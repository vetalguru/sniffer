// File format: draft-ietf-opsawg-pcap, https://www.tcpdump.org/linktypes.html

#include "sniffer/pcap.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <string>

#include "sniffer/error.hpp"

namespace sniffer
{

namespace
{

constexpr std::uint32_t magicMicroseconds = 0xA1B2C3D4;
constexpr std::uint32_t magicNanoseconds = 0xA1B23C4D;
constexpr std::uint32_t magicPcapng = 0x0A0D0D0A;
constexpr std::uint16_t versionMajor = 2;
constexpr std::uint16_t versionMinor = 4;
constexpr std::size_t fileHeaderSize = 24;
constexpr std::size_t frameHeaderSize = 16;

constexpr std::array supportedLinkTypes{LinkType::Null, LinkType::Ethernet, LinkType::Raw,
                                        LinkType::Loop, LinkType::LinuxSll, LinkType::LinuxSll2};

constexpr std::uint32_t swapBytes(std::uint32_t value)
{
    return (value >> 24U) | ((value >> 8U) & 0xFF00U) | ((value << 8U) & 0xFF0000U) | (value << 24U);
}

/// Returns how many bytes were read; fewer than asked for only at the end of the stream.
std::size_t readBytes(std::istream& stream, std::span<std::uint8_t> bytes)
{
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast): streams deal in char
    stream.read(reinterpret_cast<char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    return static_cast<std::size_t>(stream.gcount());
}

void writeBytes(std::ostream& stream, Bytes bytes)
{
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast): streams deal in char
    stream.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    if(!stream)
    {
        throw Error("cannot write the capture file");
    }
}

/// Little endian, whatever this machine is.
template <std::size_t Count>
std::array<std::uint8_t, Count * 4> pack(const std::array<std::uint32_t, Count>& numbers)
{
    std::array<std::uint8_t, Count * 4> bytes{};
    for(std::size_t i = 0; i < bytes.size(); ++i)
    {
        bytes[i] = static_cast<std::uint8_t>(numbers[i / 4] >> (i % 4 * 8));
    }
    return bytes;
}

} // namespace

PcapReader::PcapReader(std::istream& stream)
    : m_stream(stream)
{
    std::array<std::uint8_t, fileHeaderSize> header{};
    const std::size_t size = readBytes(m_stream, header);
    Reader reader(Bytes(header).first(size));
    const std::uint32_t magic = reader.u32();
    if(magic == magicPcapng)
    {
        throw Error("this is a pcapng file; convert it with: editcap -F pcap in.pcapng out.pcap");
    }
    m_littleEndian = magic == swapBytes(magicMicroseconds) || magic == swapBytes(magicNanoseconds);
    const std::uint32_t nativeMagic = m_littleEndian ? swapBytes(magic) : magic;
    if(nativeMagic != magicMicroseconds && nativeMagic != magicNanoseconds)
    {
        throw Error("this is not a pcap file");
    }
    m_resolution = nativeMagic == magicNanoseconds ? Resolution::Nanoseconds : Resolution::Microseconds;
    reader.skip(16); // version, time zone, accuracy, snapshot length
    const std::uint32_t linkField = m_littleEndian ? swapBytes(reader.u32()) : reader.u32();
    if(!reader.ok())
    {
        throw Error("the capture file ends inside its header");
    }
    const std::uint32_t number = linkField & 0xFFFFU; // the upper bits describe the frame check sequence
    const auto* const found = std::ranges::find_if(supportedLinkTypes,
                                                   [number](LinkType type)
                                                   {
                                                       return static_cast<std::uint32_t>(type) == number;
                                                   });
    if(found == supportedLinkTypes.end())
    {
        throw Error("link type " + std::to_string(number) + " is not supported");
    }
    m_linkType = *found;
}

std::optional<Frame> PcapReader::next()
{
    std::array<std::uint8_t, frameHeaderSize> header{};
    const std::size_t size = readBytes(m_stream, header);
    if(size == 0)
    {
        return std::nullopt;
    }
    ++m_frames;
    Reader reader(Bytes(header).first(size));
    const auto number = [&]
    {
        return m_littleEndian ? swapBytes(reader.u32()) : reader.u32();
    };
    const std::uint32_t seconds = number();
    const std::uint32_t fraction = number();
    const std::uint32_t capturedLength = number();
    const std::uint32_t originalLength = number();
    const auto fail = [this](const char* problem)
    {
        throw Error(problem + std::to_string(m_frames));
    };
    if(!reader.ok())
    {
        fail("the capture file ends inside packet ");
    }
    if(capturedLength > maximumFrameSize)
    {
        fail("the capture file is damaged at packet ");
    }
    m_buffer.resize(capturedLength);
    if(readBytes(m_stream, m_buffer) != capturedLength)
    {
        fail("the capture file ends inside packet ");
    }
    Frame frame;
    frame.time = Timestamp(std::chrono::seconds(seconds));
    frame.time += m_resolution == Resolution::Nanoseconds ? std::chrono::nanoseconds(fraction)
                                                          : std::chrono::microseconds(fraction);
    frame.linkType = m_linkType;
    frame.originalLength = std::max(originalLength, capturedLength);
    frame.data = m_buffer;
    return frame;
}

PcapWriter::PcapWriter(std::ostream& stream, LinkType linkType, Resolution resolution)
    : m_stream(stream)
    , m_resolution(resolution)
{
    const std::uint32_t magic = resolution == Resolution::Nanoseconds ? magicNanoseconds : magicMicroseconds;
    constexpr std::uint32_t version = versionMajor | (std::uint32_t{versionMinor} << 16U);
    writeBytes(m_stream,
               pack<6>({magic, version, 0, 0, maximumFrameSize, static_cast<std::uint32_t>(linkType)}));
}

void PcapWriter::write(const Frame& frame)
{
    const auto time = frame.time.time_since_epoch();
    const auto seconds = std::chrono::duration_cast<std::chrono::seconds>(time);
    const auto nanoseconds = time - seconds;
    const auto fraction =
        m_resolution == Resolution::Nanoseconds ? nanoseconds.count() : nanoseconds.count() / 1000;
    writeBytes(m_stream,
               pack<4>({static_cast<std::uint32_t>(seconds.count()), static_cast<std::uint32_t>(fraction),
                        static_cast<std::uint32_t>(frame.data.size()), frame.originalLength}));
    writeBytes(m_stream, frame.data);
}

} // namespace sniffer
