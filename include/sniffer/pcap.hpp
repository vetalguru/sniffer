#pragma once

#include <cstdint>
#include <istream>
#include <optional>
#include <ostream>
#include <vector>

#include "sniffer/packet.hpp"

namespace sniffer
{

/// Largest frame that is read, written or captured; tcpdump uses the same limit.
constexpr std::uint32_t maximumFrameSize = 262144;

/// Fraction of a second that timestamps in a pcap file are kept in.
enum class Resolution : std::uint8_t
{
    Microseconds,
    Nanoseconds,
};

/// Reads a pcap file of either byte order. The stream must be binary and must outlive the reader.
class PcapReader
{
public:
    /// Reads the file header. Throws Error if this is not a pcap file or its link type is not supported.
    explicit PcapReader(std::istream& stream);

    [[nodiscard]] LinkType linkType() const { return m_linkType; }
    [[nodiscard]] Resolution resolution() const { return m_resolution; }

    /// Returns the next frame, or nothing at the end of the file. The frame's bytes are valid until the next
    /// call. Throws Error if the file is damaged.
    std::optional<Frame> next();

private:
    std::istream& m_stream;
    bool m_littleEndian = false;
    Resolution m_resolution = Resolution::Microseconds;
    LinkType m_linkType = LinkType::Ethernet;
    std::uint64_t m_frames = 0;
    std::vector<std::uint8_t> m_buffer;
};

/// Writes a pcap file that tcpdump and Wireshark can open. The stream must outlive the writer.
class PcapWriter
{
public:
    /// Writes the file header.
    PcapWriter(std::ostream& stream, LinkType linkType, Resolution resolution);

    /// Throws Error if the stream does not accept the data, for example because the disk is full.
    void write(const Frame& frame);

private:
    std::ostream& m_stream;
    Resolution m_resolution;
};

} // namespace sniffer
