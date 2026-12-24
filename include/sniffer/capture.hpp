#pragma once

#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>

#include "sniffer/descriptor.hpp"
#include "sniffer/packet.hpp"
#include "sniffer/pcap.hpp"

namespace sniffer
{

enum class ReadResult : std::uint8_t
{
    Frame,
    Timeout,
    End,
};

struct CaptureOptions
{
    std::string interface;
    /// Bytes kept of each frame.
    std::uint32_t snapLength = maximumFrameSize;
    /// Ask the network card for frames that are not addressed to this machine too.
    bool promiscuous = true;
};

struct CaptureStatistics
{
    /// Frames that came in, dropped ones included.
    std::uint64_t received = 0;
    /// Frames lost because the program did not keep up.
    std::uint64_t dropped = 0;
};

/// Receives copies of the frames of one interface through a Linux packet socket. Nothing is ever sent.
///
/// The kernel undoes promiscuous mode when the socket closes, however the program ends, and does not touch it
/// if another program asked for it too.
class Capture
{
public:
    /// Needs root or CAP_NET_RAW. Throws Error that explains what is missing.
    explicit Capture(const CaptureOptions& options);
    Capture(const Capture&) = delete;
    Capture(Capture&&) = delete;
    Capture& operator=(const Capture&) = delete;
    Capture& operator=(Capture&&) = delete;
    ~Capture();

    [[nodiscard]] LinkType linkType() const { return m_linkType; }

    /// Waits for a frame, whose bytes are valid until the next call.
    ///
    /// Returns End when `stop` becomes readable, and Timeout when the time is over. Without a timeout it
    /// waits as long as it takes.
    ReadResult next(Frame& frame, int stop, std::optional<std::chrono::milliseconds> timeout);

    CaptureStatistics statistics();

private:
    struct Batch;

    /// Takes the frames that are waiting, up to a batch. Returns false if there are none.
    bool receive();
    /// Describes a received frame of the batch.
    Frame describeFrame(std::size_t index);
    [[noreturn]] void failToReceive(int error) const;

    std::string m_interface;
    Descriptor m_socket;
    LinkType m_linkType = LinkType::Ethernet;
    std::unique_ptr<Batch> m_batch;
    CaptureStatistics m_statistics;
};

/// Link type for an ARPHRD_ number of the kernel. Throws Error if it is not supported.
LinkType linkTypeOfHardware(unsigned hardware);

/// Puts a VLAN tag back into a frame, as the kernel delivers it apart.
///
/// `buffer` holds the frame after four spare bytes; the result is a part of it. Frames too short for a link
/// header stay as they are.
Bytes restoreVlanTag(std::span<std::uint8_t> buffer, std::uint16_t type, std::uint16_t tag);

} // namespace sniffer
