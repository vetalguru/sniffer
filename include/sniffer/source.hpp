#pragma once

#include <chrono>
#include <istream>
#include <memory>
#include <optional>
#include <ostream>
#include <string>

#include "sniffer/capture.hpp"
#include "sniffer/packet.hpp"
#include "sniffer/pcap.hpp"

namespace sniffer
{

/// Where frames come from: a file or a network interface.
class FrameSource
{
public:
    FrameSource() = default;
    FrameSource(const FrameSource&) = delete;
    FrameSource(FrameSource&&) = delete;
    FrameSource& operator=(const FrameSource&) = delete;
    FrameSource& operator=(FrameSource&&) = delete;
    virtual ~FrameSource() = default;

    [[nodiscard]] virtual LinkType linkType() const = 0;
    [[nodiscard]] virtual Resolution resolution() const = 0;

    /// The frame's bytes are valid until the next call. Without a timeout it waits as long as it takes.
    virtual ReadResult next(Frame& frame, std::optional<std::chrono::milliseconds> timeout) = 0;

    /// What the kernel counted, if this is a live capture.
    virtual std::optional<CaptureStatistics> statistics() { return std::nullopt; }
};

/// Reads a capture file, or `standardInput` if the path is "-". Never returns Timeout.
std::unique_ptr<FrameSource> openFile(const std::string& path, std::istream& standardInput);

/// Captures until the process gets SIGINT, SIGTERM or SIGHUP. From this call on, these signals only end the
/// capture.
std::unique_ptr<FrameSource> openInterface(const CaptureOptions& options);

} // namespace sniffer
