#pragma once

#include <optional>
#include <string>

#include "sniffer/application.hpp"
#include "sniffer/packet.hpp"

namespace sniffer
{

struct PrintOptions
{
    /// Show link addresses and the type of each frame.
    bool linkHeader = false;
    /// Show the bytes of each frame.
    bool hexDump = false;
    /// Show time in UTC instead of the local time zone.
    bool utc = false;
};

/// "14:03:11.123456"
std::string formatTime(Timestamp time, bool utc);

/// Describes what is above the link layer, close to the way tcpdump does.
///
/// The result has printable ASCII characters only, whatever the packet holds.
std::string describe(const Packet& packet, const std::optional<Application>& application = std::nullopt);

/// Lines of offset, sixteen bytes in hex and as text, each ending with a newline.
std::string hexDump(Bytes data);

/// The whole text for a packet, ending with a newline.
std::string formatPacket(const Packet& packet, const std::optional<Application>& application,
                         const PrintOptions& options);

} // namespace sniffer
