#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>

#include "sniffer/names.hpp"
#include "sniffer/traffic.hpp"

namespace sniffer
{

struct ReportTimes
{
    /// How long the traffic has been observed.
    std::chrono::nanoseconds total{0};
    /// Time since Traffic::startInterval(), to show the current speed. Without it the average is shown.
    std::optional<std::chrono::nanoseconds> interval;
};

/// "1.5 MB", with decimal units as network speeds have.
std::string formatBytes(std::uint64_t bytes);

/// "12.3 Mbit/s", or "-" when there was nothing.
std::string formatRate(std::uint64_t bytes, std::chrono::duration<double> time);

/// "1:02:03"
std::string formatDuration(std::chrono::nanoseconds time);

/// Table of devices, the busiest first, with up to `peers` peers of each.
///
/// The text has printable ASCII characters and newlines only.
std::string formatReport(const Traffic& traffic, const DeviceNames& names, const ReportTimes& times,
                         std::size_t peers);

} // namespace sniffer
