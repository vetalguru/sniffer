#pragma once

#include <vector>

#include "sniffer/address.hpp"
#include "sniffer/app.hpp"

namespace sniffer
{

/// "sniffer monitor": shows who talks to whom and how much. Throws Error on failure.
///
/// On a terminal the table is refreshed until the capture ends; anywhere else only the final one is printed.
void runMonitor(const Options& options, const Streams& streams);

/// Networks whose addresses count as devices: the chosen ones, or else those of the interface, or else all
/// private ones.
std::vector<IpNetwork> chooseLocalNetworks(const Options& options);

/// Prepares a report for a terminal with this many rows: it replaces what is on the screen, without flicker,
/// and leaves out lines that do not fit.
std::string redraw(const std::string& report, std::size_t rows);

} // namespace sniffer
