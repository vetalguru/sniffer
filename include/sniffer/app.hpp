#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <istream>
#include <optional>
#include <ostream>
#include <string>
#include <vector>

#include "sniffer/address.hpp"
#include "sniffer/capture.hpp"
#include "sniffer/filter.hpp"
#include "sniffer/printer.hpp"

namespace sniffer
{

struct MonitorOptions
{
    /// Networks whose addresses count as devices; those of the interface if there are none.
    std::vector<IpNetwork> localNetworks;
    /// Lease file of dnsmasq with the names of devices.
    std::string leases;
    std::chrono::seconds interval{2};
    /// Peers shown for each device.
    std::size_t peers = 5;
};

struct Options
{
    enum class Action : std::uint8_t
    {
        ShowPackets,
        Monitor,
        ShowHelp,
        ShowVersion,
        ListInterfaces,
    };

    Action action = Action::ShowPackets;
    /// Interface to capture on. Its name is empty when a file is read.
    CaptureOptions capture;
    /// User to become once the capture is open, when started by root.
    std::string user = "nobody";
    /// Capture file to read; "-" is the standard input.
    std::string readFile;
    /// Capture file to write instead of printing; "-" is the standard output.
    std::string writeFile;
    /// Stop after this many packets that match the filter.
    std::optional<std::uint64_t> count;
    Filter filter;
    MonitorOptions monitor;
    PrintOptions print;
};

/// Parses the arguments after the program name. Throws Error with a hint for the user.
Options parseOptions(const std::vector<std::string>& arguments);

/// Standard streams of the program, replaceable in tests.
struct Streams
{
    std::istream& in;
    std::ostream& out;
    std::ostream& err;
    /// Descriptor of the terminal that `out` writes to, or -1 if it is not a terminal.
    int terminal = -1;
};

/// Runs the program and returns its exit code: 0 for success, 1 for a failure, 2 for wrong usage.
int run(const std::vector<std::string>& arguments, const Streams& streams);

} // namespace sniffer
