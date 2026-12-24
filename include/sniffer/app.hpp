#pragma once

#include <cstdint>
#include <istream>
#include <optional>
#include <ostream>
#include <string>
#include <vector>

#include "sniffer/capture.hpp"
#include "sniffer/filter.hpp"
#include "sniffer/printer.hpp"

namespace sniffer
{

struct Options
{
    enum class Action : std::uint8_t
    {
        Run,
        ShowHelp,
        ShowVersion,
        ListInterfaces,
    };

    Action action = Action::Run;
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
};

/// Runs the program and returns its exit code: 0 for success, 1 for a failure, 2 for wrong usage.
int run(const std::vector<std::string>& arguments, const Streams& streams);

} // namespace sniffer
