#include <array>
#include <charconv>
#include <getopt.h>
#include <limits>

#include "sniffer/app.hpp"
#include "sniffer/error.hpp"

namespace sniffer
{

namespace
{

/// Options without a short form.
enum LongOption : std::uint16_t
{
    Utc = 1000,
    Local,
    Leases,
    Peers,
    Interval,
};

/// Reads a whole number from 1 to `maximum`.
std::uint64_t parseNumber(const std::string& text, std::uint64_t maximum, const char* meaning)
{
    std::uint64_t value = 0;
    const char* end = text.data() + text.size();
    const auto [stop, error] = std::from_chars(text.data(), end, value);
    if(error != std::errc{} || stop != end || value == 0 || value > maximum)
    {
        throw Error("\"" + text + "\" is not " + meaning);
    }
    return value;
}

} // namespace

Options parseOptions(const std::vector<std::string>& arguments)
{
    static constexpr std::array<option, 18> longOptions{{
        {"interface", required_argument, nullptr, 'i'},
        {"list-interfaces", no_argument, nullptr, 'D'},
        {"no-promiscuous", no_argument, nullptr, 'p'},
        {"snapshot-length", required_argument, nullptr, 's'},
        {"user", required_argument, nullptr, 'Z'},
        {"read", required_argument, nullptr, 'r'},
        {"write", required_argument, nullptr, 'w'},
        {"count", required_argument, nullptr, 'c'},
        {"link", no_argument, nullptr, 'e'},
        {"hex", no_argument, nullptr, 'x'},
        {"utc", no_argument, nullptr, Utc},
        {"local", required_argument, nullptr, Local},
        {"leases", required_argument, nullptr, Leases},
        {"peers", required_argument, nullptr, Peers},
        {"interval", required_argument, nullptr, Interval},
        {"help", no_argument, nullptr, 'h'},
        {"version", no_argument, nullptr, 'V'},
        {nullptr, 0, nullptr, 0},
    }};
    // Enough for DNS answers and for the start of TLS connections, which give the names, even when the
    // network card joins packets. A router should not copy more.
    constexpr std::uint32_t monitorSnapLength = 4096;
    // getopt wants a writable argv that starts with the program name and ends with a null pointer.
    const bool monitor = !arguments.empty() && arguments.front() == "monitor";
    std::vector<std::string> storage{"sniffer"};
    storage.insert(storage.end(), arguments.begin() + (monitor ? 1 : 0), arguments.end());
    std::vector<char*> argv;
    argv.reserve(storage.size() + 1);
    // cppcheck-suppress constVariableReference; getopt takes pointers to non-const
    for(std::string& argument : storage)
    {
        argv.push_back(argument.data());
    }
    argv.push_back(nullptr);
    const auto argc = static_cast<int>(storage.size());

    Options options;
    options.action = monitor ? Options::Action::Monitor : Options::Action::ShowPackets;
    if(monitor)
    {
        options.capture.snapLength = monitorSnapLength;
    }
    bool misplaced = false;
    optind = 0; // start over: getopt keeps its position between calls
    for(;;)
    {
        const int result =
            getopt_long(argc, argv.data(), "+:i:Dps:Z:r:w:c:exhV", longOptions.data(), nullptr);
        if(result == -1)
        {
            break;
        }
        const bool forMonitor = result >= Local && result <= Interval;
        const bool forPackets = result == 'w' || result == 'e' || result == 'x' || result == Utc;
        misplaced = misplaced || (monitor ? forPackets : forMonitor);
        switch(result)
        {
        case 'i':
            options.capture.interface = optarg;
            break;
        case 'D':
            options.action = Options::Action::ListInterfaces;
            return options;
        case 'p':
            options.capture.promiscuous = false;
            break;
        case 's':
            options.capture.snapLength = static_cast<std::uint32_t>(
                parseNumber(optarg, maximumFrameSize, "a length from 1 to 262144"));
            break;
        case 'Z':
            options.user = optarg;
            break;
        case 'r':
            options.readFile = optarg;
            break;
        case 'w':
            options.writeFile = optarg;
            break;
        case 'c':
            options.count =
                parseNumber(optarg, std::numeric_limits<std::uint64_t>::max(), "a number of packets");
            break;
        case 'e':
            options.print.linkHeader = true;
            break;
        case 'x':
            options.print.hexDump = true;
            break;
        case Utc:
            options.print.utc = true;
            break;
        case Local:
            if(const auto network = IpNetwork::parse(optarg))
            {
                options.monitor.localNetworks.push_back(*network);
                break;
            }
            throw Error('"' + std::string(optarg) + "\" is not a network");
        case Leases:
            options.monitor.leases = optarg;
            break;
        case Peers:
            options.monitor.peers =
                static_cast<std::size_t>(parseNumber(optarg, 1000, "a number of peers from 1 to 1000"));
            break;
        case Interval:
            options.monitor.interval =
                std::chrono::seconds(parseNumber(optarg, 3600, "a number of seconds from 1 to 3600"));
            break;
        case 'h':
            options.action = Options::Action::ShowHelp;
            return options;
        case 'V':
            options.action = Options::Action::ShowVersion;
            return options;
        case ':':
            throw Error("option " + storage[static_cast<std::size_t>(optind) - 1] + " needs a value");
        default:
            throw Error("unknown option " + storage[static_cast<std::size_t>(optind) - 1]);
        }
    }
    if(misplaced)
    {
        throw Error(monitor ? "-w, -e, -x and --utc do not work with \"monitor\""
                            : "--local, --leases, --peers and --interval are for \"sniffer monitor\"");
    }
    std::string filter;
    for(auto i = static_cast<std::size_t>(optind); i < storage.size(); ++i)
    {
        filter += storage[i] + ' ';
    }
    options.filter = Filter(filter);
    if(options.readFile.empty() == options.capture.interface.empty())
    {
        throw Error("choose what to read: -i <interface> or -r <file>");
    }
    return options;
}

} // namespace sniffer
