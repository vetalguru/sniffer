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

constexpr int utcOption = 1000;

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
    static constexpr std::array<option, 14> longOptions{{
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
        {"utc", no_argument, nullptr, utcOption},
        {"help", no_argument, nullptr, 'h'},
        {"version", no_argument, nullptr, 'V'},
        {nullptr, 0, nullptr, 0},
    }};
    // getopt wants a writable argv that starts with the program name and ends with a null pointer.
    std::vector<std::string> storage{"sniffer"};
    storage.insert(storage.end(), arguments.begin(), arguments.end());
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
    optind = 0; // start over: getopt keeps its position between calls
    for(;;)
    {
        const int result =
            getopt_long(argc, argv.data(), "+:i:Dps:Z:r:w:c:exhV", longOptions.data(), nullptr);
        if(result == -1)
        {
            break;
        }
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
        case utcOption:
            options.print.utc = true;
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
