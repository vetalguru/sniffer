#include <array>
#include <charconv>
#include <getopt.h>

#include "sniffer/app.hpp"
#include "sniffer/error.hpp"

namespace sniffer
{

namespace
{

constexpr int utcOption = 1000;

std::uint64_t parseCount(const std::string& text)
{
    std::uint64_t value = 0;
    const char* end = text.data() + text.size();
    const auto [stop, error] = std::from_chars(text.data(), end, value);
    if(error != std::errc{} || stop != end || value == 0)
    {
        throw Error("\"" + text + "\" is not a number of packets");
    }
    return value;
}

} // namespace

Options parseOptions(const std::vector<std::string>& arguments)
{
    static constexpr std::array<option, 9> longOptions{{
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
        const int result = getopt_long(argc, argv.data(), "+:r:w:c:exhV", longOptions.data(), nullptr);
        if(result == -1)
        {
            break;
        }
        switch(result)
        {
        case 'r':
            options.readFile = optarg;
            break;
        case 'w':
            options.writeFile = optarg;
            break;
        case 'c':
            options.count = parseCount(optarg);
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
    if(options.readFile.empty())
    {
        throw Error("no capture file; use -r <file>");
    }
    return options;
}

} // namespace sniffer
