#include "sniffer/app.hpp"

#include <cerrno>
#include <cstring>
#include <exception>
#include <fstream>

#include "sniffer/error.hpp"
#include "sniffer/pcap.hpp"

namespace sniffer
{

namespace
{

constexpr std::string_view help = R"(Usage: sniffer -r <file> [options]

Shows packets from a capture file.

  -r, --read <file>    read packets from a pcap file, "-" for the standard input
  -w, --write <file>   write packets to a pcap file instead of printing them, "-" for the standard output
  -c, --count <n>      stop after n packets
  -e, --link           show link addresses
  -x, --hex            show the bytes of each packet
      --utc            show time in UTC
  -h, --help           show this help
  -V, --version        show the version
)";

[[noreturn]] void failToOpen(const std::string& path)
{
    throw Error("cannot open " + path + ": " + std::strerror(errno));
}

void process(const Options& options, const Streams& streams)
{
    std::ifstream inputFile;
    if(options.readFile != "-")
    {
        inputFile.open(options.readFile, std::ios::binary);
        if(!inputFile)
        {
            failToOpen(options.readFile);
        }
    }
    PcapReader reader(options.readFile == "-" ? streams.in : inputFile);

    std::ofstream outputFile;
    std::optional<PcapWriter> writer;
    std::ostream& output = options.writeFile.empty() || options.writeFile == "-" ? streams.out : outputFile;
    if(!options.writeFile.empty())
    {
        if(options.writeFile != "-")
        {
            outputFile.open(options.writeFile, std::ios::binary);
            if(!outputFile)
            {
                failToOpen(options.writeFile);
            }
        }
        writer.emplace(output, reader.linkType(), reader.resolution());
    }

    std::uint64_t packets = 0;
    while(!options.count || packets < *options.count)
    {
        const auto frame = reader.next();
        if(!frame)
        {
            break;
        }
        ++packets;
        if(writer)
        {
            writer->write(*frame);
        }
        else
        {
            output << formatPacket(decode(*frame), options.print);
        }
    }
    output.flush();
    if(!output)
    {
        throw Error("cannot write the output");
    }
}

} // namespace

int run(const std::vector<std::string>& arguments, const Streams& streams)
{
    constexpr int failure = 1;
    constexpr int wrongUsage = 2;
    Options options;
    try
    {
        options = parseOptions(arguments);
    }
    catch(const Error& error)
    {
        streams.err << "sniffer: " << error.what() << "\nTry \"sniffer --help\".\n";
        return wrongUsage;
    }
    if(options.action == Options::Action::ShowHelp)
    {
        streams.out << help;
        return 0;
    }
    if(options.action == Options::Action::ShowVersion)
    {
        streams.out << "sniffer " << SNIFFER_VERSION << '\n';
        return 0;
    }
    try
    {
        process(options, streams);
    }
    catch(const std::exception& error)
    {
        streams.out.flush(); // what was read before the failure comes first
        streams.err << "sniffer: " << error.what() << '\n';
        return failure;
    }
    return 0;
}

} // namespace sniffer
