#include "sniffer/app.hpp"

#include <cerrno>
#include <cstring>
#include <exception>
#include <fstream>

#include "sniffer/application.hpp"
#include "sniffer/error.hpp"
#include "sniffer/interfaces.hpp"
#include "sniffer/monitor.hpp"
#include "sniffer/pcap.hpp"
#include "sniffer/privileges.hpp"
#include "sniffer/source.hpp"

namespace sniffer
{

namespace
{

constexpr std::string_view help = R"(Usage: sniffer -i <interface> [options] [filter]
       sniffer -r <file> [options] [filter]
       sniffer monitor -i <interface> | -r <file> [options] [filter]

Shows packets from a network interface or a capture file. It only reads: nothing is sent or changed.
"monitor" shows a table instead: which device talks to whom, and how much.

  -i, --interface <name>       capture on this interface until Ctrl+C; needs root or CAP_NET_RAW
  -D, --list-interfaces        list the interfaces
  -r, --read <file>            read packets from a pcap file, "-" for the standard input
  -w, --write <file>           write packets to a pcap file instead of printing them, "-" for the standard output
  -c, --count <n>              stop after n packets
  -s, --snapshot-length <n>    keep only the first n bytes of each packet
  -p, --no-promiscuous         do not ask the network card for packets to other machines
  -Z, --user <name>            user to become after opening the capture as root (nobody), "root" to stay root
  -e, --link                   show link addresses
  -x, --hex                    show the bytes of each packet
      --utc                    show time in UTC
  -h, --help                   show this help
  -V, --version                show the version

For "monitor" only:
      --local <address>/<bits> network whose addresses are devices, may be repeated (networks of the interface)
      --leases <file>          names of devices from the DHCP server dnsmasq (/tmp/dhcp.leases, if it is there)
      --peers <n>              peers shown for each device (5)
      --interval <seconds>     time between updates on a terminal (2)

The filter is a subset of the tcpdump language:
  arp, ip, ip6, tcp, udp, icmp, icmp6, igmp, vlan [number], broadcast, multicast
  [ip|ip6|arp] [src|dst] host <address>      [ip|ip6|arp] [src|dst] net <address>/<bits>
  [tcp|udp] [src|dst] port <number>          [tcp|udp] [src|dst] portrange <first>-<last>
  ether [src|dst] host <address>             less <length>, greater <length>
Join them with "and", "or", "not" and parentheses: "tcp port 80 or 443 and not host 192.0.2.1".
)";

void showInterfaces(std::ostream& out)
{
    for(const Interface& interface : listInterfaces())
    {
        out << interface.name << (interface.up ? "" : " (down)");
        for(const Interface::Address& address : interface.addresses)
        {
            out << ' ' << address.address.toString() << '/' << address.prefix;
        }
        out << '\n';
    }
}

/// Prints packets, or writes them to a capture file.
class Output
{
public:
    Output(const Options& options, const FrameSource& source, std::ostream& standardOutput)
        : m_print(options.print)
        , m_stream(standardOutput)
    {
        if(options.writeFile.empty())
        {
            return;
        }
        if(options.writeFile != "-")
        {
            m_file.open(options.writeFile, std::ios::binary);
            if(!m_file)
            {
                throw Error("cannot open " + options.writeFile + ": " + std::strerror(errno));
            }
        }
        m_writer.emplace(m_file.is_open() ? m_file : standardOutput, source.linkType(), source.resolution());
    }

    void add(const Packet& packet)
    {
        if(m_writer)
        {
            m_writer->write(packet.frame);
        }
        else
        {
            m_stream << formatPacket(packet, m_dissector.inspect(packet), m_print);
        }
    }

    /// Hands over everything that is still buffered.
    void flush()
    {
        m_stream.flush();
        m_file.flush();
        if(!m_stream || !m_file)
        {
            throw Error("cannot write the output");
        }
    }

private:
    PrintOptions m_print;
    Dissector m_dissector;
    std::ostream& m_stream;
    std::ofstream m_file;
    std::optional<PcapWriter> m_writer;
};

void showPackets(const Options& options, const Streams& streams)
{
    const bool live = !options.capture.interface.empty();
    const auto source = live ? openInterface(options.capture) : openFile(options.readFile, streams.in);
    Output output(options, *source, streams.out);
    if(live)
    {
        // Everything that needs privileges is open now, and no packet has been parsed yet.
        dropPrivileges(options.user);
        streams.err << "listening on " << options.capture.interface << ", stop with Ctrl+C\n";
    }

    std::uint64_t packets = 0;
    while(!options.count || packets < *options.count)
    {
        // The output is flushed only when there is nothing to read, so that a burst does not wait for it.
        Frame frame;
        ReadResult result = source->next(frame, std::chrono::milliseconds(0));
        if(result == ReadResult::Timeout)
        {
            output.flush();
            result = source->next(frame, std::nullopt);
        }
        if(result == ReadResult::End)
        {
            break;
        }
        if(result == ReadResult::Frame)
        {
            const Packet packet = decode(frame);
            if(options.filter.matches(packet))
            {
                ++packets;
                output.add(packet);
            }
        }
    }
    output.flush();
    if(const auto statistics = source->statistics())
    {
        streams.err << packets << " packets shown, " << statistics->received << " received, "
                    << statistics->dropped << " lost because the program was too slow\n";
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
        if(options.action == Options::Action::ListInterfaces)
        {
            showInterfaces(streams.out);
        }
        else if(options.action == Options::Action::Monitor)
        {
            runMonitor(options, streams);
        }
        else
        {
            showPackets(options, streams);
        }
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
