#include "sniffer/monitor.hpp"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstring>
#include <fstream>
#include <optional>
#include <sys/ioctl.h>

#include "sniffer/application.hpp"
#include "sniffer/error.hpp"
#include "sniffer/interfaces.hpp"
#include "sniffer/names.hpp"
#include "sniffer/privileges.hpp"
#include "sniffer/report.hpp"
#include "sniffer/source.hpp"
#include "sniffer/traffic.hpp"

namespace sniffer
{

namespace
{

using std::chrono::nanoseconds;
using Clock = std::chrono::steady_clock;

/// Lease file of the DHCP server. It is opened once, as later there may be no permission for it, and read
/// again for every report.
class LeaseFile
{
public:
    explicit LeaseFile(const Options& options)
    {
        const bool chosen = !options.monitor.leases.empty();
        if(chosen || !options.capture.interface.empty())
        {
            m_file.open(chosen ? options.monitor.leases : "/tmp/dhcp.leases");
        }
        if(chosen && !m_file)
        {
            throw Error("cannot open " + options.monitor.leases + ": " + std::strerror(errno));
        }
    }

    DeviceNames read()
    {
        if(!m_file.is_open())
        {
            return {};
        }
        m_file.clear();
        m_file.seekg(0);
        return readLeases(m_file);
    }

private:
    std::ifstream m_file;
};

std::size_t countRows(int terminal)
{
    constexpr std::size_t usual = 24;
    winsize size{};
    return ioctl(terminal, TIOCGWINSZ, &size) == 0 && size.ws_row > 0 ? size.ws_row : usual;
}

class Monitor
{
public:
    Monitor(const Options& options, const Streams& streams)
        : m_options(options)
        , m_streams(streams)
        , m_live(!options.capture.interface.empty())
        , m_source(m_live ? openInterface(options.capture) : openFile(options.readFile, streams.in))
        , m_traffic(chooseLocalNetworks(options))
        , m_leases(options)
    {
    }

    void run()
    {
        // Packets of a file are all there at once; only those that come over time are worth watching.
        const bool refresh = m_streams.terminal >= 0 && (m_live || m_options.readFile == "-");
        const Clock::time_point start = Clock::now();
        std::optional<Timestamp> firstFrame;
        std::uint64_t packets = 0;
        while(!m_options.count || packets < *m_options.count)
        {
            Frame frame;
            const nanoseconds left = m_intervalStart + m_options.monitor.interval - m_now;
            const ReadResult result =
                m_source->next(frame, std::chrono::ceil<std::chrono::milliseconds>(left));
            if(result == ReadResult::End)
            {
                break;
            }
            if(result == ReadResult::Frame)
            {
                const Packet packet = decode(frame);
                if(const auto application = m_dissector.inspect(packet))
                {
                    m_traffic.learnNames(packet, *application);
                }
                if(m_options.filter.matches(packet))
                {
                    ++packets;
                    m_traffic.add(packet);
                }
                firstFrame = firstFrame.value_or(frame.time);
                // Time in a file may jump back; the report only goes on.
                m_now = std::max<nanoseconds>(m_now, frame.time - *firstFrame);
            }
            if(m_live)
            {
                m_now = Clock::now() - start;
            }
            if(m_now - m_intervalStart >= m_options.monitor.interval)
            {
                if(refresh)
                {
                    const std::string report = formatReport(
                        m_traffic, m_leases.read(), {.total = m_now, .interval = m_now - m_intervalStart},
                        m_options.monitor.peers);
                    m_streams.out << redraw(report, countRows(m_streams.terminal)) << std::flush;
                }
                m_intervalStart = m_now;
                m_traffic.startInterval();
            }
        }
    }

    void printTotal()
    {
        if(m_streams.terminal >= 0)
        {
            m_streams.out << redraw({}, 1);
        }
        m_streams.out << formatReport(m_traffic, m_leases.read(), {.total = m_now}, m_options.monitor.peers)
                      << std::flush;
        if(const auto statistics = m_source->statistics(); statistics && statistics->dropped > 0)
        {
            m_streams.err << statistics->dropped << " of " << statistics->received
                          << " packets were lost because the program was too slow; they are not counted\n";
        }
        if(!m_streams.out)
        {
            throw Error("cannot write the output");
        }
    }

    [[nodiscard]] bool live() const { return m_live; }

private:
    const Options& m_options;
    const Streams& m_streams;
    bool m_live;
    std::unique_ptr<FrameSource> m_source;
    Dissector m_dissector;
    Traffic m_traffic;
    LeaseFile m_leases;
    /// Time since the start, and when the current interval began.
    nanoseconds m_now{0};
    nanoseconds m_intervalStart{0};
};

} // namespace

std::vector<IpNetwork> chooseLocalNetworks(const Options& options)
{
    if(!options.monitor.localNetworks.empty())
    {
        return options.monitor.localNetworks;
    }
    std::vector<IpNetwork> networks;
    const auto add = [&networks](std::string_view text)
    {
        if(const auto network = IpNetwork::parse(text))
        {
            networks.push_back(*network);
        }
    };
    for(const Interface& interface : listInterfaces())
    {
        if(interface.name == options.capture.interface)
        {
            for(const Interface::Address& address : interface.addresses)
            {
                networks.emplace_back(address.address, address.prefix);
            }
        }
    }
    if(networks.empty())
    {
        for(const auto* text :
            {"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fc00::/7"})
        {
            add(text);
        }
    }
    add("fe80::/10");
    return networks;
}

std::string redraw(const std::string& report, std::size_t rows)
{
    constexpr std::string_view home = "\x1B[H";
    constexpr std::string_view clearLine = "\x1B[K\n";
    constexpr std::string_view clearBelow = "\x1B[J";
    std::string text(home);
    std::size_t start = 0;
    // The last row stays empty: a newline there would scroll the screen.
    for(std::size_t row = 1; row < rows && start < report.size(); ++row)
    {
        const std::size_t end = report.find('\n', start);
        text += report.substr(start, end - start);
        text += clearLine;
        start = end + 1;
    }
    text += clearBelow;
    return text;
}

void runMonitor(const Options& options, const Streams& streams)
{
    Monitor monitor(options, streams);
    if(monitor.live())
    {
        dropPrivileges(options.user);
        streams.err << "watching " << options.capture.interface << ", stop with Ctrl+C\n";
    }
    else if(options.readFile == "-")
    {
        // Ctrl+C reaches the whole pipeline. It ends the program that captures, and the total can still be
        // shown.
        static_cast<void>(std::signal(SIGINT, SIG_IGN));
    }
    std::optional<Error> failure;
    try
    {
        monitor.run();
    }
    catch(const Error& error)
    {
        failure = error; // what was counted so far is still worth showing
    }
    monitor.printTotal();
    if(failure)
    {
        throw Error(*failure);
    }
}

} // namespace sniffer
