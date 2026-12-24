#include "sniffer/monitor.hpp"

#include <atomic>
#include <cstdlib>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <functional>
#include <gtest/gtest.h>
#include <string>
#include <thread>
#include <utility>

#include "live_capture.hpp"
#include "packet_builder.hpp"
#include "sniffer/pcap.hpp"

using namespace std::chrono_literals;
using sniffer::parseOptions;
using sniffer::redraw;
using test::Buffer;
using test::LiveCapture;
using test::Streams;

namespace
{

const std::string data = SNIFFER_TEST_DATA "/";

std::string readFile(const std::string& path)
{
    std::ifstream file(path, std::ios::binary);
    EXPECT_TRUE(file) << path;
    return {std::istreambuf_iterator<char>(file), {}};
}

/// Capture with one packet per second.
std::string slowCapture(int packets)
{
    std::ostringstream file;
    sniffer::PcapWriter writer(file, sniffer::LinkType::Ethernet, sniffer::Resolution::Microseconds);
    const Buffer content = test::ethernet(0x0800, test::ipV4(17, test::udp(40000, 443, Buffer().zeros(58))));
    for(int i = 0; i < packets; ++i)
    {
        auto frame = test::frame(content);
        frame.time = sniffer::Timestamp(std::chrono::seconds(1'700'000'000 + i));
        writer.write(frame);
    }
    return file.str();
}

std::size_t countOf(const std::string& text, std::string_view part)
{
    std::size_t count = 0;
    for(std::size_t at = text.find(part); at != std::string::npos; at = text.find(part, at + 1))
    {
        ++count;
    }
    return count;
}

TEST(Monitor, SumsUpFile)
{
    Streams streams;
    EXPECT_EQ(sniffer::run({"monitor", "-r", data + "home.pcap", "--local", "192.0.2.0/24", "--local",
                            "2001:db8::/48", "--leases", data + "dhcp.leases"},
                           {.in = streams.in, .out = streams.out, .err = streams.err}),
              0);
    EXPECT_EQ(streams.out.str(), readFile(data + "home-monitor.txt"));
    EXPECT_EQ(streams.err.str(), "");
}

TEST(Monitor, NamesPeersAndDevicesByTheirProtocols)
{
    Streams streams;
    EXPECT_EQ(sniffer::run({"monitor", "-r", data + "protocols.pcap", "--local", "192.0.2.0/24"},
                           {.in = streams.in, .out = streams.out, .err = streams.err}),
              0);
    EXPECT_EQ(streams.out.str(), readFile(data + "protocols-monitor.txt"));
}

TEST(Monitor, CountsOnlyWhatTheFilterChooses)
{
    Streams streams;
    EXPECT_EQ(sniffer::run({"monitor", "-c", "2", "-r", data + "home.pcap", "--local", "192.0.2.0/24", "tcp"},
                           {.in = streams.in, .out = streams.out, .err = streams.err}),
              0);
    const std::string out = streams.out.str();
    EXPECT_NE(out.find("120 B seen, 1 devices"), std::string::npos) << out;
    EXPECT_NE(out.find("www.example.com TCP 443"), std::string::npos)
        << "names come from packets that are left out";
}

TEST(Monitor, RefreshesOnTerminal)
{
    // Five seconds of packets that come through a pipe, with an update every two seconds.
    Streams streams;
    streams.in.str(slowCapture(6));
    const int notReallyTerminal = open("/dev/null", O_RDONLY | O_CLOEXEC);
    EXPECT_EQ(sniffer::run(
                  {"monitor", "-r", "-", "--local", "192.0.2.0/24"},
                  {.in = streams.in, .out = streams.out, .err = streams.err, .terminal = notReallyTerminal}),
              0);
    close(notReallyTerminal);
    const std::string out = streams.out.str();
    EXPECT_EQ(countOf(out, "NOW"), 2U);
    EXPECT_EQ(countOf(out, "AVERAGE"), 1U);
    EXPECT_NE(out.find("0:00:02, 300 B seen"), std::string::npos) << out;
    EXPECT_NE(out.find("0:00:04, 500 B seen"), std::string::npos) << out;
    EXPECT_NE(out.find("0:00:05, 600 B seen"), std::string::npos) << out;
    EXPECT_NE(out.find("800 bit/s"), std::string::npos) << "two packets in two seconds";
}

TEST(Monitor, PrintsOnceWhenThereIsNoTerminal)
{
    Streams streams;
    streams.in.str(slowCapture(6));
    sniffer::run({"monitor", "-r", "-"}, {.in = streams.in, .out = streams.out, .err = streams.err});
    EXPECT_EQ(countOf(streams.out.str(), "DEVICE"), 1U);
    EXPECT_EQ(countOf(streams.out.str(), "\x1B"), 0U);
}

TEST(Monitor, ShowsTotalBeforeFailure)
{
    std::string damaged = slowCapture(3);
    damaged.pop_back();
    Streams streams;
    streams.in.str(damaged);
    EXPECT_EQ(
        sniffer::run({"monitor", "-r", "-"}, {.in = streams.in, .out = streams.out, .err = streams.err}), 1);
    EXPECT_NE(streams.out.str().find("200 B seen"), std::string::npos);
    EXPECT_NE(streams.err.str().find("ends inside packet 3"), std::string::npos);
}

TEST(Monitor, ExplainsFailures)
{
    Streams streams;
    EXPECT_EQ(sniffer::run({"monitor", "-r", data + "home.pcap", "--leases", "/nonexistent/leases"},
                           {.in = streams.in, .out = streams.out, .err = streams.err}),
              1);
    EXPECT_EQ(streams.err.str(), "sniffer: cannot open /nonexistent/leases: No such file or directory\n");
    Streams broken;
    broken.out.setstate(std::ios::badbit);
    EXPECT_EQ(sniffer::run({"monitor", "-r", data + "home.pcap"},
                           {.in = broken.in, .out = broken.out, .err = broken.err}),
              1);
    EXPECT_EQ(broken.err.str(), "sniffer: cannot write the output\n");
}

TEST(Monitor, ChoosesLocalNetworks)
{
    const auto text = [](const std::vector<std::string>& arguments)
    {
        std::string result;
        for(const auto& network : sniffer::chooseLocalNetworks(parseOptions(arguments)))
        {
            result += network.toString() + ' ';
        }
        return result;
    };
    EXPECT_EQ(text({"monitor", "-r", "a", "--local", "192.0.2.77/24"}), "192.0.2.0/24 ");
    EXPECT_EQ(text({"monitor", "-r", "a"}),
              "10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 fc00::/7 fe80::/10 ");
    const std::string loopback = text({"monitor", "-i", "lo"});
    EXPECT_TRUE(loopback.starts_with("127.0.0.0/8 ")) << loopback;
    EXPECT_TRUE(loopback.ends_with("fe80::/10 ")) << loopback;
}

TEST(Monitor, RedrawsWithoutScrolling)
{
    EXPECT_EQ(redraw("one\ntwo\n", 24), "\x1B[Hone\x1B[K\ntwo\x1B[K\n\x1B[J");
    EXPECT_EQ(redraw("one\ntwo\nthree\n", 3), "\x1B[Hone\x1B[K\ntwo\x1B[K\n\x1B[J");
    EXPECT_EQ(redraw("", 1), "\x1B[H\x1B[J");
}

TEST_F(LiveCapture, IsWatchedLive)
{
    std::atomic<bool> done = false;
    std::thread sender(
        [&]
        {
            while(!done)
            {
                sendUdp("hello", 5001);
                std::this_thread::sleep_for(20ms);
            }
        });
    // A real terminal, to see that its size is respected.
    const int terminal = posix_openpt(O_RDWR | O_NOCTTY | O_CLOEXEC);
    const winsize size{.ws_row = 4, .ws_col = 80, .ws_xpixel = 0, .ws_ypixel = 0};
    ioctl(terminal, TIOCSWINSZ, &size);
    Streams streams;
    EXPECT_EQ(sniffer::run({"monitor", "-i", "lo", "-Z", "root", "--interval", "1", "-c", "70", "udp"},
                           {.in = streams.in, .out = streams.out, .err = streams.err, .terminal = terminal}),
              0);
    done = true;
    sender.join();
    close(terminal);
    const std::string out = streams.out.str();
    EXPECT_GE(countOf(out, "NOW"), 1U) << out;
    EXPECT_NE(out.find("127.0.0.1 UDP 5001"), std::string::npos) << out;
    EXPECT_LT(out.find("AVERAGE"), out.find("127.0.0.1 UDP 5001"))
        << "there was no room for peers before the end";
    EXPECT_NE(streams.err.str().find("watching lo"), std::string::npos);
}

/// Output that does something of its own when it is flushed for the first time.
class InterruptedOutput : public std::stringbuf
{
public:
    explicit InterruptedOutput(std::function<void()> action)
        : m_action(std::move(action))
    {
    }

protected:
    int sync() override
    {
        if(const auto action = std::exchange(m_action, nullptr))
        {
            action();
        }
        return 0;
    }

private:
    std::function<void()> m_action;
};

TEST_F(LiveCapture, SaysWhenPacketsWereLost)
{
    test::blockInterrupt();
    // While the table is printed nobody reads, and more comes in than the kernel keeps.
    InterruptedOutput buffer(
        []
        {
            const std::string big(60'000, 'x');
            for(int i = 0; i < 2000; ++i)
            {
                sendUdp(big);
            }
            kill(getpid(), SIGINT);
        });
    std::ostream out(&buffer);
    Streams streams;
    const int notReallyTerminal = open("/dev/null", O_RDONLY | O_CLOEXEC);
    EXPECT_EQ(sniffer::run({"monitor", "-i", "lo", "-Z", "root", "--interval", "1"},
                           {.in = streams.in, .out = out, .err = streams.err, .terminal = notReallyTerminal}),
              0);
    close(notReallyTerminal);
    EXPECT_NE(streams.err.str().find("packets were lost"), std::string::npos) << streams.err.str();
}

} // namespace
