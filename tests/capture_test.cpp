#include "sniffer/capture.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <gtest/gtest.h>
#include <iostream>
#include <linux/filter.h>
#include <linux/if_packet.h>
#include <linux/seccomp.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <netinet/in.h>
#include <sched.h>
#include <sstream>
#include <string>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>

#include "packet_builder.hpp"
#include "sniffer/app.hpp"
#include "sniffer/error.hpp"
#include "sniffer/interfaces.hpp"
#include "sniffer/privileges.hpp"

#ifdef SNIFFER_COVERAGE
extern "C"
{
#include <gcov.h>
}
#endif

using sniffer::Capture;
using sniffer::Descriptor;
using sniffer::Error;
using sniffer::Frame;
using sniffer::ReadResult;
using std::chrono::milliseconds;
using test::Buffer;

namespace
{

constexpr milliseconds soon{2000};

/// Runs a function in a child process and returns its exit code. Used for what cannot be undone.
template <typename Function>
int inChild(const Function& function)
{
    const pid_t child = fork();
    if(child == 0)
    {
        const int code = function();
#ifdef SNIFFER_COVERAGE
        __gcov_dump();
#endif
        // Without the leak check of the sanitizer: it cannot look into a process that has given up its
        // privileges.
        _exit(code);
    }
    int status = 0;
    waitpid(child, &status, 0);
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

/// Makes every later call of a system function fail with `error`, to reach failures that cannot be caused
/// otherwise. Returns false where the kernel does not support this.
bool breakSystemCall(unsigned call, unsigned error)
{
    std::array<sock_filter, 4> code{{
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, call, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | error),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    }};
    const sock_fprog program{.len = code.size(), .filter = code.data()};
    return prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0 &&
           prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program) == 0;
}

/// Runs a function in a child process where a system call fails. Checks that it throws Error with this text.
template <typename Function>
void expectError(unsigned call, unsigned code, std::string_view expected, const Function& function)
{
    EXPECT_EQ(inChild(
                  [&]
                  {
                      if(!breakSystemCall(call, code))
                      {
                          return 0;
                      }
                      try
                      {
                          function();
                          return 1;
                      }
                      catch(const Error& error)
                      {
                          std::cerr << error.what() << '\n';
                          return std::string_view(error.what()).find(expected) != std::string_view::npos ? 0
                                                                                                         : 2;
                      }
                  }),
              0)
        << expected;
}

/// Tests that send and capture. They run in a network namespace of their own, which has nothing but a
/// loopback interface, so no traffic of the machine is seen and nothing leaves it.
class LiveCapture : public testing::Test
{
protected:
    void SetUp() override
    {
        static const bool ready = enterNamespace();
        if(!ready)
        {
            ASSERT_EQ(std::getenv("SNIFFER_REQUIRE_CAPTURE"), nullptr) << "cannot make a network namespace";
            GTEST_SKIP() << "needs root to make a network namespace";
        }
        setLoopback(true);
    }

    static void setLoopback(bool up)
    {
        const Descriptor control(socket(AF_INET, SOCK_DGRAM, 0));
        ifreq request{};
        std::string_view("lo").copy(static_cast<char*>(request.ifr_name), IFNAMSIZ - 1);
        request.ifr_flags = up ? IFF_UP : 0;
        ASSERT_EQ(ioctl(control.get(), SIOCSIFFLAGS, &request), 0);
    }

    static void sendUdp(std::string_view text, std::uint16_t port = 5000)
    {
        const Descriptor sender(socket(AF_INET, SOCK_DGRAM, 0));
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_port = htons(port);
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        ASSERT_EQ(sendto(sender.get(), text.data(), text.size(), 0,
                         reinterpret_cast<const sockaddr*>(&address), sizeof address),
                  static_cast<ssize_t>(text.size()));
    }

    static void sendFrame(const Buffer& data)
    {
        const Descriptor sender(socket(AF_PACKET, SOCK_RAW, 0));
        sockaddr_ll address{};
        address.sll_family = AF_PACKET;
        address.sll_ifindex = static_cast<int>(if_nametoindex("lo"));
        ASSERT_EQ(sendto(sender.get(), data.view().data(), data.size(), 0,
                         reinterpret_cast<const sockaddr*>(&address), sizeof address),
                  static_cast<ssize_t>(data.size()));
    }

    /// Descriptor that is never readable until something is written to it.
    Descriptor stop{eventfd(0, EFD_CLOEXEC)};

private:
    static bool enterNamespace() { return unshare(CLONE_NEWNET) == 0; }
};

TEST(CaptureParts, KnowLinkTypes)
{
    EXPECT_EQ(sniffer::linkTypeOfHardware(ARPHRD_ETHER), sniffer::LinkType::Ethernet);
    EXPECT_EQ(sniffer::linkTypeOfHardware(ARPHRD_LOOPBACK), sniffer::LinkType::Ethernet);
    EXPECT_EQ(sniffer::linkTypeOfHardware(ARPHRD_NONE), sniffer::LinkType::Raw);
    EXPECT_THROW(sniffer::linkTypeOfHardware(ARPHRD_IEEE80211), Error);
}

TEST(CaptureParts, ReadSocketAddresses)
{
    sockaddr_storage storage{};
    const auto* address = reinterpret_cast<const sockaddr*>(&storage);
    EXPECT_FALSE(sniffer::addressOfSocket(nullptr));
    EXPECT_FALSE(sniffer::addressOfSocket(address));
    auto* v6 = reinterpret_cast<sockaddr_in6*>(&storage);
    v6->sin6_family = AF_INET6;
    v6->sin6_addr = in6addr_loopback;
    EXPECT_EQ(sniffer::addressOfSocket(address), test::ip("::1"));
}

TEST(CaptureParts, PutVlanTagBack)
{
    const Buffer frame = test::ethernet(0x0806, test::arp(1));
    std::vector<std::uint8_t> space(4 + frame.size());
    std::ranges::copy(frame.view(), space.begin() + 4);
    const auto tagged = sniffer::decode({.data = sniffer::restoreVlanTag(space, 0x88A8, 0x2014)});
    EXPECT_EQ(tagged.link.vlan, 20);
    EXPECT_EQ(tagged.link.source, test::mac(test::clientMac));
    EXPECT_NE(tagged.arp(), nullptr);

    std::array<std::uint8_t, 6> tooShort{0, 0, 0, 0, 1, 2};
    EXPECT_EQ(sniffer::restoreVlanTag(tooShort, 0x8100, 1).size(), 2U);
    EXPECT_TRUE(sniffer::restoreVlanTag(std::span(tooShort).first(3), 0x8100, 1).empty());
}

TEST_F(LiveCapture, ListsInterfaces)
{
    const auto interfaces = sniffer::listInterfaces();
    const auto loopback = std::ranges::find(interfaces, "lo", &sniffer::Interface::name);
    ASSERT_NE(loopback, interfaces.end());
    EXPECT_TRUE(loopback->up);
    ASSERT_GE(loopback->addresses.size(), 1U);
    EXPECT_EQ(loopback->addresses[0].address, test::ip("127.0.0.1"));
    EXPECT_EQ(loopback->addresses[0].prefix, 8U);
    if(loopback->addresses.size() > 1) // IPv6 may be switched off
    {
        EXPECT_EQ(loopback->addresses[1].address, test::ip("::1"));
        EXPECT_EQ(loopback->addresses[1].prefix, 128U);
    }
}

TEST_F(LiveCapture, ReceivesFramesOnce)
{
    // Someone has to take the datagram, or the kernel answers it with an ICMP message.
    const Descriptor receiver(socket(AF_INET, SOCK_DGRAM, 0));
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(5000);
    ASSERT_EQ(bind(receiver.get(), reinterpret_cast<const sockaddr*>(&address), sizeof address), 0);

    Capture capture({.interface = "lo"});
    EXPECT_EQ(capture.linkType(), sniffer::LinkType::Ethernet);
    const auto before = std::chrono::system_clock::now();
    sendUdp("hello");
    Frame frame;
    ASSERT_EQ(capture.next(frame, stop.get(), soon), ReadResult::Frame);
    const auto packet = sniffer::decode(frame);
    ASSERT_NE(packet.udp(), nullptr);
    EXPECT_EQ(packet.udp()->destinationPort, 5000);
    EXPECT_EQ(std::string(packet.payload.begin(), packet.payload.end()), "hello");
    EXPECT_EQ(frame.originalLength, 14U + 20 + 8 + 5);
    EXPECT_GE(frame.time, before - milliseconds(1));
    EXPECT_LE(frame.time, std::chrono::system_clock::now());
    EXPECT_EQ(capture.next(frame, stop.get(), milliseconds(50)), ReadResult::Timeout);
    EXPECT_GE(capture.statistics().received, 1U);
    EXPECT_EQ(capture.statistics().dropped, 0U);
}

TEST_F(LiveCapture, KeepsOnlyTheStart)
{
    Capture capture({.interface = "lo", .snapLength = 60, .promiscuous = false});
    sendUdp(std::string(500, 'x'));
    Frame frame;
    ASSERT_EQ(capture.next(frame, stop.get(), soon), ReadResult::Frame);
    EXPECT_EQ(frame.data.size(), 60U);
    EXPECT_EQ(frame.originalLength, 14U + 20 + 8 + 500);
}

TEST_F(LiveCapture, ShowsVlanTags)
{
    Capture capture({.interface = "lo"});
    const Buffer inner = test::ethernet(0x0806, test::arp(1));
    sendFrame(test::ethernet(0x8100, Buffer().u16(20).append(inner.view().subspan(12))));
    Frame frame;
    ASSERT_EQ(capture.next(frame, stop.get(), soon), ReadResult::Frame);
    const auto packet = sniffer::decode(frame);
    EXPECT_EQ(packet.link.vlan, 20);
    EXPECT_NE(packet.arp(), nullptr);
    EXPECT_EQ(frame.originalLength, inner.size() + 4);
}

TEST_F(LiveCapture, StopsWhenAsked)
{
    Capture capture({.interface = "lo"});
    ASSERT_EQ(eventfd_write(stop.get(), 1), 0);
    Frame frame;
    EXPECT_EQ(capture.next(frame, stop.get(), std::nullopt), ReadResult::End);
}

TEST_F(LiveCapture, CountsLostFrames)
{
    Capture capture({.interface = "lo"});
    const std::string big(60'000, 'x');
    for(int i = 0; i < 2000; ++i)
    {
        sendUdp(big);
    }
    const auto statistics = capture.statistics();
    EXPECT_GT(statistics.dropped, 0U);
    EXPECT_GE(statistics.received, statistics.dropped);
}

TEST_F(LiveCapture, NoticesThatInterfaceGoesDown)
{
    Capture capture({.interface = "lo"});
    setLoopback(false);
    Frame frame;
    try
    {
        capture.next(frame, stop.get(), soon);
        FAIL() << "no error";
    }
    catch(const Error& error)
    {
        EXPECT_STREQ(error.what(), "interface lo is down");
    }
}

TEST_F(LiveCapture, ExplainsWhatIsMissing)
{
    for(const auto* name : {"nonexistent0", "a-name-that-is-too-long"})
    {
        EXPECT_THROW(const Capture capture({.interface = name}), Error);
    }
    EXPECT_EQ(inChild(
                  []
                  {
                      sniffer::dropPrivileges("nobody");
                      try
                      {
                          const Capture capture({.interface = "lo"});
                          return 1;
                      }
                      catch(const Error& error)
                      {
                          return std::string_view(error.what()).find("CAP_NET_RAW") != std::string_view::npos
                                     ? 0
                                     : 2;
                      }
                  }),
              0);
}

TEST_F(LiveCapture, GivesUpPrivileges)
{
    EXPECT_EQ(inChild(
                  []
                  {
                      sniffer::dropPrivileges("nobody");
                      const bool stillRoot =
                          geteuid() == 0 || getuid() == 0 || getegid() == 0 || setuid(0) == 0;
                      return stillRoot ? 1 : 0;
                  }),
              0);
    EXPECT_EQ(inChild(
                  []
                  {
                      sniffer::dropPrivileges("root");
                      return geteuid() == 0 ? 0 : 1;
                  }),
              0);
    EXPECT_THROW(sniffer::dropPrivileges("no-such-user"), Error);
    // Half of the privileges is not good enough.
    expectError(SYS_setgid, EPERM, "cannot switch to user \"nobody\"",
                []
                {
                    sniffer::dropPrivileges("nobody");
                });
    expectError(SYS_capset, EPERM, "cannot give up capabilities",
                []
                {
                    sniffer::dropPrivileges("nobody");
                });
}

TEST_F(LiveCapture, ReportsFailuresOfTheSystem)
{
    const auto open = []
    {
        const Capture capture({.interface = "lo"});
    };
    const auto read = [this]
    {
        Capture capture({.interface = "lo"});
        sendUdp("hello");
        Frame frame;
        capture.next(frame, stop.get(), soon);
    };
    expectError(SYS_socket, EMFILE, "cannot open a packet socket: Too many open files", open);
    expectError(SYS_bind, ENOBUFS, "cannot capture on lo: No buffer space available", open);
    expectError(SYS_setsockopt, ENOPROTOOPT, "cannot capture on lo: Protocol not available", open);
    expectError(SYS_poll, ENOMEM, "cannot read from lo: Cannot allocate memory", read);
    expectError(SYS_recvmmsg, EIO, "cannot read from lo: Input/output error", read);
    expectError(SYS_socket, EMFILE, "cannot list the network interfaces",
                []
                {
                    sniffer::listInterfaces();
                });
}

TEST_F(LiveCapture, ReceivesManyFramesInOrder)
{
    Capture capture({.interface = "lo", .snapLength = 128});
    for(int i = 0; i < 300; ++i)
    {
        sendUdp(std::to_string(i));
    }
    Frame frame;
    for(int i = 0; i < 300;)
    {
        ASSERT_EQ(capture.next(frame, stop.get(), soon), ReadResult::Frame);
        const auto packet = sniffer::decode(frame);
        if(packet.udp() != nullptr) // there are ICMP answers too, as nobody takes the datagrams
        {
            EXPECT_EQ(std::string(packet.payload.begin(), packet.payload.end()), std::to_string(i));
            ++i;
        }
    }
}

TEST_F(LiveCapture, ReturnsWhenThereIsNothingAfterAll)
{
    // The kernel may say that a frame is waiting and then drop it, or a signal may interrupt the wait.
    const auto readBroken = [this](unsigned call, unsigned error)
    {
        Capture capture({.interface = "lo"});
        sendUdp("hello");
        return inChild(
            [&]
            {
                Frame frame;
                const bool broken = breakSystemCall(call, error);
                return !broken || capture.next(frame, stop.get(), soon) == ReadResult::Timeout ? 0 : 1;
            });
    };
    EXPECT_EQ(readBroken(SYS_recvmmsg, EAGAIN), 0);
    EXPECT_EQ(readBroken(SYS_poll, EINTR), 0);
}

/// The signal waits until the program looks for it.
void blockInterrupt()
{
    sigset_t signals{};
    sigemptyset(&signals);
    sigaddset(&signals, SIGINT);
    pthread_sigmask(SIG_BLOCK, &signals, nullptr);
}

struct Streams
{
    std::istringstream in;
    std::ostringstream out;
    std::ostringstream err;
};

TEST_F(LiveCapture, WorksAsProgram)
{
    // Sends until the program has seen enough, as there is no moment at which it is known to listen.
    std::atomic<bool> done = false;
    std::thread sender(
        [&]
        {
            while(!done)
            {
                sendUdp("to be shown", 5001);
                sendUdp("to be left out", 5002);
                std::this_thread::sleep_for(milliseconds(5));
            }
        });
    Streams streams;
    const int code = sniffer::run({"-i", "lo", "-Z", "root", "-c", "3", "-p", "-s", "100", "dst port 5001"},
                                  {.in = streams.in, .out = streams.out, .err = streams.err});
    done = true;
    sender.join();
    EXPECT_EQ(code, 0) << streams.err.str();
    const std::string out = streams.out.str();
    EXPECT_EQ(std::ranges::count(out, '\n'), 3) << out;
    EXPECT_NE(out.find("127.0.0.1.5001: UDP, length 11"), std::string::npos) << out;
    EXPECT_NE(streams.err.str().find("3 packets shown"), std::string::npos) << streams.err.str();
}

TEST_F(LiveCapture, WritesCaptureFile)
{
    EXPECT_EQ(inChild(
                  []
                  {
                      blockInterrupt();
                      std::thread sender(
                          []
                          {
                              for(int i = 0; i < 20; ++i)
                              {
                                  sendUdp("hello");
                                  std::this_thread::sleep_for(milliseconds(10));
                              }
                              kill(getpid(), SIGINT);
                          });
                      Streams streams;
                      sniffer::run({"-i", "lo", "-Z", "root", "-w", "-", "udp"},
                                   {.in = streams.in, .out = streams.out, .err = streams.err});
                      sender.join();
                      std::istringstream file(streams.out.str());
                      sniffer::PcapReader reader(file);
                      const auto frame = reader.next();
                      return frame && sniffer::decode(*frame).udp() != nullptr ? 0 : 1;
                  }),
              0);
}

TEST_F(LiveCapture, EndsBySignal)
{
    EXPECT_EQ(inChild(
                  []
                  {
                      blockInterrupt();
                      kill(getpid(), SIGINT);
                      Streams streams;
                      return sniffer::run({"-i", "lo", "-Z", "root"},
                                          {.in = streams.in, .out = streams.out, .err = streams.err});
                  }),
              0);
}

} // namespace
