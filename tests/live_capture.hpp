#pragma once

#include <array>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <gtest/gtest.h>
#include <iostream>
#include <linux/filter.h>
#include <linux/if_packet.h>
#include <linux/seccomp.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sched.h>
#include <sstream>
#include <string>
#include <string_view>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include "packet_builder.hpp"
#include "sniffer/descriptor.hpp"
#include "sniffer/error.hpp"

#ifdef SNIFFER_COVERAGE
extern "C"
{
#include <gcov.h>
}
#endif

/// Helpers for tests that capture live traffic.
namespace test
{

constexpr std::chrono::milliseconds soon{2000};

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
inline bool breakSystemCall(unsigned call, unsigned error)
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
                      catch(const sniffer::Error& error)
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
        const sniffer::Descriptor control(socket(AF_INET, SOCK_DGRAM, 0));
        ifreq request{};
        std::string_view("lo").copy(static_cast<char*>(request.ifr_name), IFNAMSIZ - 1);
        request.ifr_flags = up ? IFF_UP : 0;
        ASSERT_EQ(ioctl(control.get(), SIOCSIFFLAGS, &request), 0);
    }

    static void sendUdp(std::string_view text, std::uint16_t port = 5000)
    {
        const sniffer::Descriptor sender(socket(AF_INET, SOCK_DGRAM, 0));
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
        const sniffer::Descriptor sender(socket(AF_PACKET, SOCK_RAW, 0));
        sockaddr_ll address{};
        address.sll_family = AF_PACKET;
        address.sll_ifindex = static_cast<int>(if_nametoindex("lo"));
        ASSERT_EQ(sendto(sender.get(), data.view().data(), data.size(), 0,
                         reinterpret_cast<const sockaddr*>(&address), sizeof address),
                  static_cast<ssize_t>(data.size()));
    }

    /// Descriptor that is never readable until something is written to it.
    sniffer::Descriptor stop{eventfd(0, EFD_CLOEXEC)};

private:
    static bool enterNamespace() { return unshare(CLONE_NEWNET) == 0; }
};

/// The signal waits until the program looks for it.
inline void blockInterrupt()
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

} // namespace test
