#include <gtest/gtest.h>
#include <string>

#include "sniffer/app.hpp"
#include "sniffer/error.hpp"

using sniffer::Options;
using sniffer::parseOptions;

namespace
{

std::string usageError(const std::vector<std::string>& arguments)
{
    try
    {
        parseOptions(arguments);
        return "no error";
    }
    catch(const sniffer::Error& error)
    {
        return error.what();
    }
}

TEST(Options, HaveDefaults)
{
    const Options options = parseOptions({"-r", "in.pcap"});
    EXPECT_EQ(options.action, Options::Action::ShowPackets);
    EXPECT_EQ(options.readFile, "in.pcap");
    EXPECT_TRUE(options.writeFile.empty());
    EXPECT_FALSE(options.count);
    EXPECT_FALSE(options.print.linkHeader);
    EXPECT_FALSE(options.print.hexDump);
    EXPECT_FALSE(options.print.utc);
}

TEST(Options, HaveShortAndLongForms)
{
    for(const Options& options :
        {parseOptions({"-exc5", "--utc", "-w", "out.pcap", "-r-"}),
         parseOptions({"--link", "--hex", "--count=5", "--utc", "--write", "out.pcap", "--read", "-"})})
    {
        EXPECT_EQ(options.readFile, "-");
        EXPECT_EQ(options.writeFile, "out.pcap");
        EXPECT_EQ(options.count, 5U);
        EXPECT_TRUE(options.print.linkHeader);
        EXPECT_TRUE(options.print.hexDump);
        EXPECT_TRUE(options.print.utc);
    }
}

TEST(Options, DescribeCapture)
{
    const Options plain = parseOptions({"-i", "eth0"});
    EXPECT_EQ(plain.capture.interface, "eth0");
    EXPECT_EQ(plain.capture.snapLength, 262144U);
    EXPECT_TRUE(plain.capture.promiscuous);
    EXPECT_EQ(plain.user, "nobody");
    const Options full = parseOptions({"--interface=eth0", "-p", "-s", "128", "--user", "capture"});
    EXPECT_FALSE(full.capture.promiscuous);
    EXPECT_EQ(full.capture.snapLength, 128U);
    EXPECT_EQ(full.user, "capture");
}

TEST(Options, DescribeMonitor)
{
    const Options plain = parseOptions({"monitor", "-i", "br-lan"});
    EXPECT_EQ(plain.action, Options::Action::Monitor);
    EXPECT_EQ(plain.capture.snapLength, 1600U);
    EXPECT_EQ(plain.monitor.peers, 5U);
    EXPECT_EQ(plain.monitor.interval.count(), 2);
    const Options full =
        parseOptions({"monitor", "-i", "br-lan", "-s", "200", "--peers", "9", "--interval=10", "--leases",
                      "leases", "--local", "192.0.2.0/24", "tcp"});
    EXPECT_EQ(full.capture.snapLength, 200U);
    EXPECT_EQ(full.monitor.peers, 9U);
    EXPECT_EQ(full.monitor.interval.count(), 10);
    EXPECT_EQ(full.monitor.leases, "leases");
    EXPECT_EQ(full.monitor.localNetworks.size(), 1U);
    EXPECT_EQ(usageError({"monitor", "-r", "a", "--local", "home"}), "\"home\" is not a network");
    EXPECT_EQ(usageError({"monitor", "-r", "a", "-x"}), "-w, -e, -x and --utc do not work with \"monitor\"");
    EXPECT_EQ(usageError({"-r", "a", "--peers", "3"}),
              "--local, --leases, --peers and --interval are for \"sniffer monitor\"");
}

TEST(Options, AskForHelpAndVersion)
{
    EXPECT_EQ(parseOptions({"-h"}).action, Options::Action::ShowHelp);
    EXPECT_EQ(parseOptions({"--help", "--nonsense"}).action, Options::Action::ShowHelp);
    EXPECT_EQ(parseOptions({"-V"}).action, Options::Action::ShowVersion);
    EXPECT_EQ(parseOptions({"-D"}).action, Options::Action::ListInterfaces);
}

TEST(Options, ExplainMistakes)
{
    EXPECT_EQ(usageError({}), "choose what to read: -i <interface> or -r <file>");
    EXPECT_EQ(usageError({"-r", "a", "-i", "eth0"}), "choose what to read: -i <interface> or -r <file>");
    EXPECT_EQ(usageError({"-i", "eth0", "-s", "262145"}), "\"262145\" is not a length from 1 to 262144");
    EXPECT_EQ(usageError({"-r"}), "option -r needs a value");
    EXPECT_EQ(usageError({"--write"}), "option --write needs a value");
    EXPECT_EQ(usageError({"--nonsense"}), "unknown option --nonsense");
    EXPECT_EQ(usageError({"-r", "a", "nonsense"}), "filter: \"nonsense\" is not known");
    for(const auto* count : {"0", "-1", "x", "5x", "", "99999999999999999999"})
    {
        EXPECT_EQ(usageError({"-r", "a", "-c", count}),
                  '"' + std::string(count) + "\" is not a number of packets");
    }
}

} // namespace
