#include "sniffer/printer.hpp"

#include <cstdlib>
#include <ctime>
#include <gtest/gtest.h>
#include <string>

#include "packet_builder.hpp"

using sniffer::decode;
using sniffer::describe;
using test::Buffer;

namespace
{

std::string describeV4(unsigned protocol, const Buffer& payload)
{
    const Buffer data = test::ethernet(0x0800, test::ipV4(protocol, payload));
    const auto packet = decode(test::frame(data));
    const std::string text = describe(packet, sniffer::Dissector().inspect(packet));
    return text.substr(text.find(": ") + 2);
}

std::string describeV6(unsigned protocol, const Buffer& payload)
{
    const Buffer data = test::ethernet(0x86DD, test::ipV6(protocol, payload));
    const auto packet = decode(test::frame(data));
    const std::string text = describe(packet, sniffer::Dissector().inspect(packet));
    return text.substr(text.find(": ") + 2);
}

std::string describeDns(unsigned flags, unsigned questions, unsigned answers, const Buffer& body)
{
    Buffer message;
    message.u16(7).u16(flags).u16(questions).u16(answers).u16(0).u16(0).append(body.view());
    return describeV4(17, test::udp(53, 40000, message));
}

TEST(Printer, NamesTcpFlags)
{
    EXPECT_EQ(describeV4(6, test::tcp(1, 2, 0)), "Flags [none], seq 1000, win 64240, length 0");
    EXPECT_EQ(describeV4(6, test::tcp(1, 2, 0xFF)),
              "Flags [FSRP.UEW], seq 1000, ack 2000, win 64240, length 0");
}

TEST(Printer, NamesArpOperations)
{
    const Buffer data = test::ethernet(0x0806, test::arp(8));
    EXPECT_EQ(describe(decode(test::frame(data))), "ARP operation 8");
}

TEST(Printer, NamesIpProtocols)
{
    EXPECT_EQ(describeV4(47, Buffer().zeros(3)), "GRE, length 3");
    EXPECT_EQ(describeV4(200, Buffer().zeros(3)), "protocol 200, length 3");
}

TEST(Printer, DescribesIcmp)
{
    EXPECT_EQ(describeV4(1, test::icmp(3, 1, 0, 0)), "ICMP host unreachable, length 8");
    EXPECT_EQ(describeV4(1, test::icmp(3, 9, 0, 0)), "ICMP unreachable, length 8");
    EXPECT_EQ(describeV4(1, test::icmp(11, 0, 0, 0)), "ICMP time exceeded, length 8");
    EXPECT_EQ(describeV4(1, test::icmp(42, 5, 0, 0)), "ICMP type 42 code 5, length 8");
    EXPECT_EQ(describeV6(58, test::icmp(1, 4, 0, 0)), "ICMP6 port unreachable, length 8");
    EXPECT_EQ(describeV6(58, test::icmp(129, 0, 1, 2)), "ICMP6 echo reply, id 1, seq 2, length 8");
}

TEST(Printer, DescribesDns)
{
    const Buffer question = Buffer().name("example.com").u16(1).u16(1);
    EXPECT_EQ(describeDns(0x0000, 1, 0, question), "DNS 7 A? example.com. (29)");
    EXPECT_EQ(describeDns(0x8000, 1, 0, question), "DNS 7 A? example.com. -> no answer (29)");
    EXPECT_EQ(describeDns(0x8003, 1, 0, question), "DNS 7 A? example.com. -> NXDomain (29)");
    EXPECT_EQ(describeDns(0x8009, 1, 0, question), "DNS 7 A? example.com. -> error 9 (29)");
    EXPECT_EQ(describeDns(0x8200, 1, 0, question), "DNS 7 A? example.com. -> no answer [incomplete] (29)");
    const Buffer unknown = Buffer(question).u16(0xC00C).u16(99).u16(1).u32(5).u16(1).u8(1);
    EXPECT_EQ(describeDns(0x8000, 1, 1, unknown), "DNS 7 A? example.com. -> TYPE99 (42)");
}

TEST(Printer, FallsBackWhenPayloadIsNotDns)
{
    EXPECT_EQ(describeV4(17, test::udp(53, 40000, Buffer().zeros(5))), "UDP, length 5");
    EXPECT_EQ(describeV4(17, test::udp(40000, 53, Buffer().zeros(5))), "UDP, length 5");
}

TEST(Printer, DescribesUnknownFrames)
{
    const Buffer unknown = test::ethernet(0x1234, {});
    EXPECT_EQ(describe(decode(test::frame(unknown))),
              "00:00:5e:00:53:01 > 00:00:5e:00:53:02, ethertype 0x1234, length 14");
    const Buffer length = test::ethernet(3, Buffer().zeros(3));
    EXPECT_EQ(describe(decode(test::frame(length))),
              "00:00:5e:00:53:01 > 00:00:5e:00:53:02, 802.3, length 17");
}

TEST(Printer, ShowsOneKnownAddress)
{
    const Buffer data =
        Buffer().u16(0).u16(1).u16(6).append(test::mac(test::clientMac).bytes()).u16(0).u16(0x88CC);
    EXPECT_EQ(describe(decode(test::frame(data, sniffer::LinkType::LinuxSll))),
              "00:00:5e:00:53:01 > unknown, ethertype LLDP, length 16");
}

TEST(Printer, DumpsBytes)
{
    EXPECT_EQ(sniffer::hexDump({}), "");
    EXPECT_EQ(sniffer::hexDump(Buffer().text("0123456789abcdef~\x7F").u8(0x1F).view()),
              "        0x0000:  3031 3233 3435 3637 3839 6162 6364 6566  0123456789abcdef\n"
              "        0x0010:  7e7f 1f                                  ~..\n");
}

TEST(Printer, FormatsTimeInBothZones)
{
    const sniffer::Timestamp time(std::chrono::nanoseconds(1'700'000'000'000'001'999));
    EXPECT_EQ(sniffer::formatTime(time, true), "22:13:20.000001");
    ASSERT_EQ(setenv("TZ", "TEST-2", 1), 0); // two hours east of Greenwich
    tzset();
    EXPECT_EQ(sniffer::formatTime(time, false), "00:13:20.000001");
}

} // namespace
