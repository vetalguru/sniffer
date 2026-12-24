#include "sniffer/report.hpp"

#include <gtest/gtest.h>
#include <string>

#include "packet_builder.hpp"

using namespace std::chrono_literals;
using sniffer::formatBytes;
using sniffer::formatDuration;
using sniffer::formatRate;
using sniffer::formatReport;
using sniffer::IpNetwork;
using sniffer::Traffic;
using test::Buffer;

namespace
{

TEST(Report, FormatsBytes)
{
    EXPECT_EQ(formatBytes(0), "0 B");
    EXPECT_EQ(formatBytes(999), "999 B");
    EXPECT_EQ(formatBytes(1000), "1.0 kB");
    EXPECT_EQ(formatBytes(12'345'678), "12.3 MB");
    EXPECT_EQ(formatBytes(1'500'000'000), "1.5 GB");
    EXPECT_EQ(formatBytes(1'234'567'000'000'000), "1234.6 TB");
}

TEST(Report, FormatsRates)
{
    EXPECT_EQ(formatRate(0, 1s), "-");
    EXPECT_EQ(formatRate(100, 0s), "-");
    EXPECT_EQ(formatRate(100, 2s), "400 bit/s");
    EXPECT_EQ(formatRate(12'500'000, 1s), "100.0 Mbit/s");
}

TEST(Report, FormatsDurations)
{
    EXPECT_EQ(formatDuration(0s), "0:00:00");
    EXPECT_EQ(formatDuration(1h + 2min + 3s + 999ms), "1:02:03");
    EXPECT_EQ(formatDuration(100h), "100:00:00");
}

class ReportTable : public testing::Test
{
protected:
    void add(std::string_view source, std::string_view destination, unsigned port, std::size_t size)
    {
        const Buffer data =
            test::ethernet(0x0800, test::ipV4(6, test::tcp(40000, port, 0x10, Buffer().zeros(size)),
                                              {.source = source, .destination = destination}));
        traffic.add(sniffer::decode(test::frame(data)));
    }

    Traffic traffic{{IpNetwork::parse("192.0.2.0/24").value()}};
    // cppcheck-suppress unusedStructMember
    sniffer::DeviceNames names{{test::mac(test::clientMac), "laptop"}};
};

TEST_F(ReportTable, ShowsSpeedAndSumsUpTheRest)
{
    add("192.0.2.10", "203.0.113.1", 443, 946);
    traffic.startInterval();
    add("192.0.2.10", "203.0.113.2", 443, 446);
    add("192.0.2.10", "203.0.113.3", 80, 46);
    EXPECT_EQ(formatReport(traffic, names, {.total = 61s, .interval = 2s}, 2),
              "0:01:01, 1.6 kB seen, 1 devices\n"
              "\n"
              "DEVICE                                             SENT   RECEIVED           NOW\n"
              "laptop (192.0.2.10)                              1.6 kB        0 B    2.4 kbit/s\n"
              "  203.0.113.1 TCP 443                            1.0 kB        0 B\n"
              "  203.0.113.2 TCP 443                             500 B        0 B\n"
              "  others                                          100 B        0 B\n");
}

TEST_F(ReportTable, PutsTheBusiestDeviceFirst)
{
    names.clear();
    add("192.0.2.10", "192.0.2.11", 22, 946);
    add("192.0.2.11", "203.0.113.1", 443,
        46); // both frames have the same link addresses, so this is 192.0.2.10 too
    const std::string report = formatReport(traffic, names, {.total = 8s}, 1);
    EXPECT_NE(report.find("AVERAGE"), std::string::npos);
    EXPECT_LT(report.find("192.0.2.10 "), report.find("192.0.2.11 "));
    EXPECT_NE(report.find("1.1 kbit/s"), std::string::npos) << report;
}

TEST_F(ReportTable, NamesDevicesWithoutAddress)
{
    const Buffer data =
        test::ethernet(0x0800, test::ipV4(17, test::udp(68, 67, {}),
                                          {.source = "0.0.0.0", .destination = "255.255.255.255"}));
    traffic.add(sniffer::decode(test::frame(data)));
    const std::string report = formatReport(traffic, {}, {}, 5);
    EXPECT_NE(report.find("\n00:00:5e:00:53:01 "), std::string::npos) << report;
    EXPECT_NE(report.find("  broadcast and multicast UDP 67 "), std::string::npos) << report;

    Traffic raw({});
    const Buffer packet = test::ipV4(17, {}, {.source = "0.0.0.0", .destination = "255.255.255.255"});
    raw.add(sniffer::decode(test::frame(packet, sniffer::LinkType::Raw)));
    EXPECT_NE(formatReport(raw, {}, {}, 5).find("\nunknown "), std::string::npos);
}

TEST_F(ReportTable, UsesNamesFromDns)
{

    const auto learn = [&](std::string_view name, std::string_view address)
    {
        const Buffer dns =
            Buffer().u16(1).u16(0x8000).u16(0).u16(1).u32(0).name(name).u16(1).u16(1).u32(60).u16(4).append(
                test::ip(address).bytes());
        const Buffer data = test::ethernet(0x0800, test::ipV4(17, test::udp(53, 40000, dns)));
        const auto packet = sniffer::decode(test::frame(data));
        traffic.learnNames(packet, sniffer::Dissector().inspect(packet).value());
    };
    learn("nas.local", "192.0.2.10");
    learn("a-very-long-name-that-does-not-fit-into-the-table.example.com", "203.0.113.1");
    add("192.0.2.10", "203.0.113.1", 443, 46);
    const std::string report = formatReport(traffic, {}, {}, 5);
    EXPECT_NE(report.find("nas.local (192.0.2.10) "), std::string::npos) << report;
    EXPECT_NE(report.find("..not-fit-into-the-table.example.com TCP 443 "), std::string::npos) << report;
}

TEST_F(ReportTable, MentionsForeignTraffic)
{
    add("203.0.113.1", "203.0.113.2", 443, 46);
    EXPECT_NE(formatReport(traffic, {}, {}, 5).find("\nBetween other addresses: 100 B\n"), std::string::npos);
}

} // namespace
