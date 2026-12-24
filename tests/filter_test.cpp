#include "sniffer/filter.hpp"

#include <gtest/gtest.h>
#include <string>

#include "packet_builder.hpp"
#include "sniffer/error.hpp"

using sniffer::Filter;
using sniffer::LinkType;
using test::Buffer;

namespace
{

bool matches(std::string_view filter, const Buffer& data, LinkType linkType = LinkType::Ethernet)
{
    return Filter(filter).matches(sniffer::decode(test::frame(data, linkType)));
}

std::string mistake(std::string_view filter)
{
    try
    {
        const Filter parsed(filter);
        return "no error";
    }
    catch(const sniffer::Error& error)
    {
        return error.what();
    }
}

/// 192.0.2.10:40000 > 198.51.100.20:443
const Buffer web = test::ethernet(0x0800, test::ipV4(6, test::tcp(40000, 443, sniffer::Tcp::ack)));
const Buffer dns = test::ethernet(0x0800, test::ipV4(17, test::udp(40000, 53, {})));
const Buffer web6 = test::ethernet(0x86DD, test::ipV6(17, test::udp(40000, 443, {})));
const Buffer arp = test::ethernet(0x0806, test::arp(1));
const Buffer unknown = test::ethernet(0x1234, {});

TEST(Filter, AcceptsEverythingWhenEmpty)
{
    EXPECT_TRUE(Filter().matches(sniffer::decode(test::frame(unknown))));
    EXPECT_TRUE(matches("  \t", unknown));
}

TEST(Filter, TestsProtocols)
{
    EXPECT_TRUE(matches("tcp", web));
    EXPECT_FALSE(matches("udp", web));
    EXPECT_TRUE(matches("ip", web));
    EXPECT_FALSE(matches("ip6", web));
    EXPECT_TRUE(matches("ip6", web6));
    EXPECT_FALSE(matches("ip", web6));
    EXPECT_TRUE(matches("arp", arp));
    for(const auto* filter :
        {"ip", "ip6", "tcp", "arp", "icmp", "icmp6", "igmp", "port 1", "host 192.0.2.10"})
    {
        EXPECT_FALSE(matches(filter, unknown)) << filter;
    }
}

TEST(Filter, KeepsIcmpVersionsApart)
{
    const Buffer v4 = test::ethernet(0x0800, test::ipV4(1, test::icmp(8, 0, 1, 1)));
    const Buffer v6 = test::ethernet(0x86DD, test::ipV6(58, test::icmp(128, 0, 1, 1)));
    EXPECT_TRUE(matches("icmp", v4));
    EXPECT_FALSE(matches("icmp6", v4));
    EXPECT_TRUE(matches("icmp6", v6));
    EXPECT_FALSE(matches("icmp", v6));
    const Buffer v4Six = test::ethernet(0x0800, test::ipV4(58, {}));
    EXPECT_FALSE(matches("icmp6", v4Six));
    EXPECT_TRUE(matches("igmp", test::ethernet(0x0800, test::ipV4(2, {}))));
}

TEST(Filter, TestsAddresses)
{
    EXPECT_TRUE(matches("host 192.0.2.10", web));
    EXPECT_TRUE(matches("src host 192.0.2.10", web));
    EXPECT_TRUE(matches("src 192.0.2.10", web));
    EXPECT_FALSE(matches("dst host 192.0.2.10", web));
    EXPECT_TRUE(matches("dst net 198.51.0.0/16", web));
    EXPECT_FALSE(matches("src net 198.51.0.0/16", web));
    EXPECT_TRUE(matches("dst host 192.0.2.1", arp));
    EXPECT_FALSE(matches("ip host 192.0.2.1", arp));
    EXPECT_TRUE(matches("ip6 net 2001:db8:1::/48", web6));
}

TEST(Filter, TestsPorts)
{
    EXPECT_TRUE(matches("port 443", web));
    EXPECT_TRUE(matches("tcp dst port 443", web));
    EXPECT_FALSE(matches("src port 443", web));
    EXPECT_FALSE(matches("udp port 443", web));
    EXPECT_TRUE(matches("udp port 443", web6));
    EXPECT_TRUE(matches("portrange 400-443", web));
    EXPECT_FALSE(matches("portrange 444-39999", web));
    EXPECT_FALSE(matches("port 0", arp));
}

TEST(Filter, TestsLinks)
{
    EXPECT_TRUE(matches("ether host 00:00:5e:00:53:01", web));
    EXPECT_TRUE(matches("ether src 00:00:5e:00:53:01", web));
    EXPECT_FALSE(matches("ether dst 00:00:5e:00:53:01", web));
    Buffer broadcast = arp;
    std::ranges::fill_n(&broadcast[0], 6, std::uint8_t{0xFF});
    EXPECT_TRUE(matches("broadcast", broadcast));
    EXPECT_TRUE(matches("multicast", broadcast));
    EXPECT_FALSE(matches("broadcast or multicast", arp));
    const Buffer raw = test::ipV4(17, {});
    EXPECT_FALSE(matches("broadcast or multicast or ether host 00:00:00:00:00:00", raw, LinkType::Raw));
}

TEST(Filter, TestsVlanAndSeesThroughIt)
{
    const Buffer tagged = test::ethernet(0x8100, Buffer().u16(20).append(web.view().subspan(12)));
    EXPECT_TRUE(matches("vlan", tagged));
    EXPECT_TRUE(matches("vlan 20 and tcp port 443", tagged));
    EXPECT_FALSE(matches("vlan 21", tagged));
    EXPECT_FALSE(matches("vlan", web));
}

TEST(Filter, TestsLength)
{
    EXPECT_EQ(web.size(), 54U);
    EXPECT_TRUE(matches("less 54", web));
    EXPECT_FALSE(matches("less 53", web));
    EXPECT_TRUE(matches("greater 54", web));
    EXPECT_FALSE(matches("greater 55", web));
}

TEST(Filter, JoinsConditions)
{
    EXPECT_TRUE(matches("not udp", web));
    EXPECT_FALSE(matches("!tcp", web));
    EXPECT_TRUE(matches("! ! tcp", web));
    EXPECT_FALSE(matches("tcp and udp", web));
    EXPECT_TRUE(matches("udp or tcp", web));
    EXPECT_TRUE(matches("udp || tcp && port 443", web));
    EXPECT_TRUE(matches("(udp or tcp)and(port 443)", web));
    // From left to right: (arp or tcp) and udp.
    EXPECT_FALSE(matches("arp or tcp and udp", arp));
    EXPECT_TRUE(matches("arp or (tcp and udp)", arp));
}

TEST(Filter, RepeatsWordsBeforeLoneValues)
{
    EXPECT_TRUE(matches("port 53 or 443", web));
    EXPECT_TRUE(matches("dst port 53 or 443", web));
    EXPECT_FALSE(matches("src port 53 or 443", web));
    EXPECT_TRUE(matches("host 192.0.2.99 or 192.0.2.10", dns));
}

TEST(Filter, ExplainsMistakes)
{
    EXPECT_EQ(mistake("foo"), "filter: \"foo\" is not known");
    EXPECT_EQ(mistake("tcp and"), "filter: a condition is missing at the end");
    EXPECT_EQ(mistake("host"), "filter: an address is missing at the end");
    EXPECT_EQ(mistake("host example.com"), "filter: \"example.com\" is not an address");
    EXPECT_EQ(mistake("net 192.0.2.0/33"), "filter: \"192.0.2.0/33\" is not a network");
    EXPECT_EQ(mistake("port 65536"), "filter: \"65536\" is not a port");
    EXPECT_EQ(mistake("port 80 or http"), "filter: \"http\" is not a port");
    EXPECT_EQ(mistake("portrange 9-1"), "filter: \"9-1\" is not a port range");
    EXPECT_EQ(mistake("portrange 9-"), "filter: \"9-\" is not a port range");
    EXPECT_EQ(mistake("ether host 192.0.2.1"), "filter: \"192.0.2.1\" is not an address");
    EXPECT_EQ(mistake("ether"), "filter: \"ether\" needs \"host\", \"src\" or \"dst\"");
    EXPECT_EQ(mistake("less x"), "filter: \"x\" is not a length");
    EXPECT_EQ(mistake("greater"), "filter: a length is missing at the end");
    EXPECT_EQ(mistake("tcp 80"), "filter: \"80\" is out of place");
    EXPECT_EQ(mistake("(tcp"), "filter: \")\" is missing");
    EXPECT_EQ(mistake("tcp)"), "filter: \")\" is out of place");
    EXPECT_EQ(mistake(std::string(1000, '(')), "filter: it is nested too deeply");
    for(const auto* filter :
        {"arp port 53", "tcp host 192.0.2.1", "ether port 1", "icmp src 192.0.2.1", "ether net 192.0.2.0/24"})
    {
        EXPECT_EQ(mistake(filter), "filter: this protocol does not have such a property") << filter;
    }
}

} // namespace
