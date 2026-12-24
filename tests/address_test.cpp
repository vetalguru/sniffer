#include "sniffer/address.hpp"

#include <array>
#include <gtest/gtest.h>
#include <unordered_set>

#include "packet_builder.hpp"

using sniffer::IpAddress;
using sniffer::IpNetwork;
using sniffer::MacAddress;
using test::ip;
using test::mac;

namespace
{

TEST(MacAddress, ParsesAndPrints)
{
    EXPECT_EQ(mac("00:00:5E:00:53:af").toString(), "00:00:5e:00:53:af");
    EXPECT_EQ(mac("00-00-5e-00-53-af"), mac("00:00:5e:00:53:af"));
    EXPECT_EQ(MacAddress().toString(), "00:00:00:00:00:00");
}

TEST(MacAddress, RejectsMalformedText)
{
    for(const auto* text : {"", "00:00:5e:00:53", "00:00:5e:00:53:0g", "00:00:5e:00:53:001",
                            "00.00.5e.00.53.01", "0x:00:5e:00:53:01", "00:00:5e:00:53: 1"})
    {
        EXPECT_FALSE(MacAddress::parse(text)) << text;
    }
}

TEST(MacAddress, KnowsGroupAddresses)
{
    EXPECT_TRUE(mac("ff:ff:ff:ff:ff:ff").isBroadcast());
    EXPECT_TRUE(mac("ff:ff:ff:ff:ff:ff").isGroup());
    EXPECT_TRUE(mac("01:00:5e:00:00:fb").isGroup());
    EXPECT_FALSE(mac("01:00:5e:00:00:fb").isBroadcast());
    EXPECT_FALSE(mac("00:00:5e:00:53:01").isGroup());
}

TEST(MacAddress, FillsMissingBytesWithZeros)
{
    constexpr std::array<std::uint8_t, 2> two{0x12, 0x34};
    EXPECT_EQ(MacAddress(two).toString(), "12:34:00:00:00:00");
}

TEST(IpAddress, ParsesAndPrints)
{
    for(const auto* text : {"0.0.0.0", "192.0.2.1", "255.255.255.255", "::", "2001:db8::1", "ff02::fb"})
    {
        EXPECT_EQ(ip(text).toString(), text);
    }
    EXPECT_TRUE(ip("192.0.2.1").isV4());
    EXPECT_FALSE(ip("::1").isV4());
    EXPECT_EQ(IpAddress(), ip("0.0.0.0"));
}

TEST(IpAddress, RejectsMalformedText)
{
    for(const auto* text :
        {"", "192.0.2", "192.0.2.256", "192.0.2.1 ", "example.com", "2001:db8:::1", "1::2::3"})
    {
        EXPECT_FALSE(IpAddress::parse(text)) << text;
    }
}

TEST(IpAddress, IgnoresBytesOfWrongLength)
{
    constexpr std::array<std::uint8_t, 5> five{1, 2, 3, 4, 5};
    EXPECT_EQ(IpAddress(five), IpAddress());
}

TEST(IpAddress, KnowsMulticast)
{
    EXPECT_TRUE(ip("224.0.0.251").isMulticast());
    EXPECT_TRUE(ip("239.255.255.250").isMulticast());
    EXPECT_FALSE(ip("240.0.0.1").isMulticast());
    EXPECT_TRUE(ip("ff02::1").isMulticast());
    EXPECT_FALSE(ip("fe80::1").isMulticast());
}

TEST(IpAddress, KnowsSpecialAddresses)
{
    EXPECT_TRUE(ip("255.255.255.255").isBroadcast());
    EXPECT_FALSE(ip("255.255.255.0").isBroadcast());
    EXPECT_FALSE(ip("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff").isBroadcast());
    EXPECT_TRUE(ip("0.0.0.0").isUnspecified());
    EXPECT_TRUE(ip("::").isUnspecified());
    EXPECT_FALSE(ip("::1").isUnspecified());
}

TEST(IpAddress, KeepsFamiliesApart)
{
    // Same bytes, different family.
    EXPECT_NE(ip("0.0.0.0"), ip("::"));
    EXPECT_LT(ip("192.0.2.1"), ip("192.0.2.2"));
}

TEST(Addresses, WorkAsKeys)
{
    const std::unordered_set<IpAddress> addresses{ip("192.0.2.1"), ip("192.0.2.1"), ip("192.0.2.2"),
                                                  ip("::1")};
    EXPECT_EQ(addresses.size(), 3U);
    const std::unordered_set<MacAddress> macs{mac("00:00:5e:00:53:01"), mac("00:00:5e:00:53:01")};
    EXPECT_EQ(macs.size(), 1U);
}

TEST(IpNetwork, ParsesAndClearsHostBits)
{
    EXPECT_EQ(IpNetwork::parse("192.0.2.77/24").value().toString(), "192.0.2.0/24");
    EXPECT_EQ(IpNetwork::parse("192.0.2.77/27").value().toString(), "192.0.2.64/27");
    EXPECT_EQ(IpNetwork::parse("192.0.2.77").value().toString(), "192.0.2.77/32");
    EXPECT_EQ(IpNetwork::parse("2001:db8::1/33").value().toString(), "2001:db8::/33");
    EXPECT_EQ(IpNetwork::parse("192.0.2.77/0").value().toString(), "0.0.0.0/0");
    EXPECT_EQ(IpNetwork::parse("::1").value().prefix(), 128U);
}

TEST(IpNetwork, RejectsMalformedText)
{
    for(const auto* text :
        {"", "/24", "192.0.2.0/", "192.0.2.0/33", "2001:db8::/129", "192.0.2.0/-1", "192.0.2.0/2x"})
    {
        EXPECT_FALSE(IpNetwork::parse(text)) << text;
    }
}

TEST(IpNetwork, ContainsAddresses)
{
    const auto network = IpNetwork::parse("192.0.2.128/25").value();
    EXPECT_TRUE(network.contains(ip("192.0.2.128")));
    EXPECT_TRUE(network.contains(ip("192.0.2.255")));
    EXPECT_FALSE(network.contains(ip("192.0.2.127")));
    EXPECT_FALSE(network.contains(ip("::1")));
    const auto everything = IpNetwork::parse("0.0.0.0/0").value();
    EXPECT_TRUE(everything.contains(ip("203.0.113.1")));
    EXPECT_FALSE(everything.contains(ip("2001:db8::1")));
}

TEST(IpNetwork, LimitsPrefixToAddressLength)
{
    EXPECT_EQ(IpNetwork(ip("192.0.2.1"), 200).prefix(), 32U);
}

} // namespace
