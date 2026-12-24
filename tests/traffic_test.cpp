#include "sniffer/traffic.hpp"

#include <gtest/gtest.h>
#include <string>

#include "packet_builder.hpp"

using sniffer::Device;
using sniffer::IpNetwork;
using sniffer::Peer;
using sniffer::Traffic;
using test::Buffer;

namespace
{

/// 192.0.2.0/24 and 2001:db8::/48 are at home, the rest is outside.
Traffic homeTraffic()
{
    return Traffic({IpNetwork::parse("192.0.2.0/24").value(), IpNetwork::parse("2001:db8::/48").value()});
}

void add(Traffic& traffic, const Buffer& data, sniffer::LinkType linkType = sniffer::LinkType::Ethernet)
{
    const auto packet = sniffer::decode(test::frame(data, linkType));
    if(const auto application = sniffer::Dissector().inspect(packet))
    {
        traffic.learnNames(packet, *application);
    }
    traffic.add(packet);
}

Buffer udpFrame(std::string_view source, std::string_view destination, unsigned sourcePort,
                unsigned destinationPort, std::size_t size = 0)
{
    return test::ethernet(0x0800, test::ipV4(17, test::udp(sourcePort, destinationPort, Buffer().zeros(size)),
                                             {.source = source, .destination = destination}));
}

TEST(Peer, DiffersInEveryPart)
{
    const Peer peer{.address = test::ip(test::server), .protocol = 6, .port = 443};
    EXPECT_EQ(peer, Peer(peer));
    EXPECT_NE(peer, Peer());
    EXPECT_NE(peer, (Peer{.address = test::ip(test::client), .protocol = 6, .port = 443}));
    EXPECT_NE(peer, (Peer{.address = test::ip(test::server), .protocol = 17, .port = 443}));
    EXPECT_NE(peer, (Peer{.address = test::ip(test::server), .protocol = 6, .port = 80}));
}

TEST(Traffic, CountsBothDirectionsForOneDevice)
{
    Traffic traffic = homeTraffic();
    add(traffic, udpFrame(test::client, test::server, 40000, 443, 58));
    Buffer back = udpFrame(test::server, test::client, 443, 40000, 158);
    std::swap_ranges(&back[0], &back[6], &back[6]);
    add(traffic, back);
    ASSERT_EQ(traffic.devices().size(), 1U);
    const Device& device = traffic.devices()[0];
    EXPECT_EQ(device.mac, test::mac(test::clientMac));
    EXPECT_EQ(device.addresses, std::vector{test::ip(test::client)});
    EXPECT_EQ(device.volume.sent, 100U);
    EXPECT_EQ(device.volume.received, 200U);
    ASSERT_EQ(device.peers.size(), 1U);
    const auto& [peer, volume] = *device.peers.begin();
    EXPECT_EQ(peer, (Peer{.address = test::ip(test::server), .protocol = 17, .port = 443}));
    EXPECT_EQ(volume.total(), 300U);
    EXPECT_EQ(traffic.bytes(), 300U);
    EXPECT_EQ(traffic.unassigned(), 0U);
}

TEST(Traffic, CountsLocalTrafficForBothDevices)
{
    Traffic traffic = homeTraffic();
    add(traffic, udpFrame("192.0.2.10", "192.0.2.11", 40000, 53, 58));
    ASSERT_EQ(traffic.devices().size(), 2U);
    EXPECT_EQ(traffic.devices()[0].volume.sent, 100U);
    EXPECT_EQ(traffic.devices()[1].volume.received, 100U);
    EXPECT_EQ(traffic.devices()[1].mac, test::mac(test::serverMac));
    EXPECT_EQ(traffic.bytes(), 100U) << "one frame is one frame";
    EXPECT_EQ(traffic.find(test::ip("192.0.2.11")), &traffic.devices()[1]);
    EXPECT_EQ(traffic.find(test::ip("192.0.2.12")), nullptr);
}

TEST(Traffic, KeepsAddressesOfOneDeviceTogether)
{
    Traffic traffic = homeTraffic();
    add(traffic, udpFrame(test::client, test::server, 1, 2));
    add(traffic, test::ethernet(0x86DD, test::ipV6(6, test::tcp(40000, 443, 2))));
    add(traffic, udpFrame(test::client, test::server, 1, 2));
    ASSERT_EQ(traffic.devices().size(), 1U);
    EXPECT_EQ(traffic.devices()[0].addresses, (std::vector{test::ip(test::client), test::ip(test::client6)}));
}

TEST(Traffic, KnowsGroupsAreNoDevices)
{
    Traffic traffic = homeTraffic();
    add(traffic, udpFrame(test::client, "224.0.0.251", 5353, 5353));
    add(traffic, udpFrame("0.0.0.0", "255.255.255.255", 68, 67));
    Buffer directed = udpFrame(test::client, "192.0.2.255", 137, 137);
    std::fill_n(&directed[0], 6, std::uint8_t{0xFF});
    add(traffic, directed);
    ASSERT_EQ(traffic.devices().size(), 1U) << "a device without an address yet is the same device";
    const Device& device = traffic.devices()[0];
    EXPECT_EQ(device.addresses.size(), 1U);
    EXPECT_EQ(device.peers.size(), 3U);
    for(const auto& [peer, volume] : device.peers)
    {
        EXPECT_FALSE(peer.address);
    }
}

TEST(Traffic, LearnsDevicesFromArp)
{
    Traffic traffic = homeTraffic();
    add(traffic, test::ethernet(0x0806, test::arp(1)));
    ASSERT_EQ(traffic.devices().size(), 1U);
    EXPECT_EQ(traffic.devices()[0].addresses, std::vector{test::ip(test::client)});
    EXPECT_EQ(traffic.devices()[0].volume.total(), 0U);
    Traffic elsewhere({IpNetwork::parse("10.0.0.0/8").value()});
    add(elsewhere, test::ethernet(0x0806, test::arp(1)));
    EXPECT_TRUE(elsewhere.devices().empty());
}

TEST(Traffic, CountsTheRestApart)
{
    Traffic traffic = homeTraffic();
    add(traffic, udpFrame("203.0.113.1", "198.51.100.1", 1, 2, 58));
    add(traffic, test::ethernet(0x88CC, {}));
    EXPECT_TRUE(traffic.devices().empty());
    EXPECT_EQ(traffic.unassigned(), 100U);
    EXPECT_EQ(traffic.bytes(), 114U);
}

TEST(Traffic, WorksWithoutLinkAddresses)
{
    Traffic traffic = homeTraffic();
    add(traffic, test::ipV4(1, test::icmp(8, 0, 1, 1)), sniffer::LinkType::Raw);
    ASSERT_EQ(traffic.devices().size(), 1U);
    EXPECT_FALSE(traffic.devices()[0].mac);
    EXPECT_EQ(traffic.devices()[0].peers.begin()->first.port, 0);
}

TEST(Traffic, StartsIntervals)
{
    Traffic traffic = homeTraffic();
    add(traffic, udpFrame(test::client, test::server, 1, 2, 58));
    EXPECT_EQ(traffic.devices()[0].recent.sent, 100U);
    traffic.startInterval();
    EXPECT_EQ(traffic.devices()[0].recent.sent, 0U);
    EXPECT_EQ(traffic.devices()[0].volume.sent, 100U);
}

TEST(Traffic, LearnsNamesFromAnswersOnly)
{
    const Buffer message = Buffer()
                               .u16(1)
                               .u16(0x8000)
                               .u16(1)
                               .u16(1)
                               .u32(0)
                               .name("www.example.com")
                               .u16(1)
                               .u16(1)
                               .u16(0xC00C)
                               .u16(1)
                               .u16(1)
                               .u32(60)
                               .u16(4)
                               .append(test::ip(test::server).bytes());
    Traffic traffic = homeTraffic();
    add(traffic, test::ethernet(0x0800, test::ipV4(17, test::udp(40000, 53, message))));
    EXPECT_EQ(traffic.names().find(test::ip(test::server)), "") << "not from a DNS server";
    add(traffic, test::ethernet(0x0800, test::ipV4(17, test::udp(53, 40000, Buffer().zeros(3)))));
    add(traffic, test::ethernet(0x0800, test::ipV4(17, test::udp(53, 40000, message))));
    EXPECT_EQ(traffic.names().find(test::ip(test::server)), "www.example.com");
}

TEST(Traffic, LimitsItsTables)
{
    Traffic traffic({IpNetwork::parse("10.0.0.0/8").value()});
    const auto address = [](std::size_t number)
    {
        return "10.0." + std::to_string(number / 250) + '.' + std::to_string(number % 250 + 1);
    };
    // One device talks to too many ports.
    for(std::size_t i = 0; i < Traffic::maximumPeers + 10; ++i)
    {
        add(traffic, udpFrame("10.9.9.9", "203.0.113.1", static_cast<unsigned>(i) + 1, 65000, 58));
    }
    ASSERT_EQ(traffic.devices().size(), 1U);
    EXPECT_EQ(traffic.devices()[0].peers.size(), Traffic::maximumPeers);
    EXPECT_EQ(traffic.devices()[0].otherPeers.sent, 1000U);
    EXPECT_EQ(traffic.devices()[0].volume.sent, 100U * (Traffic::maximumPeers + 10));
    // It takes too many addresses.
    for(std::size_t i = 0; i < Traffic::maximumAddresses + 10; ++i)
    {
        add(traffic, udpFrame(address(i), "203.0.113.1", 1, 2));
    }
    EXPECT_EQ(traffic.devices()[0].addresses.size(), Traffic::maximumAddresses);
    // There are too many devices.
    for(std::size_t i = 0; i < Traffic::maximumDevices + 10; ++i)
    {
        Buffer data = udpFrame(address(i), "203.0.113.1", 1, 2, 58);
        data[10] = static_cast<std::uint8_t>(i >> 8U);
        data[11] = static_cast<std::uint8_t>(i);
        data[9] = 0x77;
        add(traffic, data);
    }
    EXPECT_EQ(traffic.devices().size(), Traffic::maximumDevices);
    EXPECT_EQ(traffic.unassigned(), 1100U);
}

} // namespace
