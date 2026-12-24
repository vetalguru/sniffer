#include <gtest/gtest.h>

#include "packet_builder.hpp"
#include "sniffer/packet.hpp"

using sniffer::decode;
using sniffer::LinkType;
using sniffer::Packet;
using sniffer::Problem;
using sniffer::Tcp;
using test::Buffer;
using test::ethernet;
using test::frame;
using test::icmp;
using test::ip;
using test::ipV4;
using test::ipV6;
using test::mac;
using test::tcp;
using test::udp;

namespace
{

constexpr unsigned ipV4Type = 0x0800;
constexpr unsigned ipV6Type = 0x86DD;
constexpr unsigned arpType = 0x0806;

const Buffer hello = Buffer().text("hello");

void expectProblem(const Packet& packet, Problem problem, std::string_view layer)
{
    EXPECT_EQ(packet.problem, problem);
    EXPECT_EQ(packet.problemLayer, layer);
}

TEST(DecodeEthernet, ReadsAddressesAndType)
{
    const Buffer data = ethernet(0x88CC, hello);
    const Packet packet = decode(frame(data));
    EXPECT_EQ(packet.link.source, mac(test::clientMac));
    EXPECT_EQ(packet.link.destination, mac(test::serverMac));
    EXPECT_EQ(packet.link.type, 0x88CC);
    EXPECT_FALSE(packet.link.vlan);
    EXPECT_EQ(packet.payload.size(), 5U);
    EXPECT_EQ(packet.ip(), nullptr);
    EXPECT_EQ(packet.arp(), nullptr);
    expectProblem(packet, Problem::None, "");
}

TEST(DecodeEthernet, ReportsTruncation)
{
    const Buffer data = ethernet(ipV4Type, {});
    for(std::size_t size = 0; size < 14; ++size)
    {
        auto cut = frame(data);
        cut.data = data.first(size);
        const Packet packet = decode(cut);
        expectProblem(packet, Problem::Truncated, "ether");
        EXPECT_FALSE(packet.link.source);
    }
}

TEST(DecodeEthernet, ReadsVlanTags)
{
    Buffer inner;
    inner.u16(0xA005).u16(0x8100).u16(7).u16(ipV4Type).append(ipV4(17, udp(1, 2, hello)).view());
    const Buffer data = ethernet(0x88A8, inner);
    const Packet packet = decode(frame(data));
    EXPECT_EQ(packet.link.vlan, 5) << "the outer tag, without its priority bits";
    EXPECT_EQ(packet.link.type, ipV4Type);
    EXPECT_NE(packet.udp(), nullptr);

    const Buffer cut = ethernet(0x8100, Buffer().u16(5).u8(8));
    expectProblem(decode(frame(cut)), Problem::Truncated, "vlan");
}

TEST(DecodeArp, ReadsRequest)
{
    const Buffer data = ethernet(arpType, test::arp(1));
    const Packet packet = decode(frame(data));
    ASSERT_NE(packet.arp(), nullptr);
    EXPECT_EQ(packet.arp()->operation, sniffer::Arp::request);
    EXPECT_EQ(packet.arp()->senderMac, mac(test::clientMac));
    EXPECT_EQ(packet.arp()->senderIp, ip(test::client));
    EXPECT_EQ(packet.arp()->targetMac, sniffer::MacAddress());
    EXPECT_EQ(packet.arp()->targetIp, ip("192.0.2.1"));
}

TEST(DecodeArp, RejectsDamagedMessages)
{
    const Buffer cut = ethernet(arpType, Buffer().zeros(27));
    expectProblem(decode(frame(cut)), Problem::Truncated, "arp");
    // Hardware type, protocol type, hardware size, protocol size.
    for(const std::size_t position : {14U, 16U, 18U, 19U})
    {
        Buffer data = ethernet(arpType, test::arp(1));
        data[position] = 0x77;
        expectProblem(decode(frame(data)), Problem::Malformed, "arp");
    }
}

TEST(DecodeIpV4, ReadsHeaderAndUdp)
{
    const Buffer data = ethernet(ipV4Type, ipV4(17, udp(40000, 53, hello)));
    const Packet packet = decode(frame(data));
    ASSERT_NE(packet.ip(), nullptr);
    EXPECT_EQ(packet.ip()->source, ip(test::client));
    EXPECT_EQ(packet.ip()->destination, ip(test::server));
    EXPECT_EQ(packet.ip()->hopLimit, 64);
    EXPECT_EQ(packet.ip()->payloadLength, 13U);
    EXPECT_TRUE(packet.ip()->checksumOk);
    EXPECT_FALSE(packet.ip()->isFragment());
    ASSERT_NE(packet.udp(), nullptr);
    EXPECT_EQ(packet.udp()->sourcePort, 40000);
    EXPECT_EQ(packet.udp()->destinationPort, 53);
    EXPECT_EQ(packet.udp()->payloadLength, 5U);
    EXPECT_EQ(packet.payload.size(), 5U);
}

TEST(DecodeIpV4, DropsEthernetPadding)
{
    Buffer data = ethernet(ipV4Type, ipV4(17, udp(1, 2, hello)));
    data.zeros(13);
    EXPECT_EQ(decode(frame(data)).payload.size(), 5U);
}

TEST(DecodeIpV4, SkipsOptions)
{
    const Buffer data = ethernet(ipV4Type, ipV4(17, udp(1, 2, hello), {.options = {1, 1, 1, 0}}));
    const Packet packet = decode(frame(data));
    ASSERT_NE(packet.udp(), nullptr);
    EXPECT_EQ(packet.udp()->destinationPort, 2);
    EXPECT_TRUE(packet.ip()->checksumOk);
}

TEST(DecodeIpV4, NoticesBadChecksum)
{
    Buffer data = ethernet(ipV4Type, ipV4(17, udp(1, 2, hello)));
    data[14 + 8] = 63; // the time to live
    const Packet packet = decode(frame(data));
    EXPECT_FALSE(packet.ip()->checksumOk);
    EXPECT_NE(packet.udp(), nullptr);
}

TEST(DecodeIpV4, ReadsFragments)
{
    const Buffer first = ethernet(ipV4Type, ipV4(17, udp(1, 2, Buffer().zeros(16)), {.fragment = 0x2000}));
    const Packet firstPacket = decode(frame(first));
    EXPECT_TRUE(firstPacket.ip()->moreFragments);
    EXPECT_TRUE(firstPacket.ip()->isFragment());
    EXPECT_NE(firstPacket.udp(), nullptr);

    const Buffer last = ethernet(ipV4Type, ipV4(17, hello, {.fragment = 3}));
    const Packet lastPacket = decode(frame(last));
    EXPECT_EQ(lastPacket.ip()->fragmentOffset, 24U);
    EXPECT_TRUE(lastPacket.ip()->isFragment());
    EXPECT_EQ(lastPacket.udp(), nullptr) << "there is no UDP header in a later fragment";
    EXPECT_EQ(lastPacket.payload.size(), 5U);
}

TEST(DecodeIpV4, AcceptsLengthLargerThanFirstFragment)
{
    Buffer datagram = udp(1, 2, Buffer().zeros(16));
    datagram[5] = 200; // the whole datagram is longer than this fragment
    const Buffer data = ethernet(ipV4Type, ipV4(17, datagram, {.fragment = 0x2000}));
    const Packet packet = decode(frame(data));
    ASSERT_NE(packet.udp(), nullptr);
    EXPECT_EQ(packet.udp()->payloadLength, 192U);
    EXPECT_EQ(packet.payload.size(), 16U);
}

TEST(DecodeIpV4, TakesZeroLengthFromFrame)
{
    Buffer data = ethernet(ipV4Type, ipV4(6, tcp(1, 2, Tcp::ack, hello)));
    data[14 + 2] = 0;
    data[14 + 3] = 0;
    const Packet packet = decode(frame(data));
    ASSERT_NE(packet.tcp(), nullptr);
    EXPECT_EQ(packet.tcp()->payloadLength, 5U);
}

TEST(DecodeIpV4, RejectsDamagedHeaders)
{
    const Buffer cut = ethernet(ipV4Type, Buffer().u8(0x45).zeros(18));
    expectProblem(decode(frame(cut)), Problem::Truncated, "ip");

    Buffer version = ethernet(ipV4Type, ipV4(17, udp(1, 2, hello)));
    version[14] = 0x65;
    expectProblem(decode(frame(version)), Problem::Malformed, "ip");

    Buffer header = ethernet(ipV4Type, ipV4(17, udp(1, 2, hello)));
    header[14] = 0x44;
    expectProblem(decode(frame(header)), Problem::Malformed, "ip");

    Buffer total = ethernet(ipV4Type, ipV4(17, udp(1, 2, hello)));
    total[14 + 3] = 19;
    expectProblem(decode(frame(total)), Problem::Malformed, "ip");
}

TEST(DecodeIpV4, KeepsAddressesWhenOptionsAreCut)
{
    const Buffer data = ethernet(ipV4Type, ipV4(17, udp(1, 2, hello), {.options = {1, 1, 1, 0}}));
    auto cut = frame(data);
    cut.data = data.first(14 + 22);
    const Packet packet = decode(cut);
    expectProblem(packet, Problem::Truncated, "ip");
    ASSERT_NE(packet.ip(), nullptr);
    EXPECT_EQ(packet.ip()->source, ip(test::client));
    EXPECT_TRUE(packet.ip()->checksumOk) << "an incomplete header cannot be judged";
    EXPECT_TRUE(packet.payload.empty());
}

TEST(DecodeTcp, ReadsHeader)
{
    const Buffer data =
        ethernet(ipV4Type, ipV4(6, tcp(50000, 443, Tcp::psh | Tcp::ack, hello, {2, 4, 5, 0xB4, 1, 1, 4, 2})));
    const Packet packet = decode(frame(data));
    ASSERT_NE(packet.tcp(), nullptr);
    EXPECT_EQ(packet.tcp()->sourcePort, 50000);
    EXPECT_EQ(packet.tcp()->destinationPort, 443);
    EXPECT_EQ(packet.tcp()->sequence, 1000U);
    EXPECT_EQ(packet.tcp()->acknowledgment, 2000U);
    EXPECT_EQ(packet.tcp()->flags, Tcp::psh | Tcp::ack);
    EXPECT_EQ(packet.tcp()->window, 64240);
    EXPECT_EQ(packet.tcp()->payloadLength, 5U);
    EXPECT_EQ(packet.payload.size(), 5U);
}

TEST(DecodeTcp, ReportsLengthOnTheWireWhenCut)
{
    const Buffer data = ethernet(ipV4Type, ipV4(6, tcp(1, 2, Tcp::ack, Buffer().zeros(1000), {1, 1, 1, 0})));
    auto cut = frame(data);
    cut.data = data.first(14 + 20 + 22); // in the middle of the TCP options
    const Packet packet = decode(cut);
    ASSERT_NE(packet.tcp(), nullptr);
    EXPECT_EQ(packet.tcp()->payloadLength, 1000U);
    EXPECT_TRUE(packet.payload.empty());
}

TEST(DecodeTcp, RejectsDamagedHeaders)
{
    const Buffer cut = ethernet(ipV4Type, ipV4(6, Buffer().zeros(19)));
    expectProblem(decode(frame(cut)), Problem::Truncated, "tcp");

    Buffer shortHeader = tcp(1, 2, 0);
    shortHeader[12] = 0x40;
    const Buffer shortFrame = ethernet(ipV4Type, ipV4(6, shortHeader));
    expectProblem(decode(frame(shortFrame)), Problem::Malformed, "tcp");

    Buffer longHeader = tcp(1, 2, 0);
    longHeader[12] = 0x60;
    const Buffer longFrame = ethernet(ipV4Type, ipV4(6, longHeader));
    const Packet packet = decode(frame(longFrame));
    expectProblem(packet, Problem::Malformed, "tcp");
    EXPECT_NE(packet.ip(), nullptr) << "layers below the damaged one are kept";
    EXPECT_EQ(packet.tcp(), nullptr);
}

TEST(DecodeUdp, RejectsDamagedHeaders)
{
    const Buffer cut = ethernet(ipV4Type, ipV4(17, Buffer().zeros(7)));
    expectProblem(decode(frame(cut)), Problem::Truncated, "udp");
    for(const std::uint8_t length : {std::uint8_t{7}, std::uint8_t{14}})
    {
        Buffer datagram = udp(1, 2, hello);
        datagram[5] = length;
        const Buffer data = ethernet(ipV4Type, ipV4(17, datagram));
        expectProblem(decode(frame(data)), Problem::Malformed, "udp");
    }
}

TEST(DecodeUdp, TakesZeroLengthFromIp)
{
    Buffer datagram = udp(1, 2, hello);
    datagram[5] = 0;
    const Buffer data = ethernet(ipV6Type, ipV6(17, datagram));
    EXPECT_EQ(decode(frame(data)).udp()->payloadLength, 5U);
}

TEST(DecodeIcmp, ReadsEcho)
{
    const Buffer data = ethernet(ipV4Type, ipV4(1, icmp(8, 0, 77, 3, hello)));
    const Packet packet = decode(frame(data));
    ASSERT_NE(packet.icmp(), nullptr);
    EXPECT_EQ(packet.icmp()->type, 8);
    EXPECT_EQ(packet.icmp()->identifier, 77);
    EXPECT_EQ(packet.icmp()->sequence, 3);
    EXPECT_FALSE(packet.icmp()->target);
    const Buffer cut = ethernet(ipV4Type, ipV4(1, Buffer().zeros(7)));
    expectProblem(decode(frame(cut)), Problem::Truncated, "icmp");
}

TEST(DecodeIcmp, ReadsNeighborMessages)
{
    for(const unsigned type : {135U, 136U})
    {
        const Buffer data =
            ethernet(ipV6Type, ipV6(58, icmp(type, 0, 0, 0, Buffer().append(ip("2001:db8::99").bytes()))));
        EXPECT_EQ(decode(frame(data)).icmp()->target, ip("2001:db8::99"));
        const Buffer cut = ethernet(ipV6Type, ipV6(58, icmp(type, 0, 0, 0, Buffer().zeros(15))));
        expectProblem(decode(frame(cut)), Problem::Truncated, "icmp");
    }
    const Buffer echo = ethernet(ipV6Type, ipV6(58, icmp(128, 0, 1, 2)));
    EXPECT_FALSE(decode(frame(echo)).icmp()->target);
}

TEST(DecodeIcmp, KeepsVersionsApart)
{
    // ICMP belongs to IPv4 and ICMPv6 to IPv6; the other way round it is an unknown protocol.
    const Buffer v4 = ethernet(ipV4Type, ipV4(58, icmp(128, 0, 1, 2)));
    EXPECT_EQ(decode(frame(v4)).icmp(), nullptr);
    const Buffer v6 = ethernet(ipV6Type, ipV6(1, icmp(8, 0, 1, 2)));
    EXPECT_EQ(decode(frame(v6)).icmp(), nullptr);
}

TEST(DecodeIpV6, ReadsHeader)
{
    const Buffer data = ethernet(ipV6Type, ipV6(6, tcp(1, 443, Tcp::syn)));
    const Packet packet = decode(frame(data));
    ASSERT_NE(packet.ip(), nullptr);
    EXPECT_EQ(packet.ip()->source, ip(test::client6));
    EXPECT_EQ(packet.ip()->destination, ip(test::server6));
    EXPECT_EQ(packet.ip()->payloadLength, 20U);
    ASSERT_NE(packet.tcp(), nullptr);
    EXPECT_EQ(packet.tcp()->flags, Tcp::syn);
}

TEST(DecodeIpV6, WalksExtensionHeaders)
{
    Buffer payload;
    payload.u8(43).u8(0).zeros(6);            // hop-by-hop options
    payload.u8(60).u8(1).zeros(14);           // routing header, 16 bytes
    payload.u8(51).u8(0).zeros(6);            // destination options
    payload.u8(44).u8(4).zeros(22);           // authentication header, (4 + 2) * 4 bytes
    payload.u8(17).u8(0).u16(0x0001).u32(99); // first fragment
    payload.append(udp(1, 2, hello).view());
    const Buffer data = ethernet(ipV6Type, ipV6(0, payload));
    const Packet packet = decode(frame(data));
    ASSERT_NE(packet.udp(), nullptr);
    EXPECT_EQ(packet.ip()->protocol, 17);
    EXPECT_EQ(packet.ip()->payloadLength, 13U);
    EXPECT_TRUE(packet.ip()->moreFragments);
    EXPECT_EQ(packet.udp()->payloadLength, 5U);
}

TEST(DecodeIpV6, StopsAtLaterFragment)
{
    // The next header field names an extension header, but its bytes are in the first fragment.
    const Buffer data =
        ethernet(ipV6Type, ipV6(44, Buffer().u8(60).u8(0).u16(8U * 10).u32(1).append(hello.view())));
    const Packet packet = decode(frame(data));
    EXPECT_EQ(packet.ip()->fragmentOffset, 80U);
    EXPECT_EQ(packet.ip()->protocol, 60);
    EXPECT_EQ(packet.payload.size(), 5U);
    expectProblem(packet, Problem::None, "");
}

TEST(DecodeIpV6, TakesZeroLengthFromFrame)
{
    Buffer data = ethernet(ipV6Type, ipV6(6, tcp(1, 2, Tcp::ack, hello)));
    data[14 + 5] = 0;
    EXPECT_EQ(decode(frame(data)).tcp()->payloadLength, 5U);

    Buffer empty = ethernet(ipV6Type, ipV6(59, {}));
    empty.zeros(6); // padding
    EXPECT_EQ(decode(frame(empty)).ip()->payloadLength, 0U);
}

TEST(DecodeIpV6, RejectsDamagedHeaders)
{
    const Buffer cut = ethernet(ipV6Type, Buffer().u8(0x60).zeros(38));
    expectProblem(decode(frame(cut)), Problem::Truncated, "ip6");

    Buffer version = ethernet(ipV6Type, ipV6(17, udp(1, 2, hello)));
    version[14] = 0x40;
    expectProblem(decode(frame(version)), Problem::Malformed, "ip6");

    const Buffer extension = ethernet(ipV6Type, ipV6(0, Buffer().u8(17).u8(9).zeros(6)));
    const Packet packet = decode(frame(extension));
    expectProblem(packet, Problem::Truncated, "ip6");
    EXPECT_NE(packet.ip(), nullptr);
}

TEST(DecodeCooked, ReadsBothVersions)
{
    const Buffer packet = ipV4(17, udp(1, 2, hello));
    Buffer first;
    first.u16(0)
        .u16(1)
        .u16(6)
        .append(mac(test::clientMac).bytes())
        .u16(0)
        .u16(ipV4Type)
        .append(packet.view());
    Buffer second;
    second.u16(ipV4Type).u16(0).u32(3).u16(1).u8(0).u8(6).append(mac(test::clientMac).bytes()).u16(0);
    second.append(packet.view());
    for(const Packet& decoded :
        {decode(frame(first, LinkType::LinuxSll)), decode(frame(second, LinkType::LinuxSll2))})
    {
        EXPECT_EQ(decoded.link.source, mac(test::clientMac));
        EXPECT_FALSE(decoded.link.destination);
        EXPECT_NE(decoded.udp(), nullptr);
    }
}

TEST(DecodeCooked, HandlesMissingAddressAndDamage)
{
    const Buffer noAddress = Buffer().u16(0).u16(65534).u16(0).zeros(8).u16(0x8100).u16(9);
    const Packet vlan = decode(frame(noAddress, LinkType::LinuxSll));
    EXPECT_FALSE(vlan.link.source);
    expectProblem(vlan, Problem::Truncated, "vlan");
    for(const LinkType type : {LinkType::LinuxSll, LinkType::LinuxSll2})
    {
        const Buffer cut = Buffer().zeros(15);
        expectProblem(decode(frame(cut, type)), Problem::Truncated, "cooked");
    }
}

TEST(DecodeRaw, TellsVersionsApart)
{
    const Buffer v4 = ipV4(17, udp(1, 2, hello));
    const Buffer v6 = ipV6(17, udp(1, 2, hello));
    EXPECT_NE(decode(frame(v4, LinkType::Raw)).udp(), nullptr);
    EXPECT_NE(decode(frame(v6, LinkType::Raw)).udp(), nullptr);
    const Buffer loopback = Buffer({2, 0, 0, 0}).append(v4.view());
    EXPECT_NE(decode(frame(loopback, LinkType::Null)).udp(), nullptr);
    EXPECT_NE(decode(frame(loopback, LinkType::Loop)).udp(), nullptr);
    EXPECT_EQ(decode(frame(loopback, LinkType::Null)).link.type, ipV4Type);
}

TEST(DecodeRaw, RejectsDamagedPackets)
{
    const Buffer four = Buffer().zeros(4);
    const Buffer three = Buffer().zeros(3);
    const Buffer unknown = Buffer().u8(0x50).zeros(30);
    expectProblem(decode(frame({}, LinkType::Raw)), Problem::Truncated, "raw");
    expectProblem(decode(frame(four, LinkType::Null)), Problem::Truncated, "raw");
    expectProblem(decode(frame(three, LinkType::Null)), Problem::Truncated, "raw");
    expectProblem(decode(frame(unknown, LinkType::Raw)), Problem::Malformed, "raw");
}

TEST(Decode, SurvivesEveryTruncation)
{
    const Buffer data =
        ethernet(ipV4Type, ipV4(6, tcp(1, 2, Tcp::ack, hello, {1, 1, 1, 0}), {.options = {1, 1, 1, 0}}));
    for(std::size_t size = 0; size <= data.size(); ++size)
    {
        auto cut = frame(data);
        cut.data = data.first(size);
        const Packet packet = decode(cut);
        EXPECT_LE(packet.payload.size(), size);
        EXPECT_EQ(packet.tcp() != nullptr, size >= 14 + 24 + 20) << size;
    }
}

} // namespace
