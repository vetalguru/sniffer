#include "sniffer/application.hpp"

#include <gtest/gtest.h>
#include <string>

#include "packet_builder.hpp"
#include "quic_builder.hpp"

using sniffer::Application;
using sniffer::Dissector;
using test::Buffer;

namespace
{

class Dissection : public testing::Test
{
protected:
    Application inspect(const Buffer& data)
    {
        return dissector.inspect(sniffer::decode(test::frame(data))).value_or(Application());
    }
    Application udp(unsigned source, unsigned destination, const Buffer& payload)
    {
        return inspect(test::ethernet(0x0800, test::ipV4(17, test::udp(source, destination, payload))));
    }
    /// `offset` is the place of the payload in the stream.
    Application tcp(unsigned source, unsigned destination, const Buffer& payload, std::uint32_t offset = 0)
    {
        Buffer segment = test::tcp(source, destination, 0x18, payload);
        const Buffer sequence = Buffer().u32(0xFFFFFFF0U + offset); // so that it wraps around soon
        for(std::size_t i = 0; i < 4; ++i)
        {
            segment[4 + i] = sequence.view()[i];
        }
        return inspect(test::ethernet(0x0800, test::ipV4(6, segment)));
    }

    // cppcheck-suppress unusedStructMember
    Dissector dissector;
};

/// A ClientHello for example.com. The name is at its end, after `padding` bytes in another extension.
Buffer helloMessage(unsigned padding = 0)
{
    Buffer body;
    body.u16(0x0303).zeros(32).u8(0).u16(2).u16(0x1301).u8(1).u8(0).u16(4 + padding + 20);
    body.u16(21).u16(padding).zeros(padding);
    body.u16(0).u16(16).u16(14).u8(0).u16(11).text("example.com");
    return Buffer().u8(1).u8(0).u16(static_cast<unsigned>(body.size())).append(body.view());
}

Buffer helloRecord(unsigned padding = 0)
{
    const Buffer message = helloMessage(padding);
    return Buffer().u8(22).u16(0x0301).u16(static_cast<unsigned>(message.size())).append(message.view());
}

Buffer part(const Buffer& whole, std::size_t from, std::size_t size)
{
    return Buffer().append(whole.view().subspan(from, size));
}

const std::string wholeHello = "ClientHello example.com, TLS 1.2";
const std::string firstPart = "ClientHello, continued";

TEST_F(Dissection, IgnoresPacketsWithoutPayload)
{
    EXPECT_EQ(inspect(test::ethernet(0x0806, test::arp(1))).text, "");
    EXPECT_EQ(inspect(test::ethernet(0x0800, test::ipV4(1, test::icmp(8, 0, 1, 1, {1, 2})))).text, "");
    EXPECT_EQ(tcp(1, 2, {}).text, "");
    EXPECT_EQ(tcp(1, 2, {1, 2, 3}).text, "");
    EXPECT_EQ(udp(1, 2, {1, 2, 3}).text, "");
}

TEST_F(Dissection, FindsServerNames)
{
    const Application tls = tcp(40000, 9443, helloRecord());
    EXPECT_EQ(tls.text, "TLS " + wholeHello);
    EXPECT_EQ(tls.serverName, "example.com");
    const Application http =
        tcp(40000, 8080, Buffer().text("GET /a HTTP/1.1\r\nHost: example.com:8080\r\n\r\n"));
    EXPECT_EQ(http.text, "HTTP GET example.com:8080/a");
    EXPECT_EQ(http.serverName, "example.com");
    // The proxy that gets this request is not example.com.
    const Application proxy =
        tcp(40000, 3128, Buffer().text("GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n"));
    EXPECT_EQ(proxy.text, "HTTP GET http://example.com/");
    EXPECT_EQ(proxy.serverName, "");
}

TEST_F(Dissection, JoinsSegments)
{
    const Buffer hello = helloRecord(2000);
    const auto last = static_cast<std::uint32_t>(hello.size() - 1500);
    EXPECT_EQ(tcp(40000, 443, part(hello, 0, 1000)).text, "TLS " + firstPart);
    EXPECT_EQ(tcp(40001, 443, part(hello, 1500, last), 1500).text, "") << "another connection";
    EXPECT_EQ(tcp(40000, 443, part(hello, 1500, last), 1500).text, "TLS " + firstPart) << "out of order";
    EXPECT_EQ(tcp(40000, 443, part(hello, 500, 500), 500).text, "TLS " + firstPart) << "sent again";
    const Application whole = tcp(40000, 443, part(hello, 900, 600), 900);
    EXPECT_EQ(whole.text, "TLS " + wholeHello);
    EXPECT_EQ(whole.serverName, "example.com");
    EXPECT_EQ(tcp(40000, 443, Buffer{23, 3, 3, 0, 1, 0}, 5000).text, "TLS application data");
}

TEST_F(Dissection, GivesUpOnEndlessHello)
{
    // One message in many records, as a record has its own limit.
    const Buffer message = helloMessage(60000);
    Buffer hello;
    for(std::size_t offset = 0; offset < 50000; offset += 10000)
    {
        hello.u8(22).u16(0x0301).u16(10000).append(message.view().subspan(offset, 10000));
    }
    constexpr std::size_t step = 1000;
    std::size_t joined = 0;
    for(std::size_t offset = 0; offset < 30 * step; offset += step)
    {
        const bool known =
            !tcp(40000, 443, part(hello, offset, step), static_cast<std::uint32_t>(offset)).text.empty();
        joined += known ? 1 : 0;
    }
    EXPECT_EQ(joined, Dissector::maximumHelloSize / step + 1);
}

TEST_F(Dissection, LimitsWhatItRemembers)
{
    const Buffer hello = helloRecord(2000);
    const Buffer first = part(hello, 0, 1000);
    const Buffer rest = part(hello, 1000, hello.size() - 1000);
    for(unsigned port = 40001; port <= 40001 + Dissector::maximumFlows; ++port)
    {
        tcp(port, 443, first);
    }
    EXPECT_EQ(tcp(40001, 443, rest, 1000).text, "") << "the oldest one is forgotten";
    EXPECT_EQ(tcp(40002, 443, rest, 1000).text, "TLS " + wholeHello);
    // Too many small pieces.
    for(std::uint32_t i = 0; i < Dissector::maximumPieces; ++i)
    {
        tcp(40003, 443, {0}, 1500 + i);
    }
    EXPECT_EQ(tcp(40003, 443, rest, 1000).text, "TLS " + firstPart);
    // A piece that is too far away.
    EXPECT_EQ(tcp(40004, 443, {0}, 100000).text, "TLS " + firstPart);
}

TEST_F(Dissection, JoinsQuicPackets)
{
    const Buffer hello = helloMessage(1200);
    const auto frame = [&](std::size_t from, std::size_t size)
    {
        Buffer data{6};
        data.u16(0x4000U | static_cast<unsigned>(from)).u16(0x4000U | static_cast<unsigned>(size));
        return data.append(part(hello, from, size).view());
    };
    // Browsers mix the pieces up on purpose.
    const Buffer first = Buffer(frame(400, 300)).append(frame(0, 100).view());
    const Buffer second = Buffer(frame(700, hello.size() - 700)).append(frame(100, 300).view());
    EXPECT_EQ(udp(40000, 443, test::quicInitial(first)).text, "QUIC Initial, " + firstPart);
    EXPECT_EQ(udp(40001, 443, test::quicInitial(second)).text, "QUIC Initial") << "another connection";
    const Application whole = udp(40000, 443, test::quicInitial(second));
    EXPECT_EQ(whole.text, "QUIC Initial, " + wholeHello);
    EXPECT_EQ(whole.serverName, "example.com");
    EXPECT_EQ(udp(443, 40000, test::quicInitial(Buffer().zeros(30))).text, "QUIC Initial");
}

TEST_F(Dissection, ReadsDnsOverTcp)
{
    const Buffer message = Buffer().u16(7).u16(0).u16(1).zeros(6).name("example.com").u16(1).u16(1);
    const Buffer framed = Buffer().u16(static_cast<unsigned>(message.size())).append(message.view());
    const Application dns = tcp(40000, 53, framed);
    EXPECT_EQ(dns.text, "DNS 7 A? example.com.");
    EXPECT_TRUE(dns.dns);
    EXPECT_EQ(tcp(53, 40000, {0, 1}).text, "");
    EXPECT_EQ(tcp(53, 40000, {0, 1, 2}).text, "");
}

TEST_F(Dissection, ReadsDhcpNames)
{
    const Buffer solicit = Buffer().u32(0x01000001).u16(39).u16(4).u8(0).u8(2).text("pc");
    const Application known = udp(546, 547, solicit);
    EXPECT_EQ(known.device, test::mac(test::clientMac));
    EXPECT_EQ(known.deviceName, "pc");
    EXPECT_EQ(udp(67, 68, solicit).text, "");
    EXPECT_EQ(udp(547, 546, {99}).text, "");
}

TEST_F(Dissection, DescribesSsdp)
{
    const Buffer answer = Buffer().text("HTTP/1.1 200 OK\r\nST: upnp:rootdevice\r\nSERVER: x\r\n\r\n");
    EXPECT_EQ(udp(1900, 40000, answer).text, "SSDP 200 OK upnp:rootdevice");
    EXPECT_EQ(udp(1901, 40000, answer).text, "HTTP 200 OK");
    EXPECT_EQ(udp(1900, 40000, Buffer().text("SIP/2.0 200 OK\r\n")).text, "SIP 200 OK");
}

TEST_F(Dissection, GoesByPortWhereItMust)
{
    // Both ways; the content alone could be anything.
    for(const auto& [port, payload, text] : std::initializer_list<std::tuple<unsigned, Buffer, std::string>>{
            {123, Buffer().u8(0x23).zeros(47), "NTPv4 client"},
            {161, {0x30, 0, 2, 1, 3}, "SNMPv3"},
            {162, {0x30, 0, 2, 1, 3}, "SNMPv3"},
            {514, Buffer().text("<13>x"), "syslog user.notice"},
        })
    {
        EXPECT_EQ(udp(40000, port, payload).text, text);
        EXPECT_EQ(udp(port, 40000, payload).text, text);
        EXPECT_EQ(udp(40000, 9, payload).text, "");
    }
    EXPECT_EQ(tcp(1883, 40000, {0xD0, 0}).text, "MQTT ping response");
    EXPECT_EQ(tcp(40000, 9, {0xD0, 0}).text, "");
}

} // namespace
