#include "sniffer/protocols.hpp"

#include <gtest/gtest.h>
#include <string>
#include <string_view>

#include "packet_builder.hpp"

using test::Buffer;

namespace
{

Buffer text(std::string_view value)
{
    return Buffer().text(value);
}

/// Every describer must cope with a payload that ends anywhere.
template <typename Describe>
void cutAnywhere(const Buffer& whole, Describe describe)
{
    for(std::size_t size = 0; size < whole.size(); ++size)
    {
        // A copy, so that AddressSanitizer sees a read past the end.
        const std::vector<std::uint8_t> part(whole.view().begin(),
                                             whole.view().begin() + static_cast<std::ptrdiff_t>(size));
        describe(part);
    }
}

TEST(TextMessage, ParsesRequests)
{
    const Buffer data =
        text("GET /index.html HTTP/1.1\r\nhost:  \twww.example.com:8080\r\nbroken\r\n\r\nX: body\r\n");
    const auto message = sniffer::parseTextMessage(data.view());
    ASSERT_TRUE(message);
    EXPECT_EQ(message->protocol, "HTTP");
    EXPECT_EQ(message->method, "GET");
    EXPECT_EQ(message->target, "/index.html");
    EXPECT_EQ(message->status, "");
    EXPECT_EQ(message->header("Host"), "www.example.com:8080");
    EXPECT_EQ(message->header("Other"), "");
    EXPECT_EQ(message->header("X"), "") << "it is in the body";
}

TEST(TextMessage, ParsesResponses)
{
    const Buffer data = text("RTSP/1.0 401 Unauthorized\r\nEmpty:\r\n");
    const auto message = sniffer::parseTextMessage(data.view());
    ASSERT_TRUE(message);
    EXPECT_EQ(message->protocol, "RTSP");
    EXPECT_EQ(message->method, "");
    EXPECT_EQ(message->status, "401 Unauthorized");
    EXPECT_EQ(message->header("Empty"), "");
    const Buffer bare = text("HTTP/1.1\r\n");
    ASSERT_TRUE(sniffer::parseTextMessage(bare.view()));
    EXPECT_EQ(sniffer::parseTextMessage(bare.view())->status, "");
}

TEST(TextMessage, RefusesOtherText)
{
    for(const std::string_view other :
        {"", "get / HTTP/1.1\r\n", "GET / HTTP/1.1", "GET\r\n", "GET HTTP/1.1\r\n", "Get / HTTP/1.1\r\n",
         "GET / HTTP/2.0\r\n", "GET / HTTP/1.10\r\n", "USER hunter2\r\n", "[ / HTTP/1.1\r\n", "\xFF\r\n"})
    {
        EXPECT_FALSE(sniffer::parseTextMessage(text(other).view())) << other;
    }
}

TEST(TextMessage, ShortensLongLines)
{
    const Buffer data = text("GET /" + std::string(1000, 'a') + " HTTP/1.1\r\n");
    const auto message = sniffer::parseTextMessage(data.view());
    ASSERT_TRUE(message);
    EXPECT_EQ(message->target, "/" + std::string(199, 'a') + "...");
}

TEST(TextMessage, HidesSecretsInAddresses)
{
    using sniffer::cleanTarget;
    EXPECT_EQ(cleanTarget("*"), "*");
    EXPECT_EQ(cleanTarget("/login"), "/login");
    EXPECT_EQ(cleanTarget("/login?token=hunter2"), "/login?...");
    EXPECT_EQ(cleanTarget("/login#hunter2"), "/login?...");
    EXPECT_EQ(cleanTarget("/go?to=http://user:hunter2@host/"), "/go?...");
    EXPECT_EQ(cleanTarget("http://host:8080/path?key=1"), "http://host:8080/path?...");
    EXPECT_EQ(cleanTarget("http://user:hunter2@host/path"), "http://host/path");
    EXPECT_EQ(cleanTarget("http://host/@name"), "http://host/@name");
    EXPECT_EQ(cleanTarget("http://user:" + std::string(500, 'a') + "@host/"), "http://host/");
    // Passwords that should have been encoded.
    EXPECT_EQ(cleanTarget("rtsp://admin:hun@ter2@host/"), "rtsp://host/");
    EXPECT_EQ(cleanTarget("rtsp://admin:hun/ter2@host/"), "rtsp://...");
    EXPECT_EQ(cleanTarget("rtsp://admin:hun?ter2@host/"), "rtsp://...");
    EXPECT_EQ(cleanTarget("rtsp://admin:hun#ter2@host/"), "rtsp://...");
    EXPECT_EQ(cleanTarget("rtsp://admin:h@un/ter2@host/"), "rtsp://...");
}

TEST(TextMessage, ShowsOnlyTheHostOfSip)
{
    const auto target = [](std::string_view address)
    {
        const Buffer data = text("INVITE " + std::string(address) + " SIP/2.0\r\n");
        return sniffer::parseTextMessage(data.view()).value_or(sniffer::TextMessage()).target;
    };
    EXPECT_EQ(target("sip:alice:hunter2@pbx.example.com;transport=tcp"), "pbx.example.com");
    EXPECT_EQ(target("sip:" + std::string(300, 'a') + ":hunter2@pbx.example.com?subject=x"),
              "pbx.example.com");
    EXPECT_EQ(target("sip:pbx.example.com"), "pbx.example.com");
    EXPECT_EQ(target("pbx"), "pbx");
}

TEST(TextMessage, TakesNamesOutOfHosts)
{
    EXPECT_EQ(sniffer::hostName("www.example.com:80"), "www.example.com");
    EXPECT_EQ(sniffer::hostName("192.0.2.1:80"), "");
    EXPECT_EQ(sniffer::hostName("[2001:db8::1]:80"), "");
    EXPECT_EQ(sniffer::hostName(""), "");
}

/// A ClientHello with these extensions.
Buffer clientHello(const Buffer& extensions, unsigned version = 0x0303)
{
    Buffer body;
    body.u16(version).zeros(32).u8(1).u8(0).u16(2).u16(0x1301).u8(1).u8(0);
    body.u16(static_cast<unsigned>(extensions.size())).append(extensions.view());
    return Buffer().u8(1).u8(0).u16(static_cast<unsigned>(body.size())).append(body.view());
}

Buffer extension(unsigned type, const Buffer& data)
{
    return Buffer().u16(type).u16(static_cast<unsigned>(data.size())).append(data.view());
}

Buffer record(unsigned type, const Buffer& data)
{
    return Buffer().u8(type).u16(0x0301).u16(static_cast<unsigned>(data.size())).append(data.view());
}

std::string describeHello(const Buffer& message)
{
    const auto hello = sniffer::parseClientHello(message.view());
    return hello ? sniffer::describeClientHello(*hello) : "";
}

TEST(Tls, ReadsClientHello)
{
    const Buffer name = Buffer().u16(14).u8(0).u16(11).text("example.com");
    const Buffer protocols = Buffer().u16(6).u8(2).u8(0x1A).u8(0x1A).u8(2).text("h2");
    const Buffer versions = Buffer().u8(6).u16(0x3A3A).u16(0x0303).u16(0x0304);
    Buffer all = extension(0, name);
    all.append(extension(16, protocols).view()).append(extension(43, versions).view());
    EXPECT_EQ(describeHello(clientHello(all)), "ClientHello example.com, TLS 1.3, ALPN h2");
    EXPECT_EQ(describeHello(clientHello({})), "ClientHello, TLS 1.2");
    EXPECT_EQ(describeHello(clientHello({}, 0x0300)), "ClientHello, SSL 3.0");
    EXPECT_EQ(describeHello(clientHello({}, 0x0909)), "ClientHello, version 0x0909");
    EXPECT_EQ(describeHello(clientHello({}, 0)), "ClientHello");
    // Another kind of name.
    EXPECT_EQ(describeHello(clientHello(extension(0, Buffer().u16(4).u8(1).u16(1).text("x")))),
              "ClientHello, TLS 1.2");
    EXPECT_EQ(describeHello(Buffer().zeros(10)), "");
    cutAnywhere(clientHello(all),
                [](sniffer::Bytes part)
                {
                    const auto hello = sniffer::parseClientHello(part);
                    EXPECT_TRUE(!hello || !hello->complete);
                });
}

TEST(Tls, NamesRecords)
{
    const auto describe = [](const Buffer& data)
    {
        return sniffer::describeTlsRecord(data.view());
    };
    EXPECT_EQ(describe(record(20, {1})), "TLS change cipher spec");
    EXPECT_EQ(describe(record(21, {1, 0})), "TLS alert");
    EXPECT_EQ(describe(record(22, {11, 0})), "TLS handshake");
    EXPECT_EQ(describe(record(23, {0})), "TLS application data");
    EXPECT_EQ(describe(record(24, {0})), "TLS heartbeat");
    EXPECT_EQ(describe(record(23, {})), "") << "an empty record";
    EXPECT_EQ(describe(record(25, {0})), "");
    EXPECT_EQ(describe(Buffer().u8(23).u16(0x0209).u16(1).u8(0)), "");
    EXPECT_EQ(describe(Buffer().u8(23).u16(0x0305).u16(1).u8(0)), "");
    EXPECT_EQ(describe(Buffer().u8(23).u16(0x0303).u16(0xFFFF).u8(0)), "");
}

TEST(Tls, ReadsServerHello)
{
    Buffer hello;
    hello.u8(2).u8(0).u16(0).u16(0x0303).zeros(32).u8(0).u16(0x1301).u8(0);
    EXPECT_EQ(sniffer::describeTlsRecord(record(22, hello).view()), "TLS ServerHello, TLS 1.2");
    hello.u16(12).append(extension(51, {0, 29}).view()).append(extension(43, Buffer().u16(0x0304)).view());
    EXPECT_EQ(sniffer::describeTlsRecord(record(22, hello).view()), "TLS ServerHello, TLS 1.3");
    cutAnywhere(record(22, hello), sniffer::describeTlsRecord);
}

TEST(Tls, JoinsRecordsOfClientHello)
{
    const Buffer hello = clientHello({});
    Buffer split = record(22, Buffer().append(hello.first(2)));
    split.append(record(22, Buffer().append(hello.view().subspan(2))).view());
    const auto handshake = sniffer::extractClientHello(split.view());
    ASSERT_TRUE(handshake);
    EXPECT_TRUE(handshake->complete);
    EXPECT_EQ(describeHello(Buffer().append(handshake->data)), "ClientHello, TLS 1.2");
    // Something else comes between the parts.
    Buffer broken = record(22, Buffer().append(hello.first(10)));
    broken.append(record(23, {1}).view());
    EXPECT_FALSE(sniffer::extractClientHello(broken.view()));
    EXPECT_FALSE(sniffer::extractClientHello(record(22, {2, 0, 0, 0}).view()));
    EXPECT_FALSE(sniffer::extractClientHello({}));
}

/// A DHCP message with its options.
Buffer dhcp(const Buffer& options, std::string_view current = "0.0.0.0", std::string_view given = "0.0.0.0")
{
    Buffer message;
    message.u8(1).u8(1).u8(6).zeros(9).append(test::ip(current).bytes()).append(test::ip(given).bytes());
    message.zeros(8).append(test::mac(test::clientMac).bytes()).zeros(10 + 192).u32(0x63825363);
    return message.append(options.view());
}

std::string describeDhcp(const Buffer& data)
{
    return sniffer::parseDhcp(data.view()).value_or(sniffer::DhcpMessage()).text;
}

TEST(Dhcp, ReadsMessages)
{
    const std::string client = ", client 00:00:5e:00:53:01";
    Buffer options;
    options.u8(0).u8(53).u8(1).u8(3);                            // request, after padding
    options.u8(12).u8(4).text("la\np");                          // name
    options.u8(50).u8(4).append(test::ip(test::client).bytes()); // wanted address
    options.u8(255).u8(12).u8(1).text("x");                      // nothing counts after the end
    EXPECT_EQ(describeDhcp(dhcp(options)), "DHCP request, name la?p, address 192.0.2.10" + client);
    EXPECT_EQ(describeDhcp(dhcp({53, 1, 5}, "0.0.0.0", "192.0.2.7")), "DHCP ack, address 192.0.2.7" + client);
    EXPECT_EQ(describeDhcp(dhcp({53, 1, 7}, "192.0.2.8")), "DHCP release, address 192.0.2.8" + client);
    EXPECT_EQ(describeDhcp(dhcp({50, 1, 7})), "DHCP message" + client) << "the address is too short";
    EXPECT_EQ(describeDhcp(dhcp({53, 2, 1, 1})), "DHCP message" + client);
    EXPECT_EQ(describeDhcp(dhcp({53, 1, 99})), "DHCP message" + client);
    EXPECT_EQ(describeDhcp(Buffer().zeros(300)), "");
    cutAnywhere(dhcp(options), sniffer::parseDhcp);
}

TEST(Dhcp, KnowsClientsOfEthernetOnly)
{
    Buffer other = dhcp({53, 1, 1});
    other[1] = 32;
    EXPECT_EQ(describeDhcp(other), "DHCP discover");
    other[1] = 1;
    other[2] = 8;
    EXPECT_EQ(describeDhcp(other), "DHCP discover");
}

TEST(Dhcp, ReadsVersion6)
{
    const auto parse = [](const Buffer& data)
    {
        return sniffer::parseDhcpV6(data.view(), test::mac(test::clientMac)).value_or(sniffer::DhcpMessage());
    };
    const Buffer name = Buffer().u16(8).u16(2).u16(0).u16(39).u16(8).u8(0).u8(6).text("laptop");
    const auto solicit = parse(Buffer().u32(0x01000001).append(name.view()));
    EXPECT_EQ(solicit.text, "DHCPv6 solicit, name laptop");
    EXPECT_EQ(solicit.clientName, "laptop");
    EXPECT_EQ(solicit.client, test::mac(test::clientMac));
    const auto reply = parse(Buffer().u32(0x07000001).append(name.view()));
    EXPECT_EQ(reply.text, "DHCPv6 reply, name laptop");
    EXPECT_FALSE(reply.client) << "it was sent by the server";
    EXPECT_FALSE(parse(Buffer().u32(0x02000001)).client);
    EXPECT_FALSE(parse(Buffer().u32(0x0A000001)).client);
    EXPECT_EQ(parse(Buffer().u32(0x0C000001).append(name.view())).text, "DHCPv6 relayed");
    EXPECT_EQ(parse(Buffer().u32(0x01000001).u16(39).u16(0)).text, "DHCPv6 solicit") << "no flags";
    EXPECT_EQ(parse(Buffer().u32(0x01000001).u16(39).u16(2).u8(0).u8(9)).text, "DHCPv6 solicit") << "broken";
    EXPECT_EQ(parse(Buffer().u32(0x63000001)).text, "");
    EXPECT_EQ(parse(Buffer().u16(0x0100)).text, "");
}

TEST(Ntp, NamesModes)
{
    const auto describe = [](unsigned first, std::size_t size = 47)
    {
        return sniffer::describeNtp(Buffer().u8(first).append(Buffer().u8(2).zeros(size - 1).view()).view());
    };
    EXPECT_EQ(describe(0x23), "NTPv4 client");
    EXPECT_EQ(describe(0xDC), "NTPv3 server, stratum 2");
    EXPECT_EQ(describe(0x23, 46), "") << "too short";
    EXPECT_EQ(describe(0x03), "");
    EXPECT_EQ(describe(0x2B), "");
    EXPECT_EQ(describe(0x27), "");
}

TEST(Stun, NamesMethodsAndClasses)
{
    const auto describe = [](unsigned type, unsigned length = 0, std::uint32_t magic = 0x2112A442)
    {
        return sniffer::describeStun(Buffer().u16(type).u16(length).u32(magic).zeros(12).view());
    };
    EXPECT_EQ(describe(0x0001), "STUN binding request");
    EXPECT_EQ(describe(0x0011), "STUN binding indication");
    EXPECT_EQ(describe(0x0101), "STUN binding success");
    EXPECT_EQ(describe(0x0113), "STUN allocate error");
    EXPECT_EQ(describe(0x0002), "STUN method 2 request");
    EXPECT_EQ(describe(0x3EEF), "STUN method 4095 request");
    EXPECT_EQ(describe(0x4001), "");
    EXPECT_EQ(describe(0x0001, 3), "");
    EXPECT_EQ(describe(0x0001, 0, 1), "");
    EXPECT_EQ(sniffer::describeStun(Buffer().u16(1).u16(0).u32(0x2112A442).view()), "");
}

TEST(WireGuard, KnowsMessagesByTypeAndSize)
{
    const auto describe = [](unsigned type, std::size_t size)
    {
        return sniffer::describeWireGuard(Buffer().u8(type).zeros(size - 1).view());
    };
    EXPECT_EQ(describe(1, 148), "WireGuard handshake initiation");
    EXPECT_EQ(describe(2, 92), "WireGuard handshake response");
    EXPECT_EQ(describe(3, 64), "WireGuard cookie reply");
    EXPECT_EQ(describe(4, 32), "WireGuard keepalive");
    EXPECT_EQ(describe(4, 96), "WireGuard data");
    EXPECT_EQ(describe(1, 149), "");
    EXPECT_EQ(describe(2, 148), "");
    EXPECT_EQ(describe(3, 65), "");
    EXPECT_EQ(describe(4, 97), "");
    EXPECT_EQ(describe(5, 64), "");
    EXPECT_EQ(describe(4, 16), "");
    for(const std::size_t reserved : {1U, 2U, 3U})
    {
        Buffer data = Buffer().u8(4).zeros(31);
        data[reserved] = 1;
        EXPECT_EQ(sniffer::describeWireGuard(data.view()), "");
    }
}

TEST(Netbios, DecodesNames)
{
    const auto message = [](unsigned flags, std::string_view name)
    {
        Buffer data;
        data.u16(1).u16(flags).zeros(8).u8(32);
        for(std::size_t i = 0; i < 16; ++i)
        {
            const unsigned letter = i < name.size() ? static_cast<unsigned char>(name[i]) : ' ';
            data.u8('A' + (letter >> 4U)).u8('A' + (letter & 0x0FU));
        }
        return data;
    };
    const auto describe = [](const Buffer& data)
    {
        return sniffer::describeNetbiosName(data.view());
    };
    EXPECT_EQ(describe(message(0x0110, "NAS")), "NetBIOS name query NAS");
    EXPECT_EQ(describe(message(0x8500, "NAS")), "NetBIOS name query response NAS");
    EXPECT_EQ(describe(message(0x2900, "\x01\x02__")), "NetBIOS name registration ??__");
    EXPECT_EQ(describe(message(0x7800, "")), "NetBIOS name operation 15 ");
    Buffer wrong = message(0, "NAS");
    wrong[13] = 'Q';
    EXPECT_EQ(describe(wrong), "");
    wrong[13] = 'A';
    wrong[14] = '@';
    EXPECT_EQ(describe(wrong), "");
    wrong[12] = 31;
    EXPECT_EQ(describe(wrong), "");
    cutAnywhere(message(0, "NAS"), sniffer::describeNetbiosName);
}

TEST(Snmp, HidesTheCommunity)
{
    const auto message = [](unsigned version, unsigned operation)
    {
        Buffer data{0x30, 0x81, 0x40, 2, 1};
        return data.u8(version).u8(4).u8(7).text("hunter2").u8(operation).u8(0);
    };
    const auto describe = [](const Buffer& data)
    {
        return sniffer::describeSnmp(data.view());
    };
    EXPECT_EQ(describe(message(0, 0xA4)), "SNMPv1 trap");
    EXPECT_EQ(describe(message(1, 0xA2)), "SNMPv2c response");
    EXPECT_EQ(describe(message(3, 0)), "SNMPv3");
    EXPECT_EQ(describe(message(2, 0xA0)), "");
    EXPECT_EQ(describe(message(1, 0xB0)), "");
    Buffer wrong = message(1, 0xA0);
    wrong[6] = 5;
    EXPECT_EQ(describe(wrong), "") << "no string";
    wrong[4] = 2;
    EXPECT_EQ(describe(wrong), "") << "a longer version";
    wrong[3] = 3;
    EXPECT_EQ(describe(wrong), "") << "no number";
    wrong[0] = 0;
    EXPECT_EQ(describe(wrong), "") << "no sequence";
    cutAnywhere(message(1, 0xA0), sniffer::describeSnmp);
}

TEST(Syslog, HidesTheMessage)
{
    const auto describe = [](std::string_view value)
    {
        return sniffer::describeSyslog(text(value).view());
    };
    EXPECT_EQ(describe("<0>hunter2"), "syslog kern.emerg");
    EXPECT_EQ(describe("<191>1 hunter2"), "syslog local7.debug");
    for(const std::string_view other :
        {"", "<", "<1", "<>x", "<192>x", "<1111>x", "(1>x", "<1)x", "<x>", "<:>"})
    {
        EXPECT_EQ(describe(other), "") << other;
    }
}

TEST(Ssh, ShowsTheBanner)
{
    const auto describe = [](std::string_view value)
    {
        return sniffer::describeSsh(text(value).view());
    };
    EXPECT_EQ(describe("SSH-2.0-OpenSSH_9.6\r\nbinary"), "SSH banner SSH-2.0-OpenSSH_9.6");
    EXPECT_EQ(describe("SSH-2.0-x\ny"), "SSH banner SSH-2.0-x");
    EXPECT_EQ(describe("SSH-\x01"), "SSH banner SSH-?");
    EXPECT_EQ(describe("SSH-" + std::string(300, 'a')), "SSH banner SSH-" + std::string(251, 'a'));
    EXPECT_EQ(describe("SSH"), "");
    EXPECT_EQ(describe("SMTP"), "");
}

TEST(Smb, NamesCommands)
{
    const auto message = [](unsigned mark, unsigned command, unsigned flags)
    {
        return Buffer().u32(64).u8(mark).text("SMB").zeros(8).u8(command).zeros(3).u8(flags);
    };
    const auto describe = [](const Buffer& data)
    {
        return sniffer::describeSmb(data.view());
    };
    EXPECT_EQ(describe(message(0xFE, 3, 0)), "SMB2 tree connect request");
    EXPECT_EQ(describe(message(0xFE, 40, 1)), "SMB2 command 40 response");
    EXPECT_EQ(describe(message(0xFF, 0, 0)), "SMB1");
    EXPECT_EQ(describe(message(0xFC, 0, 0)), "SMB3 compressed");
    EXPECT_EQ(describe(message(0xFD, 0, 0)), "SMB3 encrypted");
    EXPECT_EQ(describe(message(0xFB, 0, 0)), "");
    EXPECT_EQ(describe(Buffer().append(message(0xFE, 3, 0).first(12))), "SMB2");
    EXPECT_EQ(describe(Buffer().zeros(20)), "");
}

TEST(Mqtt, NamesMessages)
{
    const auto describe = [](const Buffer& data, bool onPort = true)
    {
        return sniffer::describeMqtt(data.view(), onPort);
    };
    const Buffer connect = Buffer{0x10, 20}.u16(4).text("MQTT").u8(5).zeros(5).text("hunter2");
    EXPECT_EQ(describe(connect, false), "MQTT 5.0 connect");
    EXPECT_EQ(describe(Buffer{0x10, 20}.u16(6).text("MQIsdp").u8(3)), "MQTT 3.1 connect");
    EXPECT_EQ(describe(Buffer{0x10, 20}.u16(4).text("NOPE").u8(5)), "");
    EXPECT_EQ(describe({0xC0, 0}), "MQTT ping request");
    EXPECT_EQ(describe({0xC0, 0}, false), "") << "too little to know it by";
    EXPECT_EQ(describe({0x82, 1, 0}), "MQTT subscribe");
    EXPECT_EQ(describe({0x80, 1, 0}), "") << "wrong flags";
    EXPECT_EQ(describe({0xC1, 0}), "") << "wrong flags";
    EXPECT_EQ(describe({0x00, 0}), "");
    EXPECT_EQ(describe({0xC0}), "");
    const Buffer topic = Buffer().u16(4).text("home").text("hunter2");
    EXPECT_EQ(describe(Buffer{0x3D, 13}.append(topic.view())), "MQTT publish home");
    EXPECT_EQ(describe(Buffer{0x30, 0x8D, 0x80, 0x80, 0}.append(topic.view())), "MQTT publish home");
    EXPECT_EQ(describe(Buffer{0x30, 5}.append(topic.view())), "") << "the topic is longer than the message";
    EXPECT_EQ(describe({0x30, 2, 0, 0}), "") << "no topic";
}

} // namespace
