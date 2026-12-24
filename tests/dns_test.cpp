#include "sniffer/dns.hpp"

#include <gtest/gtest.h>
#include <string>

#include "packet_builder.hpp"

using sniffer::parseDns;
using test::Buffer;

namespace
{

Buffer header(unsigned flags, unsigned questions, unsigned answers)
{
    return Buffer().u16(0x1234).u16(flags).u16(questions).u16(answers).u16(0).u16(0);
}

/// Response without questions and with one answer for example.com.
Buffer answer(unsigned type, const Buffer& data)
{
    Buffer message = header(0x8180, 0, 1);
    message.name("example.com").u16(type).u16(1).u32(300).u16(static_cast<unsigned>(data.size()));
    return message.append(data.view());
}

std::string answerText(unsigned type, const Buffer& data)
{
    const Buffer message = answer(type, data);
    const auto parsed = parseDns(message.view());
    return parsed && parsed->complete ? parsed->answers.at(0).text : "<damaged>";
}

TEST(Dns, ReadsQuery)
{
    const Buffer message = header(0x0100, 1, 0).name("www.example.com").u16(28).u16(1);
    const auto parsed = parseDns(message.view());
    ASSERT_TRUE(parsed);
    EXPECT_EQ(parsed->identifier, 0x1234);
    EXPECT_FALSE(parsed->response);
    EXPECT_TRUE(parsed->recursionDesired);
    EXPECT_TRUE(parsed->complete);
    ASSERT_EQ(parsed->questions.size(), 1U);
    EXPECT_EQ(parsed->questions[0].name, "www.example.com.");
    EXPECT_EQ(parsed->questions[0].type, sniffer::dns_type::aaaa);
}

TEST(Dns, ReadsFlags)
{
    const auto parsed = parseDns(header(0xAF83, 0, 0).view());
    ASSERT_TRUE(parsed);
    EXPECT_TRUE(parsed->response);
    EXPECT_EQ(parsed->operation, 5);
    EXPECT_TRUE(parsed->authoritative);
    EXPECT_TRUE(parsed->truncated);
    EXPECT_TRUE(parsed->recursionAvailable);
    EXPECT_EQ(parsed->responseCode, 3);
}

TEST(Dns, FollowsCompression)
{
    Buffer message = header(0x8180, 1, 2).name("www.example.com").u16(1).u16(1); // name at offset 12
    message.u16(0xC00C).u16(5).u16(1).u32(60).u16(6).u8(3).text("cdn").u16(0xC010);
    message.u8(3).text("cdn").u16(0xC010).u16(1).u16(1).u32(60).u16(4).append(test::ip("192.0.2.7").bytes());
    const auto parsed = parseDns(message.view());
    ASSERT_TRUE(parsed);
    ASSERT_TRUE(parsed->complete);
    ASSERT_EQ(parsed->answers.size(), 2U);
    EXPECT_EQ(parsed->answers[0].name, "www.example.com.");
    EXPECT_EQ(parsed->answers[0].text, "cdn.example.com.");
    EXPECT_FALSE(parsed->answers[0].address);
    EXPECT_EQ(parsed->answers[1].name, "cdn.example.com.");
    EXPECT_EQ(parsed->answers[1].address, test::ip("192.0.2.7"));
    EXPECT_EQ(parsed->answers[1].ttl, 60U);
}

TEST(Dns, FollowsChainOfPointers)
{
    Buffer message = header(0, 3, 0).name("com").u16(1).u16(1); // name at 12
    message.u8(7).text("example").u16(0xC00C).u16(1).u16(1);    // name at 21
    message.u8(3).text("www").u16(0xC015).u16(1).u16(1);
    const auto parsed = parseDns(message.view());
    ASSERT_EQ(parsed->questions.size(), 3U);
    EXPECT_EQ(parsed->questions[2].name, "www.example.com.");
}

TEST(Dns, ReadsRecordTypes)
{
    EXPECT_EQ(answerText(1, Buffer().append(test::ip("192.0.2.1").bytes())), "192.0.2.1");
    EXPECT_EQ(answerText(28, Buffer().append(test::ip("2001:db8::1").bytes())), "2001:db8::1");
    EXPECT_EQ(answerText(2, Buffer().name("ns.example.com")), "ns.example.com.");
    EXPECT_EQ(answerText(12, Buffer().name("host.example.com")), "host.example.com.");
    EXPECT_EQ(answerText(6, Buffer().name("ns.example.com").name("root.example.com").zeros(20)),
              "ns.example.com.");
    EXPECT_EQ(answerText(15, Buffer().u16(10).name("mx.example.com")), "10 mx.example.com.");
    EXPECT_EQ(answerText(65, Buffer().u16(1).name("")), "1 .");
    EXPECT_EQ(answerText(33, Buffer().u16(0).u16(0).u16(8009).name("tv.local")), "tv.local.:8009");
    EXPECT_EQ(answerText(16, Buffer().u8(3).text("a b").u8(2).text("\"\n")), "\"a b\" \"\\\"\\010\"");
    EXPECT_EQ(answerText(99, Buffer().text("anything")), "");
}

TEST(Dns, RejectsDamagedRecordData)
{
    for(const unsigned type : {1U, 28U, 2U, 15U, 33U, 16U})
    {
        EXPECT_EQ(answerText(type, Buffer().u8(50)), "<damaged>") << type;
    }
}

TEST(Dns, EscapesDangerousBytes)
{
    // A name must not be able to move the cursor or fake a dot between labels.
    const Buffer message = header(0, 1, 0).u8(5).u8(0x1B).text("[.\\").u8(0xFF).u8(0).u16(1).u16(1);
    const auto parsed = parseDns(message.view());
    ASSERT_EQ(parsed->questions.size(), 1U);
    EXPECT_EQ(parsed->questions[0].name, "\\027[\\.\\\\\\255.");
}

TEST(Dns, RejectsPointerLoops)
{
    const Buffer self = header(0, 1, 0).u16(0xC00C).u16(1).u16(1);
    const Buffer forward = header(0, 1, 0).u16(0xC010).u16(1).u16(1).name("example.com");
    // Label, then a pointer back to that label.
    const Buffer loop = header(0, 1, 0).u8(1).text("a").u16(0xC00C).u16(1).u16(1);
    for(const Buffer& message : {self, forward, loop})
    {
        const auto parsed = parseDns(message.view());
        ASSERT_TRUE(parsed);
        EXPECT_FALSE(parsed->complete);
        EXPECT_TRUE(parsed->questions.empty());
    }
}

TEST(Dns, RejectsLongNamesAndReservedLabels)
{
    Buffer longest = header(0, 1, 0);
    for(int i = 0; i < 127; ++i)
    {
        longest.u8(1).text("a");
    }
    Buffer tooLong = longest;
    longest.u8(0).u16(1).u16(1); // 255 bytes, the limit
    tooLong.u8(1).text("a").u8(0).u16(1).u16(1);
    EXPECT_TRUE(parseDns(longest.view())->complete);
    EXPECT_FALSE(parseDns(tooLong.view())->complete);
    const Buffer reserved = header(0, 1, 0).u8(0x41).zeros(80);
    EXPECT_FALSE(parseDns(reserved.view())->complete);
}

TEST(Dns, SurvivesEveryTruncation)
{
    const Buffer message = header(0x8180, 1, 1)
                               .name("example.com")
                               .u16(1)
                               .u16(1)
                               .u16(0xC00C)
                               .u16(1)
                               .u16(1)
                               .u32(60)
                               .u16(4)
                               .u32(0xC0000201);
    for(std::size_t size = 0; size < message.size(); ++size)
    {
        const auto parsed = parseDns(message.first(size));
        EXPECT_EQ(parsed.has_value(), size >= 12);
        EXPECT_FALSE(parsed && parsed->complete);
    }
    EXPECT_TRUE(parseDns(message.view())->complete);
}

TEST(Dns, NamesTypes)
{
    EXPECT_EQ(sniffer::dnsTypeName(1), "A");
    EXPECT_EQ(sniffer::dnsTypeName(65), "HTTPS");
    EXPECT_EQ(sniffer::dnsTypeName(1000), "TYPE1000");
    EXPECT_TRUE(sniffer::isDnsPort(5353));
    EXPECT_FALSE(sniffer::isDnsPort(443));
}

} // namespace
