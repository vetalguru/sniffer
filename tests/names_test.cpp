#include "sniffer/names.hpp"

#include <gtest/gtest.h>
#include <sstream>
#include <string>

#include "packet_builder.hpp"
#include "sniffer/text.hpp"

using sniffer::AddressNames;
using sniffer::DnsMessage;
using sniffer::DnsRecord;

namespace
{

DnsRecord addressRecord(const std::string& name, const sniffer::IpAddress& address)
{
    return {.name = name, .type = 1, .ttl = 60, .address = address, .text = address.toString()};
}

DnsMessage answer(const std::string& question, const sniffer::IpAddress& address)
{
    DnsMessage message;
    message.response = true;
    message.questions.push_back({.name = question, .type = 1});
    message.answers.push_back({.name = question, .type = 5, .ttl = 60, .text = "cdn.example.net."});
    message.answers.push_back(addressRecord("cdn.example.net.", address));
    return message;
}

TEST(AddressNames, RemembersTheNameThatWasAskedFor)
{
    AddressNames names;
    names.learn(answer("www.example.com.", test::ip("192.0.2.1")));
    EXPECT_EQ(names.find(test::ip("192.0.2.1")), "www.example.com");
    EXPECT_EQ(names.find(test::ip("192.0.2.2")), "");
    names.learn(answer("shop.example.com.", test::ip("192.0.2.1")));
    EXPECT_EQ(names.find(test::ip("192.0.2.1")), "shop.example.com") << "the last name counts";
}

TEST(AddressNames, TakesMulticastAnswersByRecord)
{
    DnsMessage message;
    message.response = true;
    message.answers.push_back(addressRecord("tv.local.", test::ip("192.0.2.5")));
    AddressNames names;
    names.learn(message);
    EXPECT_EQ(names.find(test::ip("192.0.2.5")), "tv.local");
}

TEST(AddressNames, IgnoresQueriesAndRoot)
{
    DnsMessage query = answer("www.example.com.", test::ip("192.0.2.1"));
    query.response = false;
    AddressNames names;
    names.learn(query);
    names.learn(answer(".", test::ip("192.0.2.1")));
    EXPECT_EQ(names.find(test::ip("192.0.2.1")), "");
}

TEST(AddressNames, ForgetsTheOldest)
{
    AddressNames names;
    const auto address = [](std::size_t number)
    {
        return sniffer::IpAddress(
            test::Buffer().u32(0x0A000000U + static_cast<std::uint32_t>(number)).view());
    };
    for(std::size_t i = 0; i <= AddressNames::maximumCount; ++i)
    {
        names.learn(answer("www.example.com.", address(i)));
    }
    EXPECT_EQ(names.find(address(0)), "");
    EXPECT_EQ(names.find(address(1)), "www.example.com");
    EXPECT_EQ(names.find(address(AddressNames::maximumCount)), "www.example.com");
}

TEST(Leases, AreReadFromDnsmasq)
{
    std::istringstream file("1700003600 00:00:5e:00:53:01 192.0.2.10 laptop 01:00:00:5e:00:53:01\n"
                            "1700003600 00:00:5e:00:53:02 192.0.2.11 * *\n"
                            "duid 00:01:00:01:2c\n"
                            "\n"
                            "1700003600 00:00:5e:00:53:03 192.0.2.12 bad\x1B[2Jname *\n"
                            "1700003600 00:00:5e:00:53:04 192.0.2.13");
    const auto names = sniffer::readLeases(file);
    EXPECT_EQ(names.size(), 2U);
    EXPECT_EQ(names.at(test::mac("00:00:5e:00:53:01")), "laptop");
    EXPECT_EQ(names.at(test::mac("00:00:5e:00:53:03")), "bad?[2Jname");
}

TEST(Text, IsMadePrintable)
{
    EXPECT_EQ(sniffer::makePrintable("a b~\x7F\x1B\n\xFF"), "a b~????");
}

} // namespace
