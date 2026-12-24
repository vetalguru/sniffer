#include "sniffer/pcap.hpp"

#include <fstream>
#include <gtest/gtest.h>
#include <sstream>
#include <string>

#include "packet_builder.hpp"
#include "sniffer/error.hpp"

using sniffer::Error;
using sniffer::Frame;
using sniffer::LinkType;
using sniffer::PcapReader;
using sniffer::PcapWriter;
using sniffer::Resolution;
using test::Buffer;

namespace
{

std::istringstream stream(const Buffer& bytes)
{
    return std::istringstream(std::string(bytes.view().begin(), bytes.view().end()));
}

/// Big endian file header.
Buffer fileHeader(std::uint32_t linkType = 1, std::uint32_t magic = 0xA1B2C3D4)
{
    return Buffer().u32(magic).u16(2).u16(4).u32(0).u32(0).u32(65535).u32(linkType);
}

std::string openingError(const Buffer& bytes)
{
    auto input = stream(bytes);
    try
    {
        const PcapReader reader(input);
        return "no error";
    }
    catch(const Error& error)
    {
        return error.what();
    }
}

std::string readingError(const Buffer& bytes)
{
    auto input = stream(bytes);
    PcapReader reader(input);
    try
    {
        while(reader.next())
        {
        }
        return "no error";
    }
    catch(const Error& error)
    {
        return error.what();
    }
}

TEST(PcapReader, ReadsBigEndianFile)
{
    auto input = stream(fileHeader(0x10000001).u32(100).u32(5).u32(3).u32(60).text("abc"));
    PcapReader reader(input);
    EXPECT_EQ(reader.linkType(), LinkType::Ethernet) << "the upper bits are flags";
    EXPECT_EQ(reader.resolution(), Resolution::Microseconds);
    const auto frame = reader.next();
    ASSERT_TRUE(frame);
    EXPECT_EQ(frame->time.time_since_epoch().count(), 100'000'005'000);
    EXPECT_EQ(frame->originalLength, 60U);
    ASSERT_EQ(frame->data.size(), 3U);
    EXPECT_EQ(frame->data[2], 'c');
    EXPECT_FALSE(reader.next());
}

TEST(PcapReader, NeverReportsLessThanItHolds)
{
    auto input = stream(fileHeader().u32(1).u32(0).u32(3).u32(0).text("abc"));
    PcapReader reader(input);
    EXPECT_EQ(reader.next()->originalLength, 3U);
}

TEST(PcapReader, ReadsEverySupportedLinkType)
{
    for(const unsigned number : {0U, 1U, 101U, 108U, 113U, 276U})
    {
        auto input = stream(fileHeader(number));
        EXPECT_EQ(static_cast<unsigned>(PcapReader(input).linkType()), number);
    }
}

TEST(PcapReader, ExplainsWhatItCannotOpen)
{
    EXPECT_EQ(openingError({}), "this is not a pcap file");
    EXPECT_EQ(openingError(Buffer().text("GIF89a, or something else")), "this is not a pcap file");
    EXPECT_NE(openingError(Buffer().u32(0x0A0D0D0A)).find("editcap"), std::string::npos);
    EXPECT_EQ(openingError(fileHeader(105)), "link type 105 is not supported");
    EXPECT_EQ(openingError(Buffer().append(fileHeader().first(23))),
              "the capture file ends inside its header");
}

TEST(PcapReader, ReportsDamage)
{
    const Buffer good = fileHeader().u32(1).u32(0).u32(1).u32(1).text("a");
    EXPECT_EQ(readingError(good), "no error");
    EXPECT_EQ(readingError(Buffer(good).u32(1)), "the capture file ends inside packet 2");
    EXPECT_EQ(readingError(Buffer(good).u32(1).u32(0).u32(9).u32(9).text("abc")),
              "the capture file ends inside packet 2");
    // The length is there but the rest of the packet header is not: nothing of that size may be allocated.
    EXPECT_EQ(readingError(Buffer(good).u32(1).u32(0).u32(0xFFFFFFFF)),
              "the capture file ends inside packet 2");
    EXPECT_EQ(readingError(Buffer(good).u32(1).u32(0).u32(262145).u32(262145)),
              "the capture file is damaged at packet 2");
}

TEST(PcapWriter, WritesWhatTheReaderReads)
{
    const Buffer data = Buffer().text("frame");
    Frame frame = test::frame(data, LinkType::Raw);
    frame.originalLength = 1500;
    frame.time = sniffer::Timestamp(std::chrono::nanoseconds(1'700'000'000'123'456'789));
    for(const Resolution resolution : {Resolution::Microseconds, Resolution::Nanoseconds})
    {
        std::stringstream file;
        PcapWriter(file, LinkType::Raw, resolution).write(frame);
        PcapReader reader(file);
        EXPECT_EQ(reader.linkType(), LinkType::Raw);
        EXPECT_EQ(reader.resolution(), resolution);
        const auto read = reader.next();
        ASSERT_TRUE(read);
        EXPECT_EQ(read->originalLength, 1500U);
        EXPECT_TRUE(std::ranges::equal(read->data, data.view()));
        EXPECT_EQ((frame.time - read->time).count(), resolution == Resolution::Nanoseconds ? 0 : 789);
        EXPECT_FALSE(reader.next());
    }
}

TEST(PcapWriter, ReportsFullDisk)
{
    std::ofstream full("/dev/full", std::ios::binary);
    if(!full)
    {
        GTEST_SKIP() << "there is no /dev/full here";
    }
    const Buffer data = Buffer().zeros(100'000);
    EXPECT_THROW(PcapWriter(full, LinkType::Ethernet, Resolution::Microseconds).write(test::frame(data)),
                 Error);
}

} // namespace
