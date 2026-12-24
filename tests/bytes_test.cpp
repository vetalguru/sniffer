#include "sniffer/bytes.hpp"

#include <array>
#include <gtest/gtest.h>

using sniffer::Reader;

namespace
{

constexpr std::array<std::uint8_t, 7> data{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07};

TEST(Reader, ReadsNumbersInNetworkOrder)
{
    Reader reader(data);
    EXPECT_EQ(reader.u8(), 0x01);
    EXPECT_EQ(reader.u16(), 0x0203);
    EXPECT_EQ(reader.u32(), 0x04050607U);
    EXPECT_TRUE(reader.ok());
    EXPECT_EQ(reader.remaining(), 0U);
}

TEST(Reader, TakesAndSkips)
{
    Reader reader(data);
    reader.skip(2);
    EXPECT_EQ(reader.offset(), 2U);
    const auto taken = reader.take(3);
    ASSERT_EQ(taken.size(), 3U);
    EXPECT_EQ(taken[0], 0x03);
    ASSERT_EQ(reader.rest().size(), 2U);
    EXPECT_EQ(reader.rest()[0], 0x06);
}

TEST(Reader, StaysFailedAfterReadingPastTheEnd)
{
    Reader reader(data);
    reader.skip(5);
    EXPECT_EQ(reader.u32(), 0U);
    EXPECT_FALSE(reader.ok());
    EXPECT_EQ(reader.u8(), 0U) << "a later read that would fit must fail too";
    EXPECT_TRUE(reader.take(1).empty());
    EXPECT_EQ(reader.offset(), 5U);
}

TEST(Reader, HandlesHugeSizes)
{
    Reader reader(data);
    reader.skip(1);
    EXPECT_TRUE(reader.take(static_cast<std::size_t>(-1)).empty());
    EXPECT_FALSE(reader.ok());
}

} // namespace
