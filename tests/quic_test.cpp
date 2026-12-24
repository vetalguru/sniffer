#include <gtest/gtest.h>
#include <string>
#include <string_view>

#include "quic_builder.hpp"
#include "sniffer/address.hpp"
#include "sniffer/protocols.hpp"

using sniffer::Bytes;
using sniffer::QuicPacket;
using test::Buffer;

namespace
{

std::string hex(Bytes data)
{
    std::string text;
    for(const std::uint8_t byte : data)
    {
        constexpr std::string_view digits = "0123456789abcdef";
        text += digits[byte >> 4U];
        text += digits[byte & 0x0FU];
    }
    return text;
}

/// The offsets and bytes of the pieces, such as "0:abc 3:de ".
std::string pieces(const Buffer& data)
{
    std::string text;
    for(const auto& piece : sniffer::parseQuic(data.view()).value_or(QuicPacket()).crypto)
    {
        text += std::to_string(piece.offset) + ':' + std::string(piece.data.begin(), piece.data.end()) + ' ';
    }
    return text;
}

std::string describe(const Buffer& data)
{
    const auto packet = sniffer::parseQuic(data.view());
    return packet ? sniffer::describeQuic(*packet) : "";
}

TEST(QuicKeys, HashesAsInFips180)
{
    const auto hash = [](std::string_view text)
    {
        return hex(sniffer::sha256(Buffer().text(text).view()));
    };
    EXPECT_EQ(hash(""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    EXPECT_EQ(hash("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    EXPECT_EQ(hash("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
              "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
}

TEST(QuicKeys, EncryptsAsInFips197)
{
    std::array<std::uint8_t, 16> key{};
    std::array<std::uint8_t, 16> block{};
    for(std::size_t i = 0; i < key.size(); ++i)
    {
        key.at(i) = static_cast<std::uint8_t>(i);
        block.at(i) = static_cast<std::uint8_t>(i * 0x11);
    }
    EXPECT_EQ(hex(sniffer::encryptAes128(key, block)), "69c4e0d86a7b0430d8cdb78070b4c55a");
}

TEST(QuicKeys, DerivesTheKeysOfTheStandards)
{
    const Buffer connectionId{0x83, 0x94, 0xC8, 0xF0, 0x3E, 0x51, 0x57, 0x08};
    // RFC 9001, appendix A.1.
    const auto first = sniffer::deriveQuicKeys(test::quicVersion1, connectionId.view());
    EXPECT_EQ(hex(first.key), "1f369613dd76d5467730efcbe3b1a22d");
    EXPECT_EQ(hex(first.iv), "fa044b2f42a3fd3b46fb255c");
    EXPECT_EQ(hex(first.headerProtection), "9f50449e04a0e810283a1e9933adedd2");
    // RFC 9369, appendix A.1.
    const auto second = sniffer::deriveQuicKeys(test::quicVersion2, connectionId.view());
    EXPECT_EQ(hex(second.key), "8b1a0bc121284290a29e0971b5cd045d");
    EXPECT_EQ(hex(second.iv), "91f73e2351d8fa91660e909f");
    EXPECT_EQ(hex(second.headerProtection), "45b95e15235d6f45a6b19cbcb0294ba9");
}

TEST(Quic, FindsThePiecesOfTheHandshake)
{
    Buffer frames;
    frames.zeros(3).u8(1);                       // padding, ping
    frames.u8(2).u8(9).u8(0).u8(1).u8(0).u16(0); // acknowledgment with one more range
    frames.u8(6).u8(3).u8(2).text("de");
    frames.u8(6).u16(0x4000).u8(3).text("abc"); // the offset takes two bytes
    frames.zeros(20);
    for(const unsigned numberSize : {1U, 2U, 3U, 4U})
    {
        EXPECT_EQ(pieces(test::quicInitial(frames, test::quicVersion1, numberSize)), "3:de 0:abc ");
        EXPECT_EQ(pieces(test::quicInitial(frames, test::quicVersion2, numberSize)), "3:de 0:abc ");
    }
}

TEST(Quic, StopsAtWhatItDoesNotKnow)
{
    const Buffer piece = Buffer{6, 0, 1}.text("a");
    EXPECT_EQ(pieces(test::quicInitial(Buffer(piece).u8(0x1C).append(piece.view()).zeros(20))), "0:a ");
    // Longer than the packet.
    EXPECT_EQ(pieces(test::quicInitial(Buffer(piece).u8(6).u8(0).u32(0xFFFFFFFF).u32(0xFFFFFFFF).zeros(9))),
              "0:a ");
    // An offset that no handshake reaches.
    EXPECT_EQ(
        pieces(test::quicInitial(Buffer{6}.u32(0x80010000).u8(1).text("b").append(piece.view()).zeros(9))),
        "0:a ");
    // An acknowledgment that claims more ranges than there are bytes.
    EXPECT_EQ(pieces(test::quicInitial(Buffer(piece).u8(2).u16(0).u32(0xBFFFFFFF).zeros(9))), "0:a ");
    EXPECT_EQ(pieces(test::quicInitial({})), "") << "too short to take a sample from";
}

TEST(Quic, SurvivesCuts)
{
    const Buffer whole = test::quicInitial(Buffer{6, 0, 3}.text("abc").zeros(30));
    for(std::size_t size = 0; size < whole.size(); ++size)
    {
        EXPECT_EQ(pieces(Buffer().append(whole.first(size))), "");
    }
    EXPECT_EQ(pieces(Buffer(whole).zeros(100)), "0:abc ") << "more packets may follow";
}

TEST(Quic, NamesPackets)
{
    const auto packet = [](unsigned first, std::uint32_t version, unsigned idSize = 8)
    {
        return Buffer().u8(first).u32(version).u8(idSize).zeros(idSize).u8(0).zeros(8);
    };
    EXPECT_EQ(describe(packet(0xC0, 1)), "QUIC Initial");
    EXPECT_EQ(describe(packet(0xD0, 1)), "QUIC 0-RTT");
    EXPECT_EQ(describe(packet(0xE0, 1)), "QUIC Handshake");
    EXPECT_EQ(describe(packet(0xF0, 1)), "QUIC Retry");
    EXPECT_EQ(describe(packet(0xC0, test::quicVersion2)), "QUIC Retry");
    EXPECT_EQ(describe(packet(0xF0, test::quicVersion2)), "QUIC Handshake");
    EXPECT_EQ(describe(packet(0x80, 0)), "QUIC version negotiation");
    EXPECT_EQ(describe(packet(0xC0, 0xFF00001D)), "QUIC version 0xff00001d");
    EXPECT_EQ(describe(packet(0xC0, 0x51303530)), "QUIC version 0x51303530");
    EXPECT_EQ(describe(packet(0xC0, 5)), "");
    EXPECT_EQ(describe(packet(0x80, 1)), "") << "the fixed bit is missing";
    EXPECT_EQ(describe(packet(0x40, 1)), "") << "a short header tells nothing";
    EXPECT_EQ(describe(packet(0xC0, 1, 21)), "");
    EXPECT_EQ(describe(Buffer().u8(0xC0).u32(1).u8(0).u8(21).zeros(30)), "");
}

} // namespace
