#pragma once

#include <algorithm>
#include <array>
#include <cstdint>
#include <vector>

#include "packet_builder.hpp"
#include "sniffer/protocols.hpp"

namespace test
{

constexpr std::uint32_t quicVersion1 = 0x00000001;
constexpr std::uint32_t quicVersion2 = 0x6B3343CF;

/// Protects frames the way a client does in its Initial packets, but with zeros in place of the tag.
///
/// It uses the same AES as the parser, so tests also need packets made elsewhere to be sure of that.
inline Buffer quicInitial(const Buffer& frames, std::uint32_t version = quicVersion1, unsigned numberSize = 1)
{
    constexpr std::size_t tagSize = 16;
    const Buffer connectionId{1, 2, 3, 4, 5, 6, 7, 8};
    const auto keys = sniffer::deriveQuicKeys(version, connectionId.view());

    Buffer packet;
    packet.u8((version == quicVersion1 ? 0xC0U : 0xD0U) | (numberSize - 1)).u32(version);
    packet.u8(8).append(connectionId.view()).u8(0); // no source connection
    packet.u8(0);                                   // no token
    packet.u16(0x4000U | static_cast<unsigned>(numberSize + frames.size() + tagSize));
    const std::size_t start = packet.size();
    packet.zeros(numberSize - 1).u8(1); // packet number 1

    std::array<std::uint8_t, 16> counter{};
    std::ranges::copy(keys.iv, counter.begin());
    counter[11] ^= 1;
    for(std::size_t i = 0; i < frames.size(); ++i)
    {
        const std::size_t block = 2 + i / 16;
        counter[14] = static_cast<std::uint8_t>(block >> 8U);
        counter[15] = static_cast<std::uint8_t>(block);
        packet.u8(frames.view()[i] ^ sniffer::encryptAes128(keys.key, counter).at(i % 16));
    }
    packet.zeros(tagSize);

    std::array<std::uint8_t, 16> sample{};
    std::ranges::copy(packet.view().subspan(start + 4, sample.size()), sample.begin());
    const auto mask = sniffer::encryptAes128(keys.headerProtection, sample);
    packet[0] ^= static_cast<std::uint8_t>(mask[0] & 0x0FU);
    for(std::size_t i = 0; i < numberSize; ++i)
    {
        packet[start + i] ^= mask.at(i + 1);
    }
    return packet;
}

} // namespace test
