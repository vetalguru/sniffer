#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <string_view>
#include <vector>

#include "sniffer/packet.hpp"

/// Builds synthetic frames for tests. All addresses come from the ranges reserved for documentation.
namespace test
{

/// Growing byte buffer in network byte order.
class Buffer
{
public:
    Buffer() = default;
    Buffer(std::initializer_list<std::uint8_t> bytes)
        : m_bytes(bytes)
    {
    }

    Buffer& u8(unsigned value)
    {
        m_bytes.push_back(static_cast<std::uint8_t>(value));
        return *this;
    }
    Buffer& u16(unsigned value) { return u8(value >> 8U).u8(value); }
    Buffer& u32(std::uint32_t value) { return u16(value >> 16U).u16(value & 0xFFFFU); }
    Buffer& zeros(std::size_t count) { return append(std::vector<std::uint8_t>(count)); }
    Buffer& text(std::string_view value)
    {
        m_bytes.insert(m_bytes.end(), value.begin(), value.end());
        return *this;
    }
    Buffer& append(sniffer::Bytes bytes)
    {
        m_bytes.insert(m_bytes.end(), bytes.begin(), bytes.end());
        return *this;
    }
    /// DNS name such as "www.example.com", without compression.
    Buffer& name(std::string_view value)
    {
        while(!value.empty())
        {
            const std::string_view label = value.substr(0, value.find('.'));
            u8(static_cast<unsigned>(label.size())).text(label);
            value.remove_prefix(std::min(label.size() + 1, value.size()));
        }
        return u8(0);
    }

    [[nodiscard]] std::size_t size() const { return m_bytes.size(); }
    [[nodiscard]] sniffer::Bytes view() const { return m_bytes; }
    [[nodiscard]] sniffer::Bytes first(std::size_t count) const { return view().first(count); }
    std::uint8_t& operator[](std::size_t index) { return m_bytes.at(index); }

private:
    std::vector<std::uint8_t> m_bytes;
};

inline sniffer::IpAddress ip(std::string_view text)
{
    return sniffer::IpAddress::parse(text).value();
}

inline sniffer::MacAddress mac(std::string_view text)
{
    return sniffer::MacAddress::parse(text).value();
}

constexpr std::string_view clientMac = "00:00:5e:00:53:01";
constexpr std::string_view serverMac = "00:00:5e:00:53:02";
constexpr std::string_view client = "192.0.2.10";
constexpr std::string_view server = "198.51.100.20";
constexpr std::string_view client6 = "2001:db8::10";
constexpr std::string_view server6 = "2001:db8:1::20";

inline Buffer ethernet(unsigned type, const Buffer& payload)
{
    Buffer frame;
    frame.append(mac(serverMac).bytes()).append(mac(clientMac).bytes()).u16(type).append(payload.view());
    return frame;
}

struct IpV4Options
{
    unsigned fragment = 0; ///< flags and offset field
    Buffer options = {};   ///< length must be a multiple of four
    std::string_view source = client;
    std::string_view destination = server;
};

inline Buffer ipV4(unsigned protocol, const Buffer& payload, const IpV4Options& options = {})
{
    const std::size_t headerLength = 20 + options.options.size();
    Buffer packet;
    packet.u8(0x40U | static_cast<unsigned>(headerLength / 4)).u8(0);
    packet.u16(static_cast<unsigned>(headerLength + payload.size())).u16(0x1234).u16(options.fragment);
    packet.u8(64).u8(protocol).u16(0);
    packet.append(ip(options.source).bytes()).append(ip(options.destination).bytes());
    packet.append(options.options.view());
    std::uint32_t sum = 0;
    for(std::size_t i = 0; i < packet.size(); i += 2)
    {
        sum += static_cast<std::uint32_t>(packet[i] << 8U) + packet[i + 1];
    }
    sum = (sum & 0xFFFFU) + (sum >> 16U);
    sum = ~((sum & 0xFFFFU) + (sum >> 16U));
    packet[10] = static_cast<std::uint8_t>(sum >> 8U);
    packet[11] = static_cast<std::uint8_t>(sum);
    return packet.append(payload.view());
}

inline Buffer ipV6(unsigned nextHeader, const Buffer& payload)
{
    Buffer packet;
    packet.u32(0x60000000).u16(static_cast<unsigned>(payload.size())).u8(nextHeader).u8(64);
    packet.append(ip(client6).bytes()).append(ip(server6).bytes());
    return packet.append(payload.view());
}

inline Buffer udp(unsigned source, unsigned destination, const Buffer& payload)
{
    Buffer datagram;
    datagram.u16(source).u16(destination).u16(static_cast<unsigned>(8 + payload.size())).u16(0);
    return datagram.append(payload.view());
}

inline Buffer tcp(unsigned source, unsigned destination, unsigned flags, const Buffer& payload = {},
                  const Buffer& options = {})
{
    Buffer segment;
    segment.u16(source).u16(destination).u32(1000).u32((flags & sniffer::Tcp::ack) != 0 ? 2000 : 0);
    segment.u8(static_cast<unsigned>((20 + options.size()) / 4) << 4U).u8(flags).u16(64240).u16(0).u16(0);
    return segment.append(options.view()).append(payload.view());
}

inline Buffer icmp(unsigned type, unsigned code, unsigned identifier, unsigned sequence,
                   const Buffer& payload = {})
{
    Buffer message;
    message.u8(type).u8(code).u16(0).u16(identifier).u16(sequence);
    return message.append(payload.view());
}

inline Buffer arp(unsigned operation)
{
    Buffer message;
    message.u16(1).u16(0x0800).u8(6).u8(4).u16(operation);
    message.append(mac(clientMac).bytes()).append(ip(client).bytes());
    return message.zeros(6).append(ip("192.0.2.1").bytes());
}

inline sniffer::Frame frame(const Buffer& data, sniffer::LinkType linkType = sniffer::LinkType::Ethernet)
{
    return {.time = {},
            .linkType = linkType,
            .originalLength = static_cast<std::uint32_t>(data.size()),
            .data = data.view()};
}

} // namespace test
