#pragma once

#include <array>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>

#include "sniffer/bytes.hpp"

namespace sniffer
{

/// Ethernet address.
class MacAddress
{
public:
    static constexpr std::size_t size = 6;

    MacAddress() = default;

    /// Takes the first six bytes; missing bytes are zero.
    explicit MacAddress(Bytes bytes);

    /// Parses "aa:bb:cc:dd:ee:ff"; dashes are accepted as well.
    static std::optional<MacAddress> parse(std::string_view text);

    [[nodiscard]] const std::array<std::uint8_t, size>& bytes() const { return m_bytes; }
    /// True for broadcast and multicast addresses.
    [[nodiscard]] bool isGroup() const { return (m_bytes[0] & 1U) != 0; }
    [[nodiscard]] bool isBroadcast() const;
    [[nodiscard]] std::string toString() const;

    auto operator<=>(const MacAddress&) const = default;

private:
    std::array<std::uint8_t, size> m_bytes{};
};

/// IPv4 or IPv6 address.
class IpAddress
{
public:
    /// 0.0.0.0
    IpAddress() = default;

    /// Takes four bytes as IPv4 and sixteen as IPv6. Any other length gives 0.0.0.0.
    explicit IpAddress(Bytes bytes);

    static std::optional<IpAddress> parse(std::string_view text);

    [[nodiscard]] bool isV4() const { return m_size == v4Size; }
    [[nodiscard]] Bytes bytes() const { return Bytes(m_bytes).first(m_size); }
    [[nodiscard]] bool isMulticast() const;
    /// True for 255.255.255.255.
    [[nodiscard]] bool isBroadcast() const;
    /// True for 0.0.0.0 and ::, which a device uses while it has no address.
    [[nodiscard]] bool isUnspecified() const;
    [[nodiscard]] std::string toString() const;

    auto operator<=>(const IpAddress&) const = default;

    static constexpr std::uint8_t v4Size = 4;
    static constexpr std::uint8_t v6Size = 16;

private:
    std::uint8_t m_size = v4Size;
    std::array<std::uint8_t, v6Size> m_bytes{};
};

/// Address prefix such as 192.168.1.0/24 or 2001:db8::/32.
class IpNetwork
{
public:
    /// Host bits of `address` are cleared; `prefix` is limited to the address length.
    IpNetwork(const IpAddress& address, unsigned prefix);

    /// Parses "address/prefix". Without a prefix the network holds one address.
    static std::optional<IpNetwork> parse(std::string_view text);

    [[nodiscard]] const IpAddress& address() const { return m_address; }
    [[nodiscard]] unsigned prefix() const { return m_prefix; }
    [[nodiscard]] bool contains(const IpAddress& address) const;
    [[nodiscard]] std::string toString() const;

    bool operator==(const IpNetwork&) const = default;

private:
    IpAddress m_address;
    unsigned m_prefix;
};

} // namespace sniffer

template <>
struct std::hash<sniffer::MacAddress>
{
    std::size_t operator()(const sniffer::MacAddress& address) const noexcept;
};

template <>
struct std::hash<sniffer::IpAddress>
{
    std::size_t operator()(const sniffer::IpAddress& address) const noexcept;
};
