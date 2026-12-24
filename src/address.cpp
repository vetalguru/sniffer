#include "sniffer/address.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <charconv>
#include <string>

namespace sniffer
{

namespace
{

constexpr unsigned bitsPerByte = 8;

/// Length of "aa:bb:cc:dd:ee:ff".
constexpr std::size_t macTextSize = 17;

template <typename Number>
std::optional<Number> parseNumber(std::string_view text, int base)
{
    Number value = 0;
    const char* end = text.data() + text.size();
    const auto [stop, error] = std::from_chars(text.data(), end, value, base);
    if(error != std::errc{} || stop != end)
    {
        return std::nullopt;
    }
    return value;
}

/// Clears everything after the first `prefix` bits.
IpAddress maskAddress(const IpAddress& address, unsigned prefix)
{
    std::array<std::uint8_t, IpAddress::v6Size> bytes{};
    const Bytes source = address.bytes();
    for(std::size_t i = 0; i < source.size(); ++i)
    {
        const unsigned before = static_cast<unsigned>(i) * bitsPerByte;
        const unsigned kept = prefix > before ? std::min(prefix - before, bitsPerByte) : 0;
        const unsigned mask = (0xFF00U >> kept) & 0xFFU;
        bytes[i] = static_cast<std::uint8_t>(source[i] & mask);
    }
    return IpAddress(Bytes(bytes).first(source.size()));
}

/// FNV-1a.
std::size_t hashBytes(Bytes bytes)
{
    std::uint64_t state = 0xCBF29CE484222325U;
    for(const std::uint8_t byte : bytes)
    {
        state ^= byte;
        state *= 0x100000001B3U;
    }
    return static_cast<std::size_t>(state ^ (state >> 32U));
}

} // namespace

MacAddress::MacAddress(Bytes bytes)
{
    std::copy_n(bytes.begin(), std::min(bytes.size(), size), m_bytes.begin());
}

std::optional<MacAddress> MacAddress::parse(std::string_view text)
{
    if(text.size() != macTextSize)
    {
        return std::nullopt;
    }
    MacAddress result;
    for(std::size_t i = 0; i < size; ++i)
    {
        const std::size_t position = i * 3;
        if(i > 0 && text[position - 1] != ':' && text[position - 1] != '-')
        {
            return std::nullopt;
        }
        const auto byte = parseNumber<std::uint8_t>(text.substr(position, 2), 16);
        if(!byte)
        {
            return std::nullopt;
        }
        result.m_bytes[i] = *byte;
    }
    return result;
}

bool MacAddress::isBroadcast() const
{
    return std::ranges::all_of(m_bytes,
                               [](std::uint8_t byte)
                               {
                                   return byte == 0xFF;
                               });
}

std::string MacAddress::toString() const
{
    static constexpr std::string_view digits = "0123456789abcdef";
    std::array<char, macTextSize> text{};
    text.fill(':');
    for(std::size_t i = 0; i < size; ++i)
    {
        text[i * 3] = digits[m_bytes[i] >> 4U];
        text[i * 3 + 1] = digits[m_bytes[i] & 0x0FU];
    }
    return {text.data(), text.size()};
}

IpAddress::IpAddress(Bytes bytes)
{
    if(bytes.size() == v4Size || bytes.size() == v6Size)
    {
        m_size = static_cast<std::uint8_t>(bytes.size());
        std::ranges::copy(bytes, m_bytes.begin());
    }
}

std::optional<IpAddress> IpAddress::parse(std::string_view text)
{
    const std::string terminated(text);
    IpAddress result;
    const bool v6 = text.find(':') != std::string_view::npos;
    if(inet_pton(v6 ? AF_INET6 : AF_INET, terminated.c_str(), result.m_bytes.data()) != 1)
    {
        return std::nullopt;
    }
    result.m_size = v6 ? v6Size : v4Size;
    return result;
}

bool IpAddress::isMulticast() const
{
    return isV4() ? (m_bytes[0] & 0xF0U) == 0xE0U : m_bytes[0] == 0xFF;
}

bool IpAddress::isBroadcast() const
{
    return isV4() && std::ranges::all_of(bytes(),
                                         [](std::uint8_t byte)
                                         {
                                             return byte == 0xFF;
                                         });
}

bool IpAddress::isUnspecified() const
{
    return std::ranges::all_of(bytes(),
                               [](std::uint8_t byte)
                               {
                                   return byte == 0;
                               });
}

std::string IpAddress::toString() const
{
    std::array<char, INET6_ADDRSTRLEN> buffer{};
    inet_ntop(isV4() ? AF_INET : AF_INET6, m_bytes.data(), buffer.data(), buffer.size());
    return buffer.data();
}

IpNetwork::IpNetwork(const IpAddress& address, unsigned prefix)
    : m_prefix(std::min(prefix, static_cast<unsigned>(address.bytes().size()) * bitsPerByte))
{
    m_address = maskAddress(address, m_prefix);
}

std::optional<IpNetwork> IpNetwork::parse(std::string_view text)
{
    const std::size_t slash = text.find('/');
    const auto address = IpAddress::parse(text.substr(0, slash));
    if(!address)
    {
        return std::nullopt;
    }
    const auto maximum = static_cast<unsigned>(address->bytes().size()) * bitsPerByte;
    if(slash == std::string_view::npos)
    {
        return IpNetwork(*address, maximum);
    }
    const auto prefix = parseNumber<unsigned>(text.substr(slash + 1), 10);
    if(!prefix || *prefix > maximum)
    {
        return std::nullopt;
    }
    return IpNetwork(*address, *prefix);
}

bool IpNetwork::contains(const IpAddress& address) const
{
    return address.isV4() == m_address.isV4() && maskAddress(address, m_prefix) == m_address;
}

std::string IpNetwork::toString() const
{
    return m_address.toString() + '/' + std::to_string(m_prefix);
}

} // namespace sniffer

std::size_t std::hash<sniffer::MacAddress>::operator()(const sniffer::MacAddress& address) const noexcept
{
    return sniffer::hashBytes(address.bytes());
}

std::size_t std::hash<sniffer::IpAddress>::operator()(const sniffer::IpAddress& address) const noexcept
{
    return sniffer::hashBytes(address.bytes());
}
