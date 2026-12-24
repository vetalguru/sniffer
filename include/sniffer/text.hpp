#pragma once

#include <array>
#include <cstdint>
#include <cstdio>
#include <span>
#include <string>
#include <string_view>

namespace sniffer
{

/// printf into a string, for numbers in a fixed layout. The result must be shorter than 64 characters.
template <typename... Arguments>
std::string format(const char* pattern, Arguments... arguments)
{
    std::array<char, 64> buffer{};
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg,cert-err33-c)
    std::snprintf(buffer.data(), buffer.size(), pattern, arguments...);
    return buffer.data();
}

/// Text for a number of some protocol.
struct Name
{
    unsigned number;
    std::string_view text;
};

/// Finds the text for a number, or an empty string.
std::string_view findName(std::span<const Name> names, unsigned number);

/// Replaces everything but printable ASCII characters, so that foreign text cannot control the terminal.
std::string makePrintable(std::string_view text);

/// "TCP", or "protocol 200" for a number without a known name.
std::string ipProtocolName(std::uint8_t protocol);

} // namespace sniffer
