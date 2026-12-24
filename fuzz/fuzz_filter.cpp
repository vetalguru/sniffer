#include <algorithm>
#include <string_view>

#include "sniffer/error.hpp"
#include "sniffer/filter.hpp"

/// The input is the text of a filter, then a zero byte, then a frame.
extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
    const sniffer::Bytes input(data, size);
    const auto length = static_cast<std::size_t>(std::ranges::find(input, 0) - input.begin());
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast): text is made of char
    const std::string_view text(reinterpret_cast<const char*>(data), length);
    sniffer::Frame frame;
    frame.data = input.subspan(std::min(length + 1, size));
    frame.originalLength = static_cast<std::uint32_t>(frame.data.size());
    try
    {
        const sniffer::Filter filter(text);
        static_cast<void>(filter.matches(sniffer::decode(frame)));
    }
    catch(const sniffer::Error&)
    {
        return 0;
    }
    return 0;
}
