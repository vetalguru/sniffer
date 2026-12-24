#include <algorithm>
#include <cstdlib>
#include <string>

#include "sniffer/report.hpp"

/// The input is a row of frames, each after two bytes with its length.
extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
    sniffer::Traffic traffic({sniffer::IpNetwork({}, 1)});
    sniffer::Dissector dissector;
    sniffer::Reader reader({data, size});
    while(reader.remaining() > 2)
    {
        const std::size_t length = reader.u16() % 512U;
        sniffer::Frame frame;
        frame.data = reader.take(std::min(length, reader.remaining()));
        frame.originalLength = static_cast<std::uint32_t>(length);
        const auto packet = sniffer::decode(frame);
        if(const auto application = dissector.inspect(packet))
        {
            traffic.learnNames(packet, *application);
        }
        traffic.add(packet);
    }
    const std::string report = sniffer::formatReport(traffic, {}, {.total = std::chrono::seconds(1)}, 3);
    if(!std::ranges::all_of(report,
                            [](char c)
                            {
                                return (c >= ' ' && c <= '~') || c == '\n';
                            }))
    {
        std::abort();
    }
    return 0;
}
