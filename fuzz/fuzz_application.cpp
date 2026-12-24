#include <algorithm>
#include <array>
#include <cstdlib>
#include <string>

#include "quic_builder.hpp"
#include "sniffer/application.hpp"

using test::Buffer;

/// The input is a row of payloads, each after a byte that chooses the ports and two bytes with its length.
/// All go through one dissector, so pieces of a ClientHello meet.
extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
    static constexpr std::array ports{9U, 53U, 67U, 123U, 137U, 161U, 443U, 514U, 547U, 1883U, 1900U, 5353U};
    constexpr unsigned maximumPayload = 2048;
    sniffer::Dissector dissector;
    sniffer::Reader reader({data, size});
    std::uint32_t sequence = 0;
    while(reader.remaining() > 3)
    {
        const std::uint8_t choice = reader.u8();
        const std::size_t length = reader.u16() % maximumPayload;
        Buffer payload;
        payload.append(reader.take(std::min(length, reader.remaining())));
        const unsigned port = ports.at((choice >> 2U) % ports.size());
        Buffer packet;
        if((choice & 1U) != 0)
        {
            Buffer segment = test::tcp(40000, port, 0x18, payload);
            segment[6] = static_cast<std::uint8_t>(sequence >> 8U);
            segment[7] = static_cast<std::uint8_t>(sequence);
            sequence += static_cast<std::uint32_t>(payload.size());
            packet = test::ipV4(6, segment);
        }
        else
        {
            // Otherwise the fuzzer would have to break AES to get anywhere.
            packet = test::ipV4(
                17, test::udp(40000, port, (choice & 2U) != 0 ? test::quicInitial(payload) : payload));
        }
        const auto application =
            dissector.inspect(sniffer::decode(test::frame(packet, sniffer::LinkType::Raw)));
        if(!application)
        {
            continue;
        }
        for(const std::string& text : {application->text, application->serverName, application->deviceName})
        {
            if(!std::ranges::all_of(text,
                                    [](char c)
                                    {
                                        return c >= ' ' && c <= '~';
                                    }))
            {
                std::abort();
            }
        }
    }
    return 0;
}
