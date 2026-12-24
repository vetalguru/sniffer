#include <algorithm>
#include <array>
#include <cstdlib>

#include "sniffer/packet.hpp"
#include "sniffer/printer.hpp"

using sniffer::LinkType;

/// The first byte chooses the link type, the rest is the frame.
extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
    static constexpr std::array types{LinkType::Ethernet, LinkType::Raw,       LinkType::Null,
                                      LinkType::LinuxSll, LinkType::LinuxSll2, LinkType::Loop};
    if(size == 0)
    {
        return 0;
    }
    const sniffer::Bytes input(data, size);
    sniffer::Frame frame;
    frame.linkType = types[input[0] % types.size()];
    frame.data = input.subspan(1);
    frame.originalLength = static_cast<std::uint32_t>(frame.data.size());

    const sniffer::Packet packet = sniffer::decode(frame);
    const sniffer::Bytes payload = packet.payload;
    const bool inside =
        payload.empty() || (payload.data() >= frame.data.data() &&
                            payload.data() + payload.size() <= frame.data.data() + frame.data.size());
    const bool explained = (packet.problem == sniffer::Problem::None) == packet.problemLayer.empty();
    const std::string text = sniffer::formatPacket(packet, sniffer::Dissector().inspect(packet),
                                                   {.linkHeader = true, .hexDump = true, .utc = true});
    const bool printable = std::ranges::all_of(text,
                                               [](char c)
                                               {
                                                   return (c >= ' ' && c <= '~') || c == '\n';
                                               });
    if(!inside || !explained || !printable)
    {
        std::abort();
    }
    return 0;
}
