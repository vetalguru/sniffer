#include <sstream>
#include <string>

#include "sniffer/error.hpp"
#include "sniffer/pcap.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
    std::istringstream stream(std::string(data, data + size));
    try
    {
        sniffer::PcapReader reader(stream);
        while(const auto frame = reader.next())
        {
            sniffer::decode(*frame);
        }
    }
    catch(const sniffer::Error&)
    {
        return 0; // damaged files must end here and nowhere else
    }
    return 0;
}
