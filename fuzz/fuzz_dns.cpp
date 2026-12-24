#include <algorithm>
#include <cstdlib>
#include <string>

#include "sniffer/dns.hpp"

namespace
{

void requirePrintable(const std::string& text)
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

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
    const auto message = sniffer::parseDns({data, size});
    if(message)
    {
        for(const auto& question : message->questions)
        {
            requirePrintable(question.name);
        }
        for(const auto& record : message->answers)
        {
            requirePrintable(record.name);
            requirePrintable(record.text);
        }
    }
    return 0;
}
