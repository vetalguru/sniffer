#include "sniffer/names.hpp"

#include <sstream>

#include "sniffer/text.hpp"

namespace sniffer
{

void AddressNames::learn(const DnsMessage& message)
{
    if(!message.response)
    {
        return;
    }
    for(const DnsRecord& record : message.answers)
    {
        std::string name = message.questions.empty() ? record.name : message.questions.front().name;
        if(!record.address || name == ".")
        {
            continue;
        }
        name.pop_back(); // the final dot
        learn(*record.address, std::move(name));
    }
}

void AddressNames::learn(const IpAddress& address, std::string name)
{
    if(!m_names.insert_or_assign(address, std::move(name)).second)
    {
        return;
    }
    m_order.push_back(address);
    if(m_order.size() > maximumCount)
    {
        m_names.erase(m_order.front());
        m_order.pop_front();
    }
}

std::string AddressNames::find(const IpAddress& address) const
{
    const auto found = m_names.find(address);
    return found != m_names.end() ? found->second : std::string();
}

DeviceNames readLeases(std::istream& stream)
{
    // expiry time, link address, IP address, name or "*", client identifier
    DeviceNames names;
    std::string line;
    while(std::getline(stream, line))
    {
        std::istringstream fields(line);
        std::string expiry;
        std::string mac;
        std::string address;
        std::string name;
        fields >> expiry >> mac >> address >> name;
        const auto parsed = MacAddress::parse(mac);
        if(parsed && !name.empty() && name != "*")
        {
            names.insert_or_assign(*parsed, makePrintable(name));
        }
    }
    return names;
}

} // namespace sniffer
