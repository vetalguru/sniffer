#include "sniffer/interfaces.hpp"

#include <algorithm>
#include <bit>
#include <cstring>
#include <ifaddrs.h>
#include <memory>
#include <net/if.h>
#include <netinet/in.h>

#include "sniffer/error.hpp"

namespace sniffer
{

namespace
{

unsigned prefixOf(const IpAddress& mask)
{
    unsigned bits = 0;
    for(const std::uint8_t byte : mask.bytes())
    {
        bits += static_cast<unsigned>(std::popcount(byte));
    }
    return bits;
}

} // namespace

std::optional<IpAddress> addressOfSocket(const sockaddr* address)
{
    if(address != nullptr && address->sa_family == AF_INET)
    {
        sockaddr_in v4{};
        std::memcpy(&v4, address, sizeof v4);
        std::array<std::uint8_t, IpAddress::v4Size> bytes{};
        std::memcpy(bytes.data(), &v4.sin_addr, bytes.size());
        return IpAddress(bytes);
    }
    if(address != nullptr && address->sa_family == AF_INET6)
    {
        sockaddr_in6 v6{};
        std::memcpy(&v6, address, sizeof v6);
        std::array<std::uint8_t, IpAddress::v6Size> bytes{};
        std::memcpy(bytes.data(), &v6.sin6_addr, bytes.size());
        return IpAddress(bytes);
    }
    return std::nullopt;
}

std::vector<Interface> listInterfaces()
{
    ifaddrs* list = nullptr;
    if(getifaddrs(&list) != 0)
    {
        throw Error("cannot list the network interfaces");
    }
    const std::unique_ptr<ifaddrs, decltype(&freeifaddrs)> owner(list, &freeifaddrs);
    // An interface has an entry for itself and one more for each address.
    std::vector<Interface> interfaces;
    for(const ifaddrs* entry = list; entry != nullptr; entry = entry->ifa_next)
    {
        auto found = std::ranges::find(interfaces, entry->ifa_name, &Interface::name);
        if(found == interfaces.end())
        {
            interfaces.push_back(
                {.name = entry->ifa_name, .up = (entry->ifa_flags & IFF_UP) != 0, .addresses = {}});
            found = interfaces.end() - 1;
        }
        const auto address = addressOfSocket(entry->ifa_addr);
        const auto mask = addressOfSocket(entry->ifa_netmask);
        if(address && mask)
        {
            found->addresses.push_back({.address = *address, .prefix = prefixOf(*mask)});
        }
    }
    return interfaces;
}

} // namespace sniffer
