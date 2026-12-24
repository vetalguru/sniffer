#pragma once

#include <optional>
#include <string>
#include <sys/socket.h>
#include <vector>

#include "sniffer/address.hpp"

namespace sniffer
{

struct Interface
{
    struct Address
    {
        IpAddress address;
        unsigned prefix = 0;
    };

    std::string name;
    bool up = false;
    std::vector<Address> addresses;
};

/// Network interfaces of this machine, in the order of the kernel. Throws Error on failure.
std::vector<Interface> listInterfaces();

/// The address inside a socket address. A null pointer and other families than IP give nothing.
std::optional<IpAddress> addressOfSocket(const sockaddr* address);

} // namespace sniffer
