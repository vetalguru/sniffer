#pragma once

#include <cstddef>
#include <deque>
#include <istream>
#include <string>
#include <unordered_map>

#include "sniffer/address.hpp"
#include "sniffer/dns.hpp"

namespace sniffer
{

/// Names of addresses, learned from packets that pass by. No query is ever sent.
class AddressNames
{
public:
    static constexpr std::size_t maximumCount = 8192;

    /// Remembers the addresses of an answer under the name that was asked for, which says more than the names
    /// of the servers behind it. mDNS answers carry no question; there the record has the name.
    void learn(const DnsMessage& message);
    void learn(const IpAddress& address, std::string name);

    /// Returns the last name seen for the address, without the final dot, or an empty string.
    [[nodiscard]] std::string find(const IpAddress& address) const;

private:
    std::unordered_map<IpAddress, std::string> m_names;
    /// Addresses in the order they came, to forget the oldest.
    std::deque<IpAddress> m_order;
};

/// Names that a DHCP server gave to devices.
using DeviceNames = std::unordered_map<MacAddress, std::string>;

/// Reads the lease file of dnsmasq, the DHCP server of OpenWrt. Lines in another format are skipped.
DeviceNames readLeases(std::istream& stream);

} // namespace sniffer
