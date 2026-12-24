#include "sniffer/traffic.hpp"

#include <algorithm>
#include <utility>

namespace sniffer
{

namespace
{

std::uint16_t servicePort(const Packet& packet)
{
    if(const Tcp* tcp = packet.tcp())
    {
        return std::min(tcp->sourcePort, tcp->destinationPort);
    }
    if(const Udp* udp = packet.udp())
    {
        return std::min(udp->sourcePort, udp->destinationPort);
    }
    return 0;
}

} // namespace

Traffic::Traffic(std::vector<IpNetwork> localNetworks)
    : m_localNetworks(std::move(localNetworks))
{
}

bool Traffic::isLocal(const IpAddress& address) const
{
    return std::ranges::any_of(m_localNetworks,
                               [&](const IpNetwork& network)
                               {
                                   return network.contains(address);
                               });
}

Device* Traffic::locate(const std::optional<MacAddress>& mac, const IpAddress& address)
{
    const Key key = mac ? Key(*mac) : Key(address);
    auto found = m_index.find(key);
    if(found == m_index.end())
    {
        if(m_devices.size() == maximumDevices)
        {
            return nullptr;
        }
        found = m_index.emplace(key, m_devices.size()).first;
        m_devices.push_back({.mac = mac});
    }
    Device& device = m_devices[found->second];
    if(!address.isUnspecified() && device.addresses.size() < maximumAddresses &&
       std::ranges::find(device.addresses, address) == device.addresses.end())
    {
        device.addresses.push_back(address);
        m_addresses.insert_or_assign(address, found->second);
    }
    return &device;
}

void Traffic::count(Device& device, const Peer& peer, const Volume& volume)
{
    device.volume += volume;
    device.recent += volume;
    auto found = device.peers.find(peer);
    if(found == device.peers.end() && device.peers.size() == maximumPeers)
    {
        device.otherPeers += volume;
        return;
    }
    device.peers[peer] += volume;
}

void Traffic::learnNames(const Packet& packet, const Application& application)
{
    const Udp* udp = packet.udp();
    // Only answers that come from the port of a DNS server count.
    if(application.dns && udp != nullptr && isDnsPort(udp->sourcePort))
    {
        m_names.learn(*application.dns);
    }
    const Ip* ip = packet.ip();
    if(ip != nullptr && !application.serverName.empty())
    {
        m_names.learn(ip->destination, application.serverName);
    }
    if(application.device && !application.deviceName.empty() &&
       (m_deviceNames.size() < maximumDevices || m_deviceNames.contains(*application.device)))
    {
        m_deviceNames.insert_or_assign(*application.device, application.deviceName);
    }
}

void Traffic::add(const Packet& packet)
{
    const std::uint64_t length = packet.frame.originalLength;
    m_bytes += length;
    if(const Arp* arp = packet.arp())
    {
        if(isLocal(arp->senderIp))
        {
            locate(arp->senderMac, arp->senderIp);
        }
        return;
    }
    const Ip* ip = packet.ip();
    if(ip == nullptr)
    {
        return;
    }
    const Link& link = packet.link;
    const bool toGroup = ip->destination.isMulticast() || ip->destination.isBroadcast() ||
                         (link.destination && link.destination->isGroup());
    Peer peer{.address = ip->destination, .protocol = ip->protocol, .port = servicePort(packet)};
    if(toGroup)
    {
        peer.address.reset();
    }
    bool assigned = false;
    if(isLocal(ip->source) || ip->source.isUnspecified())
    {
        if(Device* sender = locate(link.source, ip->source))
        {
            count(*sender, peer, {.sent = length});
            assigned = true;
        }
    }
    if(!toGroup && isLocal(ip->destination))
    {
        if(Device* receiver = locate(link.destination, ip->destination))
        {
            peer.address = ip->source;
            count(*receiver, peer, {.received = length});
            assigned = true;
        }
    }
    if(!assigned)
    {
        m_unassigned += length;
    }
}

void Traffic::startInterval()
{
    for(Device& device : m_devices)
    {
        device.recent = {};
    }
}

const Device* Traffic::find(const IpAddress& address) const
{
    const auto found = m_addresses.find(address);
    return found != m_addresses.end() ? &m_devices[found->second] : nullptr;
}

} // namespace sniffer

std::size_t std::hash<sniffer::Peer>::operator()(const sniffer::Peer& peer) const noexcept
{
    const std::size_t address = std::hash<sniffer::IpAddress>()(peer.address.value_or(sniffer::IpAddress()));
    const std::size_t service = (static_cast<std::size_t>(peer.protocol) << 16U) | peer.port;
    return address ^ (service * 0x9E3779B1U);
}
