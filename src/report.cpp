#include "sniffer/report.hpp"

#include <algorithm>
#include <array>
#include <map>
#include <string_view>
#include <utility>
#include <vector>

#include "sniffer/text.hpp"

namespace sniffer
{

namespace
{

constexpr int nameWidth = 44;

/// Picks a unit so that at most four digits stand before the dot.
std::string scale(double value, std::span<const std::string_view> units)
{
    constexpr double step = 1000;
    std::size_t unit = 0;
    while(value >= step && unit + 1 < units.size())
    {
        value /= step;
        ++unit;
    }
    return format(unit == 0 ? "%.0f" : "%.1f", value) + ' ' + std::string(units[unit]);
}

/// People know their devices by the IPv4 address.
std::string addressOf(const Device& device)
{
    if(device.addresses.empty())
    {
        return device.mac ? device.mac->toString() : "unknown";
    }
    const auto v4 = std::ranges::find_if(device.addresses, &IpAddress::isV4);
    return (v4 != device.addresses.end() ? *v4 : device.addresses.front()).toString();
}

/// The name from the lease file, the one the device told the DHCP server, one from DNS, or nothing.
std::string nameOf(const Device& device, const Traffic& traffic, const DeviceNames& leases)
{
    for(const DeviceNames* names : {&leases, &traffic.deviceNames()})
    {
        const auto found = names->find(device.mac.value_or(MacAddress()));
        if(found != names->end())
        {
            return found->second;
        }
    }
    for(const IpAddress& address : device.addresses)
    {
        if(std::string name = traffic.names().find(address); !name.empty())
        {
            return name;
        }
    }
    return {};
}

std::string describePeer(const Peer& peer, const Traffic& traffic, const DeviceNames& names)
{
    std::string text = "broadcast and multicast";
    if(peer.address)
    {
        const Device* device = traffic.find(*peer.address);
        text = device != nullptr ? nameOf(*device, traffic, names) : traffic.names().find(*peer.address);
        if(text.empty())
        {
            text = peer.address->toString();
        }
    }
    text += ' ' + ipProtocolName(peer.protocol);
    if(peer.port != 0)
    {
        text += ' ' + std::to_string(peer.port);
    }
    return text;
}

std::string formatRow(std::string_view name, std::string_view sent, std::string_view received,
                      std::string_view rate)
{
    std::string text(name);
    if(text.size() > nameWidth)
    {
        // The end says more: it has the domain and the port.
        text = ".." + text.substr(text.size() - nameWidth + 2);
    }
    const auto pad = [&text](std::string_view cell, std::size_t end)
    {
        text.append(std::max<std::size_t>(end - std::min(end, text.size() + cell.size()), 1), ' ');
        text += cell;
    };
    pad(sent, nameWidth + 11);
    pad(received, nameWidth + 22);
    if(!rate.empty())
    {
        pad(rate, nameWidth + 36);
    }
    return text + '\n';
}

std::string formatDevice(const Device& device, const Traffic& traffic, const DeviceNames& names,
                         const std::string& rate, std::size_t peers)
{
    const std::string name = nameOf(device, traffic, names);
    const std::string address = addressOf(device);
    std::string text = formatRow(name.empty() ? address : name + " (" + address + ')',
                                 formatBytes(device.volume.sent), formatBytes(device.volume.received), rate);

    // Servers behind the same name count as one peer.
    std::map<std::string, Volume> byName;
    for(const auto& [peer, volume] : device.peers)
    {
        byName[describePeer(peer, traffic, names)] += volume;
    }
    std::vector<std::pair<std::string, Volume>> sorted(byName.begin(), byName.end());
    std::ranges::stable_sort(sorted, std::ranges::greater(),
                             [](const auto& entry)
                             {
                                 return entry.second.total();
                             });

    Volume rest = device.otherPeers;
    for(std::size_t i = 0; i < sorted.size(); ++i)
    {
        const auto& [peer, volume] = sorted[i];
        if(i < peers)
        {
            text += formatRow("  " + peer, formatBytes(volume.sent), formatBytes(volume.received), "");
        }
        else
        {
            rest += volume;
        }
    }
    if(rest.total() > 0 && peers > 0)
    {
        text += formatRow("  others", formatBytes(rest.sent), formatBytes(rest.received), "");
    }
    return text;
}

} // namespace

std::string formatBytes(std::uint64_t bytes)
{
    static constexpr std::array<std::string_view, 5> units{"B", "kB", "MB", "GB", "TB"};
    return scale(static_cast<double>(bytes), units);
}

std::string formatRate(std::uint64_t bytes, std::chrono::duration<double> time)
{
    static constexpr std::array<std::string_view, 4> units{"bit/s", "kbit/s", "Mbit/s", "Gbit/s"};
    constexpr double bitsPerByte = 8;
    if(bytes == 0 || time.count() <= 0)
    {
        return "-";
    }
    return scale(static_cast<double>(bytes) * bitsPerByte / time.count(), units);
}

std::string formatDuration(std::chrono::nanoseconds time)
{
    const std::chrono::hh_mm_ss parts(std::chrono::floor<std::chrono::seconds>(time));
    return format("%d:%02d:%02d", static_cast<int>(parts.hours().count()),
                  static_cast<int>(parts.minutes().count()), static_cast<int>(parts.seconds().count()));
}

std::string formatReport(const Traffic& traffic, const DeviceNames& names, const ReportTimes& times,
                         std::size_t peers)
{
    std::vector<const Device*> devices;
    devices.reserve(traffic.devices().size());
    for(const Device& device : traffic.devices())
    {
        devices.push_back(&device);
    }
    std::ranges::stable_sort(devices, std::ranges::greater(),
                             [](const Device* device)
                             {
                                 return device->volume.total();
                             });

    std::string text = formatDuration(times.total) + ", " + formatBytes(traffic.bytes()) + " seen, " +
                       std::to_string(devices.size()) + " devices\n\n";
    text += formatRow("DEVICE", "SENT", "RECEIVED", times.interval ? "NOW" : "AVERAGE");
    for(const Device* device : devices)
    {
        const std::string rate = times.interval ? formatRate(device->recent.total(), *times.interval)
                                                : formatRate(device->volume.total(), times.total);
        text += formatDevice(*device, traffic, names, rate, peers);
    }
    if(traffic.unassigned() > 0)
    {
        text += "\nBetween other addresses: " + formatBytes(traffic.unassigned()) + '\n';
    }
    return text;
}

} // namespace sniffer
