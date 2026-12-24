#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <unordered_map>
#include <variant>
#include <vector>

#include "sniffer/address.hpp"
#include "sniffer/application.hpp"
#include "sniffer/names.hpp"
#include "sniffer/packet.hpp"

namespace sniffer
{

/// Bytes on the wire, link headers included.
struct Volume
{
    std::uint64_t sent = 0;
    std::uint64_t received = 0;

    [[nodiscard]] std::uint64_t total() const { return sent + received; }

    Volume& operator+=(const Volume& other)
    {
        sent += other.sent;
        received += other.received;
        return *this;
    }
};

/// The other side of a conversation.
struct Peer
{
    /// Nothing for broadcast and multicast.
    std::optional<IpAddress> address;
    std::uint8_t protocol = 0;
    /// The smaller port of the two, which is the one of the service nearly always. Zero without ports.
    std::uint16_t port = 0;

    bool operator==(const Peer&) const = default;
};

} // namespace sniffer

template <>
struct std::hash<sniffer::Peer>
{
    std::size_t operator()(const sniffer::Peer& peer) const noexcept;
};

namespace sniffer
{

/// A device of the local network.
struct Device
{
    std::optional<MacAddress> mac;
    /// In the order they were seen.
    std::vector<IpAddress> addresses;
    Volume volume;
    /// Volume since the last call of Traffic::startInterval().
    Volume recent;
    std::unordered_map<Peer, Volume> peers;
    /// Conversations that did not fit into `peers`.
    Volume otherPeers;
};

/// Counts who talks to whom and how much.
///
/// Every table has a limit, so forged addresses cannot use up the memory of a router.
class Traffic
{
public:
    static constexpr std::size_t maximumDevices = 512;
    static constexpr std::size_t maximumPeers = 1024;
    static constexpr std::size_t maximumAddresses = 16;

    /// Addresses in `localNetworks` belong to devices, all others to the outside.
    explicit Traffic(std::vector<IpNetwork> localNetworks);

    /// Remembers the names in DNS answers, in the first packets of TLS, QUIC and HTTP connections, and in
    /// DHCP.
    void learnNames(const Packet& packet, const Application& application);
    void add(const Packet& packet);
    void startInterval();

    [[nodiscard]] const std::vector<Device>& devices() const { return m_devices; }
    [[nodiscard]] const AddressNames& names() const { return m_names; }
    /// Names that devices gave themselves in DHCP.
    [[nodiscard]] const DeviceNames& deviceNames() const { return m_deviceNames; }
    /// Everything that was seen, each frame once.
    [[nodiscard]] std::uint64_t bytes() const { return m_bytes; }
    /// Bytes of IP packets that no known device sent or received.
    [[nodiscard]] std::uint64_t unassigned() const { return m_unassigned; }
    /// The device that has this address, or a null pointer.
    [[nodiscard]] const Device* find(const IpAddress& address) const;

private:
    /// A device is known by its link address. Interfaces without one leave only the IP address.
    using Key = std::variant<MacAddress, IpAddress>;

    [[nodiscard]] bool isLocal(const IpAddress& address) const;
    /// Finds or adds a device. Returns a null pointer if the table is full.
    Device* locate(const std::optional<MacAddress>& mac, const IpAddress& address);
    static void count(Device& device, const Peer& peer, const Volume& volume);

    std::vector<IpNetwork> m_localNetworks;
    std::vector<Device> m_devices;
    std::unordered_map<Key, std::size_t> m_index;
    std::unordered_map<IpAddress, std::size_t> m_addresses;
    AddressNames m_names;
    DeviceNames m_deviceNames;
    std::uint64_t m_bytes = 0;
    std::uint64_t m_unassigned = 0;
};

} // namespace sniffer
