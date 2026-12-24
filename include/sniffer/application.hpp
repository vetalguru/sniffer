#pragma once

#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "sniffer/dns.hpp"
#include "sniffer/packet.hpp"
#include "sniffer/protocols.hpp"

namespace sniffer
{

/// What a packet says above TCP and UDP.
struct Application
{
    /// For people, such as "TLS ClientHello www.example.com, TLS 1.3, ALPN h2".
    std::string text;
    std::optional<DnsMessage> dns;
    /// Name of the server that the sender wants to talk to, from TLS, QUIC or HTTP. It belongs to the
    /// destination.
    std::string serverName;
    /// A device and the name it gives itself, from DHCP.
    std::optional<MacAddress> device;
    std::string deviceName;
};

/// Recognizes protocols, by their content where it is distinctive and by the port otherwise.
///
/// Today a TLS ClientHello rarely fits into one packet, so its parts are kept until it is whole. There are
/// limits on how many and how large.
class Dissector
{
public:
    static constexpr std::size_t maximumFlows = 64;
    static constexpr std::size_t maximumHelloSize = 16384;
    static constexpr std::size_t maximumPieces = 128;

    /// Returns nothing if the packet has no payload or its protocol is not known.
    std::optional<Application> inspect(const Packet& packet);

private:
    struct Flow
    {
        IpAddress source;
        IpAddress destination;
        std::uint16_t sourcePort = 0;
        std::uint16_t destinationPort = 0;

        bool operator==(const Flow&) const = default;
    };

    /// A ClientHello that is not complete yet.
    struct Pending
    {
        Flow flow;
        /// Sequence number of the first byte, for TCP.
        std::uint32_t start = 0;
        std::map<std::size_t, std::vector<std::uint8_t>> pieces;

        void add(std::size_t offset, Bytes data);
        /// Everything from the start to the first gap.
        [[nodiscard]] std::vector<std::uint8_t> join() const;
    };

    std::optional<Application> inspectTcp(const Tcp& tcp, const Flow& flow, Bytes payload);
    std::optional<Application> inspectUdp(const Packet& packet, const Flow& flow, Bytes payload);
    std::optional<Application> inspectTls(const Tcp& tcp, const Flow& flow, Bytes payload);
    std::optional<Application> inspectQuic(const Flow& flow, Bytes payload);

    /// Returns a null pointer if there is none.
    Pending* findPending(const Flow& flow);
    Pending& addPending(const Flow& flow, std::uint32_t start);
    void removePending(const Flow& flow);

    std::deque<Pending> m_pending;
};

} // namespace sniffer
