#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "sniffer/address.hpp"
#include "sniffer/bytes.hpp"

/// Protocols above TCP and UDP. Each parser looks at the payload of one packet.
///
/// Nothing secret is decoded: passwords, tokens, cookies, message bodies and the like are left out on
/// purpose, so a log of this program can be shown to others. All text is made printable.
///
/// The functions that return a string return an empty one if the payload is of another protocol.
namespace sniffer
{

/// HTTP/1, RTSP, SIP and SSDP: a first line, then headers.
struct TextMessage
{
    /// "HTTP", "RTSP" or "SIP".
    std::string_view protocol;
    /// Empty in a response.
    std::string method;
    /// Without user name, password and query. Only the host for SIP.
    std::string target;
    /// "200 OK" in a response.
    std::string status;
    /// Lines after the first one, as far as they were captured.
    std::string_view headers;

    /// Value of a header, or an empty string.
    [[nodiscard]] std::string header(std::string_view name) const;
};

std::optional<TextMessage> parseTextMessage(Bytes data);
/// Removes what may be secret from an address: "http://user:password@host/path?key=1" gives
/// "http://host/path?...".
std::string cleanTarget(std::string_view target);
/// Host name without the port. Empty if it is not a name but an address.
std::string hostName(std::string_view host);

struct ClientHello
{
    /// Highest version that the client offers.
    std::uint16_t version = 0;
    /// Server name indication. Empty if there is none or it was not captured.
    std::string serverName;
    /// Application protocols that the client offers, such as "h2".
    std::vector<std::string> protocols;
    /// True if the message was there to its end.
    bool complete = false;
};

/// Parses a handshake message of TLS, from its type byte on. It may be cut off anywhere.
std::optional<ClientHello> parseClientHello(Bytes message);
std::string describeClientHello(const ClientHello& hello);
/// Describes the first record of a TCP segment. Does not look into a ClientHello.
std::string describeTlsRecord(Bytes data);
/// The handshake data in TLS records that begin with a ClientHello, or nothing. `complete` tells if all of it
/// is there.
struct TlsHandshake
{
    std::vector<std::uint8_t> data;
    bool complete = false;
};
std::optional<TlsHandshake> extractClientHello(Bytes data);

/// A long header packet of QUIC, version 1 or 2.
struct QuicPacket
{
    enum class Type : std::uint8_t
    {
        Initial,
        ZeroRtt,
        Handshake,
        Retry,
        VersionNegotiation,
        OtherVersion,
    };

    /// A piece of the TLS handshake.
    struct Crypto
    {
        std::size_t offset = 0;
        std::vector<std::uint8_t> data;
    };

    Type type = Type::Initial;
    std::uint32_t version = 0;
    /// Pieces of the ClientHello in an Initial packet of a client. Its keys are public: they follow from the
    /// packet itself (RFC 9001, section 5.2), as the protection of Initial packets is not meant to hide
    /// anything.
    std::vector<Crypto> crypto;
};

std::optional<QuicPacket> parseQuic(Bytes data);
std::string describeQuic(const QuicPacket& packet);

/// Keys of the Initial packets that a client sends.
struct QuicKeys
{
    std::array<std::uint8_t, 16> key{};
    std::array<std::uint8_t, 12> iv{};
    std::array<std::uint8_t, 16> headerProtection{};
};

QuicKeys deriveQuicKeys(std::uint32_t version, Bytes connectionId);
std::array<std::uint8_t, 32> sha256(Bytes data);
std::array<std::uint8_t, 16> encryptAes128(const std::array<std::uint8_t, 16>& key,
                                           const std::array<std::uint8_t, 16>& block);

/// DHCP and DHCPv6.
struct DhcpMessage
{
    std::string text;
    /// Device that the message is about, if it is known.
    std::optional<MacAddress> client;
    /// Name that the device gives itself.
    std::string clientName;
};

std::optional<DhcpMessage> parseDhcp(Bytes data);
/// `sender` is the link address of the packet, which has no place in the message itself.
std::optional<DhcpMessage> parseDhcpV6(Bytes data, const std::optional<MacAddress>& sender);

std::string describeMqtt(Bytes data, bool onMqttPort);
std::string describeNetbiosName(Bytes data);
std::string describeNtp(Bytes data);
std::string describeSmb(Bytes data);
std::string describeSnmp(Bytes data);
std::string describeSsh(Bytes data);
std::string describeStun(Bytes data);
std::string describeSyslog(Bytes data);
std::string describeWireGuard(Bytes data);

} // namespace sniffer
