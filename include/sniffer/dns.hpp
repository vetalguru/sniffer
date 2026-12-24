#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "sniffer/address.hpp"
#include "sniffer/bytes.hpp"

namespace sniffer
{

namespace dns_type
{
constexpr std::uint16_t a = 1;
constexpr std::uint16_t ns = 2;
constexpr std::uint16_t cname = 5;
constexpr std::uint16_t soa = 6;
constexpr std::uint16_t ptr = 12;
constexpr std::uint16_t mx = 15;
constexpr std::uint16_t txt = 16;
constexpr std::uint16_t aaaa = 28;
constexpr std::uint16_t srv = 33;
constexpr std::uint16_t opt = 41;
constexpr std::uint16_t svcb = 64;
constexpr std::uint16_t https = 65;
constexpr std::uint16_t any = 255;
} // namespace dns_type

struct DnsQuestion
{
    std::string name;
    std::uint16_t type = 0;
};

struct DnsRecord
{
    std::string name;
    std::uint16_t type = 0;
    std::uint32_t ttl = 0;
    /// Set for A and AAAA records.
    std::optional<IpAddress> address;
    /// Readable form of the record data; empty when the type is not known.
    std::string text;
};

/// DNS, mDNS or LLMNR message. Names contain printable ASCII only: other bytes are escaped as \ddd, so they
/// are safe to print on a terminal.
struct DnsMessage
{
    std::uint16_t identifier = 0;
    bool response = false;
    std::uint8_t operation = 0;
    bool authoritative = false;
    bool truncated = false;
    bool recursionDesired = false;
    bool recursionAvailable = false;
    std::uint8_t responseCode = 0;
    std::vector<DnsQuestion> questions;
    std::vector<DnsRecord> answers;
    /// Counts from the header; these sections are not decoded.
    std::uint16_t authorityCount = 0;
    std::uint16_t additionalCount = 0;
    /// False when a question or an answer was cut off or malformed. Those before it are still here.
    bool complete = true;
};

/// Returns nothing if there is not even a whole header.
std::optional<DnsMessage> parseDns(Bytes data);

/// Parses a single name without compression, as DHCPv6 has it.
std::optional<std::string> parseDnsName(Bytes data);

/// "DNS 4660+ A? www.example.com."
std::string describeDns(const DnsMessage& message);

/// "A", "AAAA", or "TYPE123" for an unknown type.
std::string dnsTypeName(std::uint16_t type);

/// True for the ports of DNS, mDNS and LLMNR.
constexpr bool isDnsPort(std::uint16_t port)
{
    return port == 53 || port == 5353 || port == 5355;
}

} // namespace sniffer
