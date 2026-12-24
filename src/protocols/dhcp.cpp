// DHCP: RFC 2131, 2132. DHCPv6: RFC 8415, 4704 (name of the client).

#include "sniffer/dns.hpp"
#include "sniffer/protocols.hpp"
#include "sniffer/text.hpp"

namespace sniffer
{

namespace
{

std::string toText(Bytes bytes)
{
    return makePrintable(std::string(bytes.begin(), bytes.end()));
}

std::string describe(std::string_view type, const std::string& name)
{
    return std::string(type) + (name.empty() ? "" : ", name " + name);
}

} // namespace

std::optional<DhcpMessage> parseDhcp(Bytes data)
{
    constexpr std::uint32_t magic = 0x63825363;
    constexpr std::uint8_t ethernet = 1;
    constexpr std::uint8_t padOption = 0;
    constexpr std::uint8_t nameOption = 12;
    constexpr std::uint8_t requestedAddressOption = 50;
    constexpr std::uint8_t typeOption = 53;
    constexpr std::uint8_t endOption = 255;
    static constexpr std::array<Name, 8> types{{{1, "discover"},
                                                {2, "offer"},
                                                {3, "request"},
                                                {4, "decline"},
                                                {5, "ack"},
                                                {6, "nak"},
                                                {7, "release"},
                                                {8, "inform"}}};
    Reader reader(data);
    reader.skip(1); // request or reply
    const std::uint8_t hardwareType = reader.u8();
    const std::uint8_t hardwareSize = reader.u8();
    reader.skip(9); // hops, transaction, seconds, flags
    const IpAddress current(reader.take(IpAddress::v4Size));
    IpAddress address(reader.take(IpAddress::v4Size)); // what the server gives
    reader.skip(8);                                    // addresses of the server and the relay
    const MacAddress client(reader.take(16));
    reader.skip(192); // name of the server, boot file
    if(reader.u32() != magic)
    {
        return std::nullopt;
    }

    DhcpMessage message;
    std::string_view type;
    while(reader.ok() && reader.remaining() > 0)
    {
        const std::uint8_t option = reader.u8();
        if(option == padOption)
        {
            continue;
        }
        if(option == endOption)
        {
            break;
        }
        const Bytes value = reader.take(reader.u8());
        if(option == typeOption && value.size() == 1)
        {
            type = findName(types, value[0]);
        }
        else if(option == nameOption)
        {
            message.clientName = toText(value);
        }
        else if(option == requestedAddressOption)
        {
            address = IpAddress(value);
        }
    }
    if(hardwareType == ethernet && hardwareSize == MacAddress::size)
    {
        message.client = client;
    }
    message.text = "DHCP " + describe(type.empty() ? "message" : type, message.clientName);
    if(address.isUnspecified())
    {
        address = current; // a client that renews its address
    }
    if(!address.isUnspecified())
    {
        message.text += ", address " + address.toString();
    }
    if(message.client)
    {
        message.text += ", client " + client.toString();
    }
    return message;
}

std::optional<DhcpMessage> parseDhcpV6(Bytes data, const std::optional<MacAddress>& sender)
{
    constexpr std::uint16_t nameOption = 39;
    static constexpr std::array<Name, 13> types{{{1, "solicit"},
                                                 {2, "advertise"},
                                                 {3, "request"},
                                                 {4, "confirm"},
                                                 {5, "renew"},
                                                 {6, "rebind"},
                                                 {7, "reply"},
                                                 {8, "release"},
                                                 {9, "decline"},
                                                 {10, "reconfigure"},
                                                 {11, "information request"},
                                                 {12, "relayed"},
                                                 {13, "relayed reply"}}};
    constexpr std::uint8_t firstRelayed = 12;
    Reader reader(data);
    const std::uint8_t number = reader.u8();
    const std::string_view type = findName(types, number);
    reader.skip(3); // transaction
    if(!reader.ok() || type.empty())
    {
        return std::nullopt;
    }
    DhcpMessage message;
    while(number < firstRelayed && reader.ok() && reader.remaining() > 0)
    {
        const std::uint16_t option = reader.u16();
        const Bytes value = reader.take(reader.u16());
        if(option == nameOption && !value.empty())
        {
            // After a byte of flags there is a name as in DNS, though the final zero may be missing.
            std::vector<std::uint8_t> encoded(value.begin() + 1, value.end());
            encoded.push_back(0);
            message.clientName = parseDnsName(encoded).value_or(".");
            message.clientName.pop_back(); // the final dot
        }
    }
    // Servers repeat the name in their answers, but then the sender is the server.
    const bool fromClient = number != 2 && number != 7 && number != 10 && number < firstRelayed;
    if(fromClient)
    {
        message.client = sender;
    }
    message.text = "DHCPv6 " + describe(type, message.clientName);
    return message;
}

} // namespace sniffer
