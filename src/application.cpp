#include "sniffer/application.hpp"

#include <algorithm>
#include <utility>

namespace sniffer
{

namespace
{

constexpr std::uint16_t dnsPort = 53;
constexpr std::uint16_t ssdpPort = 1900;
constexpr std::uint16_t mqttPort = 1883;

std::optional<Application> fromText(std::string text)
{
    if(text.empty())
    {
        return std::nullopt;
    }
    Application application;
    application.text = std::move(text);
    return application;
}

std::optional<Application> fromDns(Bytes data)
{
    auto message = parseDns(data);
    if(!message)
    {
        return std::nullopt;
    }
    Application application;
    application.text = describeDns(*message);
    application.dns = std::move(*message);
    return application;
}

std::optional<Application> fromDhcp(std::optional<DhcpMessage> message)
{
    if(!message)
    {
        return std::nullopt;
    }
    Application application;
    application.text = std::move(message->text);
    application.device = message->client;
    application.deviceName = std::move(message->clientName);
    return application;
}

Application fromHello(std::string_view prefix, const ClientHello& hello)
{
    Application application;
    application.text = std::string(prefix) + describeClientHello(hello);
    application.serverName = hello.serverName;
    return application;
}

/// SSDP has the headers of HTTP, but other ones tell what it is about.
std::string describeSsdp(const TextMessage& message)
{
    std::string text = "SSDP " + (message.method.empty() ? message.status : message.method);
    for(const std::string_view name : {"NTS", "NT", "ST"})
    {
        if(const std::string value = message.header(name); !value.empty())
        {
            text += ' ' + value;
        }
    }
    return text;
}

std::optional<Application> fromTextMessage(Bytes payload, bool ssdp)
{
    const auto message = parseTextMessage(payload);
    if(!message)
    {
        return std::nullopt;
    }
    if(ssdp && message->protocol == "HTTP")
    {
        return fromText(describeSsdp(*message));
    }
    Application application;
    application.text = std::string(message->protocol) + ' ';
    if(message->method.empty())
    {
        application.text += message->status;
        return application;
    }
    application.text += message->method + ' ';
    // A request to a proxy has the whole address in its first line, and the proxy does not have that name.
    if(message->protocol == "HTTP" && message->target.starts_with('/'))
    {
        const std::string host = message->header("Host");
        application.serverName = hostName(host);
        application.text += host;
    }
    application.text += message->target;
    return application;
}

/// The first one that knows the payload wins.
template <typename... Describers>
std::string firstOf(Bytes payload, Describers... describers)
{
    std::string text;
    static_cast<void>(((text = describers(payload), !text.empty()) || ...));
    return text;
}

} // namespace

void Dissector::Pending::add(std::size_t offset, Bytes data)
{
    if(offset <= maximumHelloSize && data.size() <= maximumHelloSize && pieces.size() < maximumPieces)
    {
        pieces.try_emplace(offset, data.begin(), data.end());
    }
}

std::vector<std::uint8_t> Dissector::Pending::join() const
{
    std::vector<std::uint8_t> joined;
    for(const auto& [offset, data] : pieces)
    {
        if(offset > joined.size())
        {
            break;
        }
        const std::size_t known = joined.size() - offset; // repeated by a retransmission
        if(known < data.size())
        {
            joined.insert(joined.end(), data.begin() + static_cast<std::ptrdiff_t>(known), data.end());
        }
    }
    return joined;
}

Dissector::Pending* Dissector::findPending(const Flow& flow)
{
    const auto found = std::ranges::find(m_pending, flow, &Pending::flow);
    return found != m_pending.end() ? &*found : nullptr;
}

Dissector::Pending& Dissector::addPending(const Flow& flow, std::uint32_t start)
{
    if(m_pending.size() == maximumFlows)
    {
        m_pending.pop_front();
    }
    m_pending.push_back({.flow = flow, .start = start});
    return m_pending.back();
}

void Dissector::removePending(const Flow& flow)
{
    std::erase_if(m_pending,
                  [&](const Pending& pending)
                  {
                      return pending.flow == flow;
                  });
}

std::optional<Application> Dissector::inspectTls(const Tcp& tcp, const Flow& flow, Bytes payload)
{
    std::vector<std::uint8_t> joined;
    Pending* pending = findPending(flow);
    if(pending != nullptr)
    {
        pending->add(tcp.sequence - pending->start, payload);
        joined = pending->join();
        payload = joined;
    }
    const auto handshake = extractClientHello(payload);
    if(!handshake)
    {
        return fromText(describeTlsRecord(payload));
    }
    const auto hello = parseClientHello(handshake->data).value_or(ClientHello());
    if(handshake->complete || !hello.serverName.empty() || payload.size() >= maximumHelloSize)
    {
        removePending(flow);
    }
    else if(pending == nullptr)
    {
        addPending(flow, tcp.sequence).add(0, payload);
    }
    return fromHello("TLS ", hello);
}

std::optional<Application> Dissector::inspectQuic(const Flow& flow, Bytes payload)
{
    const auto packet = parseQuic(payload);
    if(!packet)
    {
        return std::nullopt;
    }
    const std::string text = describeQuic(*packet);
    if(packet->crypto.empty())
    {
        return fromText(text);
    }
    Pending* pending = findPending(flow);
    if(pending == nullptr)
    {
        pending = &addPending(flow, 0);
    }
    for(const QuicPacket::Crypto& piece : packet->crypto)
    {
        pending->add(piece.offset, piece.data);
    }
    const auto hello = parseClientHello(pending->join());
    if(!hello)
    {
        return fromText(text);
    }
    if(hello->complete)
    {
        removePending(flow);
    }
    return fromHello(text + ", ", *hello);
}

std::optional<Application> Dissector::inspectTcp(const Tcp& tcp, const Flow& flow, Bytes payload)
{
    constexpr std::uint8_t firstTlsRecord = 20;
    constexpr std::uint8_t lastTlsRecord = 24;
    const auto onPort = [&](std::uint16_t port)
    {
        return flow.sourcePort == port || flow.destinationPort == port;
    };
    if(onPort(dnsPort) && payload.size() > 2)
    {
        return fromDns(payload.subspan(2)); // after the length of the message
    }
    if((payload[0] >= firstTlsRecord && payload[0] <= lastTlsRecord) ||
       (!m_pending.empty() && findPending(flow) != nullptr))
    {
        return inspectTls(tcp, flow, payload);
    }
    if(auto application = fromTextMessage(payload, false))
    {
        return application;
    }
    const auto mqtt = [&](Bytes data)
    {
        return describeMqtt(data, onPort(mqttPort));
    };
    return fromText(firstOf(payload, describeSsh, describeSmb, mqtt));
}

std::optional<Application> Dissector::inspectUdp(const Packet& packet, const Flow& flow, Bytes payload)
{
    const auto onPort = [&](std::uint16_t port)
    {
        return flow.sourcePort == port || flow.destinationPort == port;
    };
    if(isDnsPort(flow.sourcePort) || isDnsPort(flow.destinationPort))
    {
        return fromDns(payload);
    }
    if(onPort(67) || onPort(68))
    {
        return fromDhcp(parseDhcp(payload));
    }
    if(onPort(546) || onPort(547))
    {
        return fromDhcp(parseDhcpV6(payload, packet.link.source));
    }
    if(onPort(123))
    {
        return fromText(describeNtp(payload));
    }
    if(onPort(137))
    {
        return fromText(describeNetbiosName(payload));
    }
    if(onPort(161) || onPort(162))
    {
        return fromText(describeSnmp(payload));
    }
    if(onPort(514))
    {
        return fromText(describeSyslog(payload));
    }
    if(auto application = fromTextMessage(payload, onPort(ssdpPort)))
    {
        return application;
    }
    if(auto application = inspectQuic(flow, payload))
    {
        return application;
    }
    return fromText(firstOf(payload, describeStun, describeWireGuard));
}

std::optional<Application> Dissector::inspect(const Packet& packet)
{
    const Ip* ip = packet.ip();
    if(ip == nullptr || packet.payload.empty())
    {
        return std::nullopt;
    }
    if(const Tcp* tcp = packet.tcp())
    {
        return inspectTcp(*tcp, {ip->source, ip->destination, tcp->sourcePort, tcp->destinationPort},
                          packet.payload);
    }
    if(const Udp* udp = packet.udp())
    {
        return inspectUdp(packet, {ip->source, ip->destination, udp->sourcePort, udp->destinationPort},
                          packet.payload);
    }
    return std::nullopt;
}

} // namespace sniffer
