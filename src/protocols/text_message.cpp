// HTTP/1.1: RFC 9112. RTSP: RFC 2326. SIP: RFC 3261. SSDP: UPnP Device Architecture 2.0.

#include <algorithm>
#include <array>

#include "sniffer/protocols.hpp"
#include "sniffer/text.hpp"

namespace sniffer
{

namespace
{

constexpr std::size_t maximumLine = 200;

std::string_view asText(Bytes data)
{
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast): text is made of char
    return {reinterpret_cast<const char*>(data.data()), data.size()};
}

/// Takes a line off the text. Returns nothing if the end of the line is missing.
std::optional<std::string_view> takeLine(std::string_view& text)
{
    const std::size_t end = text.find("\r\n");
    if(end == std::string_view::npos)
    {
        return std::nullopt;
    }
    const std::string_view line = text.substr(0, end);
    text.remove_prefix(end + 2);
    return line;
}

/// "HTTP" for "HTTP/1.1", or an empty string if the version is not known.
std::string_view protocolOfVersion(std::string_view version)
{
    for(const std::string_view known : {"HTTP/1.", "RTSP/1.", "SIP/2."})
    {
        if(version.starts_with(known) && version.size() == known.size() + 1)
        {
            return known.substr(0, known.find('/'));
        }
    }
    return {};
}

bool isMethod(std::string_view word)
{
    return !word.empty() && std::ranges::all_of(word,
                                                [](char c)
                                                {
                                                    return (c >= 'A' && c <= 'Z') || c == '-' || c == '_';
                                                });
}

bool equalIgnoringCase(std::string_view left, std::string_view right)
{
    const auto lower = [](char c)
    {
        return c >= 'A' && c <= 'Z' ? static_cast<char>(c + ('a' - 'A')) : c;
    };
    return std::ranges::equal(left, right, {}, lower, lower);
}

std::string shorten(std::string_view text)
{
    return makePrintable(text.substr(0, maximumLine)) + (text.size() > maximumLine ? "..." : "");
}

/// SIP addresses are like "sip:alice:password@example.com;transport=tcp". Only the host is kept.
std::string sipHost(std::string_view target)
{
    const std::size_t at = target.rfind('@');
    const std::size_t before = at != std::string_view::npos ? at : target.find(':');
    target.remove_prefix(before == std::string_view::npos ? 0 : before + 1);
    return shorten(target.substr(0, target.find_first_of(";?")));
}

} // namespace

std::string TextMessage::header(std::string_view name) const
{
    std::string_view rest = headers;
    for(auto line = takeLine(rest); line && !line->empty(); line = takeLine(rest))
    {
        const std::size_t colon = line->find(':');
        if(colon != std::string_view::npos && equalIgnoringCase(line->substr(0, colon), name))
        {
            std::string_view value = line->substr(colon + 1);
            value.remove_prefix(std::min(value.find_first_not_of(" \t"), value.size()));
            return shorten(value);
        }
    }
    return {};
}

std::optional<TextMessage> parseTextMessage(Bytes data)
{
    std::string_view rest = asText(data);
    // A cheap look first: this is called for every packet, and most are binary.
    if(rest.empty() || rest.front() < 'A' || rest.front() > 'Z')
    {
        return std::nullopt;
    }
    const auto line = takeLine(rest);
    if(!line)
    {
        return std::nullopt;
    }
    const std::size_t firstSpace = std::min(line->find(' '), line->size());
    const std::string_view firstWord = line->substr(0, firstSpace);
    TextMessage message;
    message.headers = rest;
    message.protocol = protocolOfVersion(firstWord);
    if(!message.protocol.empty())
    {
        message.status = shorten(line->substr(std::min(firstSpace + 1, line->size())));
        return message;
    }
    const std::size_t lastSpace = line->rfind(' ');
    if(!isMethod(firstWord) || lastSpace == std::string_view::npos || lastSpace <= firstSpace)
    {
        return std::nullopt;
    }
    message.protocol = protocolOfVersion(line->substr(lastSpace + 1));
    if(message.protocol.empty())
    {
        return std::nullopt;
    }
    message.method = firstWord;
    const std::string_view target = line->substr(firstSpace + 1, lastSpace - firstSpace - 1);
    message.target = message.protocol == "SIP" ? sipHost(target) : cleanTarget(target);
    return message;
}

std::string cleanTarget(std::string_view target)
{
    constexpr std::string_view mark = "://";
    constexpr std::string_view endOfServer = "/?#";
    std::string scheme;
    // A path may have an address in its query, so the mark counts only if no slash comes before it.
    if(const std::size_t end = target.find(mark);
       end != std::string_view::npos && target.find_first_of(endOfServer) == end + 1)
    {
        scheme = shorten(target.substr(0, end + mark.size()));
        target.remove_prefix(end + mark.size());
        const std::string_view server = target.substr(0, target.find_first_of(endOfServer));
        const std::size_t at = server.rfind('@');
        const bool mayHoldPassword =
            at != std::string_view::npos || server.find(':') != std::string_view::npos;
        target.remove_prefix(at == std::string_view::npos ? 0 : at + 1);
        if(mayHoldPassword && target.find('@') != std::string_view::npos)
        {
            // In a password "/", "?" and "#" should be encoded, but cameras are often given a plain one. Then
            // the user name and the password do not end where the server seems to.
            return scheme + "...";
        }
    }
    const std::size_t query = target.find_first_of("?#");
    return scheme + shorten(target.substr(0, query)) + (query != std::string_view::npos ? "?..." : "");
}

std::string hostName(std::string_view host)
{
    const std::string_view name = host.substr(0, host.find(':'));
    // An IPv6 address is in brackets, so it is cut at its first colon.
    if(IpAddress::parse(name) || name.starts_with('['))
    {
        return {};
    }
    return makePrintable(name);
}

} // namespace sniffer
