#pragma once

#include <string>

namespace sniffer
{

/// Gives up every privilege that opening the capture needed, before the first packet is parsed.
///
/// Root becomes `user`; other users lose the capabilities the program file gave them. After this neither the
/// process nor its children can get privileges back. Throws Error on failure.
void dropPrivileges(const std::string& user);

} // namespace sniffer
