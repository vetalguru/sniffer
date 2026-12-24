#pragma once

#include <stdexcept>

namespace sniffer
{

/// A problem the user has to know about, such as a missing file. The text is meant to be shown as is.
class Error : public std::runtime_error
{
public:
    using std::runtime_error::runtime_error;
};

} // namespace sniffer
