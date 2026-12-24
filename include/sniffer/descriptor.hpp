#pragma once

#include <unistd.h>

namespace sniffer
{

/// Closes a file descriptor at the end of its life.
class Descriptor
{
public:
    explicit Descriptor(int number)
        : m_number(number)
    {
    }
    Descriptor(const Descriptor&) = delete;
    Descriptor(Descriptor&&) = delete;
    Descriptor& operator=(const Descriptor&) = delete;
    Descriptor& operator=(Descriptor&&) = delete;
    ~Descriptor()
    {
        if(m_number >= 0)
        {
            ::close(m_number);
        }
    }

    [[nodiscard]] int get() const { return m_number; }

private:
    int m_number;
};

} // namespace sniffer
