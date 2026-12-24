#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

namespace sniffer
{

using Bytes = std::span<const std::uint8_t>;

/// Reads network (big endian) fields one after another.
///
/// Packets are untrusted, so every read is checked. A read past the end returns zero (or an empty span)
/// and puts the reader into the failed state, in which every later read fails too. A parser can therefore
/// read a whole header first and check ok() once, without ever touching memory outside the packet.
class Reader
{
public:
    explicit Reader(Bytes data)
        : m_data(data)
    {
    }

    [[nodiscard]] bool ok() const { return m_ok; }
    [[nodiscard]] std::size_t offset() const { return m_offset; }
    [[nodiscard]] std::size_t remaining() const { return m_data.size() - m_offset; }
    [[nodiscard]] Bytes rest() const { return m_data.subspan(m_offset); }

    /// Returns the next `size` bytes, or an empty span and the failed state if there are fewer.
    Bytes take(std::size_t size)
    {
        if(!m_ok || size > remaining())
        {
            m_ok = false;
            return {};
        }
        const Bytes result = m_data.subspan(m_offset, size);
        m_offset += size;
        return result;
    }

    void skip(std::size_t size) { take(size); }

    std::uint8_t u8() { return static_cast<std::uint8_t>(number(1)); }
    std::uint16_t u16() { return static_cast<std::uint16_t>(number(2)); }
    std::uint32_t u32() { return number(4); }

private:
    std::uint32_t number(std::size_t size)
    {
        std::uint32_t value = 0;
        for(const std::uint8_t byte : take(size))
        {
            value = (value << 8U) | byte;
        }
        return value;
    }

    Bytes m_data;
    std::size_t m_offset = 0;
    bool m_ok = true;
};

} // namespace sniffer
