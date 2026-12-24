// SHA-256: FIPS 180-4. HMAC: RFC 2104. HKDF: RFC 5869. AES: FIPS 197. Initial keys: RFC 9001, section 5.2,
// and for version 2 RFC 9369, section 3.3.
//
// This is here only to undo the protection of Initial packets, whose keys are public. It takes no care of
// timing and must not be used to keep anything secret.

#include <algorithm>
#include <bit>
#include <span>
#include <string_view>
#include <vector>

#include "sniffer/protocols.hpp"

namespace sniffer
{

namespace
{

using Digest = std::array<std::uint8_t, 32>;
using Block = std::array<std::uint8_t, 16>;

constexpr std::size_t shaBlockSize = 64;

constexpr std::array<std::uint32_t, 64> shaConstants{
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

void hashBlock(std::array<std::uint32_t, 8>& state, Bytes block)
{
    std::array<std::uint32_t, 64> words{};
    Reader reader(block);
    std::generate_n(words.begin(), 16,
                    [&]
                    {
                        return reader.u32();
                    });
    for(std::size_t i = 16; i < words.size(); ++i)
    {
        const std::uint32_t a = words[i - 15];
        const std::uint32_t b = words[i - 2];
        words[i] = words[i - 16] + (std::rotr(a, 7) ^ std::rotr(a, 18) ^ (a >> 3U)) + words[i - 7] +
                   (std::rotr(b, 17) ^ std::rotr(b, 19) ^ (b >> 10U));
    }
    auto [a, b, c, d, e, f, g, h] = state;
    for(std::size_t i = 0; i < words.size(); ++i)
    {
        const std::uint32_t first = h + (std::rotr(e, 6) ^ std::rotr(e, 11) ^ std::rotr(e, 25)) +
                                    ((e & f) ^ (~e & g)) + shaConstants[i] + words[i];
        const std::uint32_t second =
            (std::rotr(a, 2) ^ std::rotr(a, 13) ^ std::rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
        h = g;
        g = f;
        f = e;
        e = d + first;
        d = c;
        c = b;
        b = a;
        a = first + second;
    }
    const std::array<std::uint32_t, 8> added{a, b, c, d, e, f, g, h};
    std::ranges::transform(state, added, state.begin(), std::plus());
}

Digest hmac(Bytes key, Bytes message)
{
    // Every key here is shorter than a block, so it need not be hashed first.
    const auto hashWithPad = [&](std::uint8_t pad, Bytes data)
    {
        std::vector<std::uint8_t> input(shaBlockSize, pad);
        std::ranges::transform(key, input, input.begin(), std::bit_xor());
        input.insert(input.end(), data.begin(), data.end());
        return sha256(input);
    };
    return hashWithPad(0x5C, hashWithPad(0x36, message));
}

/// HKDF-Expand-Label of TLS 1.3 without context. One round is enough for all lengths here.
template <std::size_t Size>
std::array<std::uint8_t, Size> expandLabel(const Digest& secret, std::string_view label)
{
    constexpr std::string_view prefix = "tls13 ";
    const std::size_t labelSize = prefix.size() + label.size();
    // Two bytes for the size, one for that of the label, the label, a zero for no context, the round.
    std::vector<std::uint8_t> info(3 + labelSize + 2);
    info[1] = Size;
    info[2] = static_cast<std::uint8_t>(labelSize);
    std::ranges::copy(label, std::ranges::copy(prefix, info.begin() + 3).out);
    info.back() = 1;
    const Digest digest = hmac(secret, info);
    std::array<std::uint8_t, Size> result{};
    std::copy_n(digest.begin(), Size, result.begin());
    return result;
}

/// Multiplication by x in the field of AES.
constexpr std::uint8_t twice(std::uint8_t value)
{
    const unsigned wide = value;
    return static_cast<std::uint8_t>((wide << 1U) ^ ((wide >> 7U) * 0x1BU));
}

/// The S-box, computed as FIPS 197 defines it: the inverse in the field, then an affine transformation.
constexpr std::array<std::uint8_t, 256> makeSubstitution()
{
    std::array<std::uint8_t, 256> table{};
    std::uint8_t p = 1;
    std::uint8_t q = 1;
    do
    {
        p = static_cast<std::uint8_t>(p ^ twice(p)); // times 3
        // Divided by 3, so that p * q stays 1.
        q = static_cast<std::uint8_t>(q ^ (q << 1U));
        q = static_cast<std::uint8_t>(q ^ (q << 2U));
        q = static_cast<std::uint8_t>(q ^ (q << 4U));
        q = static_cast<std::uint8_t>(q ^ ((q >> 7U) * 0x09U));
        table[p] = static_cast<std::uint8_t>(q ^ std::rotl(q, 1) ^ std::rotl(q, 2) ^ std::rotl(q, 3) ^
                                             std::rotl(q, 4) ^ 0x63U);
    } while(p != 1);
    table[0] = 0x63;
    return table;
}

constexpr std::array<std::uint8_t, 256> substitution = makeSubstitution();

void addKey(Block& state, const Block& key)
{
    std::ranges::transform(state, key, state.begin(), std::bit_xor());
}

void advanceKey(Block& key, std::uint8_t roundConstant)
{
    key[0] = static_cast<std::uint8_t>(key[0] ^ substitution[key[13]] ^ roundConstant);
    key[1] ^= substitution[key[14]];
    key[2] ^= substitution[key[15]];
    key[3] ^= substitution[key[12]];
    for(std::size_t i = 4; i < key.size(); ++i)
    {
        key[i] ^= key[i - 4];
    }
}

void substituteAndShift(Block& state)
{
    const Block before = state;
    for(std::size_t i = 0; i < state.size(); ++i)
    {
        state[i] = substitution[before[(i + 4 * (i % 4)) % state.size()]];
    }
}

void mixColumns(Block& state)
{
    for(std::size_t column = 0; column < state.size(); column += 4)
    {
        const std::span<std::uint8_t, 4> bytes(&state[column], 4);
        const std::uint8_t first = bytes[0];
        const auto all = static_cast<std::uint8_t>(bytes[0] ^ bytes[1] ^ bytes[2] ^ bytes[3]);
        for(std::size_t i = 0; i < 4; ++i)
        {
            const std::uint8_t next = i < 3 ? bytes[i + 1] : first;
            bytes[i] =
                static_cast<std::uint8_t>(bytes[i] ^ all ^ twice(static_cast<std::uint8_t>(bytes[i] ^ next)));
        }
    }
}

} // namespace

Digest sha256(Bytes data)
{
    std::array<std::uint32_t, 8> state{0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                       0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    // The message, a one bit, zeros up to eight bytes before the end of a block, and the length in bits.
    std::vector<std::uint8_t> padded(data.begin(), data.end());
    padded.push_back(0x80);
    padded.resize((padded.size() + 8 + shaBlockSize - 1) / shaBlockSize * shaBlockSize);
    const std::uint64_t bits = std::uint64_t{data.size()} * 8;
    for(std::size_t i = 0; i < 8; ++i)
    {
        padded[padded.size() - 1 - i] = static_cast<std::uint8_t>(bits >> (8 * i));
    }
    for(std::size_t start = 0; start < padded.size(); start += shaBlockSize)
    {
        hashBlock(state, Bytes(padded).subspan(start, shaBlockSize));
    }
    Digest digest{};
    for(std::size_t i = 0; i < digest.size(); ++i)
    {
        digest[i] = static_cast<std::uint8_t>(state[i / 4] >> (24 - i % 4 * 8));
    }
    return digest;
}

Block encryptAes128(const Block& key, const Block& block)
{
    constexpr int rounds = 10;
    Block state = block;
    Block roundKey = key;
    std::uint8_t roundConstant = 1;
    addKey(state, roundKey);
    for(int round = 1; round <= rounds; ++round)
    {
        substituteAndShift(state);
        if(round < rounds)
        {
            mixColumns(state);
        }
        advanceKey(roundKey, roundConstant);
        roundConstant = twice(roundConstant);
        addKey(state, roundKey);
    }
    return state;
}

QuicKeys deriveQuicKeys(std::uint32_t version, Bytes connectionId)
{
    static constexpr std::array<std::uint8_t, 20> salt1{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34,
                                                        0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8,
                                                        0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a};
    static constexpr std::array<std::uint8_t, 20> salt2{0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6,
                                                        0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26,
                                                        0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9};
    const bool first = version == 1;
    const Digest initial = hmac(first ? salt1 : salt2, connectionId);
    const auto client = expandLabel<32>(initial, "client in");
    return {.key = expandLabel<16>(client, first ? "quic key" : "quicv2 key"),
            .iv = expandLabel<12>(client, first ? "quic iv" : "quicv2 iv"),
            .headerProtection = expandLabel<16>(client, first ? "quic hp" : "quicv2 hp")};
}

} // namespace sniffer
