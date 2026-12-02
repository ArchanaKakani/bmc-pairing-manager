#pragma once
#include "name_space.hpp"

#include <openssl/evp.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <format>
#include <limits>
#include <memory>
#include <ranges>
#include <span>
#include <string>
#include <vector>
namespace NSNAME
{
inline std::string toString(std::string_view vw)
{
    return {vw.data(), vw.length()};
}
inline auto stringSplitter(char c, int skip = 0)
{
    return std::views::split(c) | std::views::drop(skip) |
           std::views::transform([](auto&& sub) {
               return std::string_view(sub.begin(), sub.end());
           });
}
inline auto split(const std::string_view& input, char c, int skip = 0)
{
    auto vw = input | stringSplitter(c, skip);
    return std::vector(vw.begin(), vw.end());
}
inline auto join(const auto& input, char c)
{
    std::string result;
    for (auto v : input)
    {
        result += c + toString(v);
    }
    return result;
}
inline void replaced(const std::string& input, char c, char r, auto outiter)
{
    std::transform(begin(input), end(input), outiter,
                   [c, r](char ch) { return ch == c ? r : ch; });
}

/**
 * @brief Hex-encodes up to `maxBytes` of a byte buffer for logs.
 * @param buf Bytes to print.
 * @param maxBytes Maximum number of bytes to encode (default: 32).
 * @return Formatted hexadecimal string.
 */
inline std::string hexDump(std::span<const uint8_t> buf, size_t maxBytes = 32)
{
    std::string out;
    const size_t n = std::min(buf.size(), maxBytes);
    out.reserve(n * 3);
    for (size_t i = 0; i < n; ++i)
    {
        out += std::format("{:02x}{}", buf[i], (i + 1 < n) ? " " : "");
    }
    if (buf.size() > maxBytes)
    {
        out += std::format(" … ({} bytes total)", buf.size());
    }
    return out;
}

inline std::string hexDump(const uint8_t* buf, size_t len, size_t maxBytes = 32)
{
    if (buf == nullptr || len == 0)
    {
        return {};
    }
    return hexDump(std::span<const uint8_t>(buf, len), maxBytes);
}

/**
 * @brief Decode a Base64 string into raw bytes using OpenSSL EVP_Decode*.
 *
 * Whitespace and line breaks in the input are ignored.
 *
 * @param b64 Base64 encoded input.
 * @param out Receives the decoded bytes; cleared on failure.
 * @return true on success, false on empty/invalid input or allocation failure.
 */
inline bool base64Decode(const std::string& b64, std::vector<uint8_t>& out)
{
    out.clear();
    if (b64.empty() ||
        b64.size() > static_cast<size_t>(std::numeric_limits<int>::max()))
    {
        return false;
    }

    std::unique_ptr<EVP_ENCODE_CTX, decltype(&EVP_ENCODE_CTX_free)> ctx{
        EVP_ENCODE_CTX_new(), EVP_ENCODE_CTX_free};
    if (!ctx)
    {
        return false;
    }
    EVP_DecodeInit(ctx.get());

    // EVP_DecodeUpdate takes unsigned char*; copy rather than cast from char.
    const std::vector<unsigned char> input(b64.begin(), b64.end());

    // Decoded data is at most 3/4 of the input; add slack for partial groups.
    out.resize((input.size() / 4) * 3 + 3);
    int written = 0;
    if (EVP_DecodeUpdate(ctx.get(), out.data(), &written, input.data(),
                         static_cast<int>(input.size())) < 0)
    {
        out.clear();
        return false;
    }

    int tail = 0;
    const std::span<uint8_t> remaining =
        std::span<uint8_t>(out).subspan(static_cast<size_t>(written));
    if (EVP_DecodeFinal(ctx.get(), remaining.data(), &tail) < 0)
    {
        out.clear();
        return false;
    }
    out.resize(static_cast<size_t>(written) + static_cast<size_t>(tail));
    return true;
}

} // namespace NSNAME
