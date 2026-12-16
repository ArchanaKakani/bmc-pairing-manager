#pragma once
/**
 * @file spdm_measurement_parser.hpp
 * @brief Parses the opaque data returned by spdmd
 *        (SPDMGetSignedMeasurements).
 *
 * The opaque data carries the TPM quotes. parseOpaqueData() splits it into
 * quote frames. The other fields of the reply are kept as received in a
 * Measurement structure for the later validation steps.
 */
#include "name_space.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <format>
#include <optional>
#include <span>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

namespace NSNAME
{
namespace spdm_measurement_parser
{
/** One TPM quote taken from the opaque data. */
struct QuoteFrame
{
    uint8_t registry{0};           ///< SPDM registry identifier.
    std::vector<uint8_t> vendorId; ///< vendor ID, may be empty.
    std::vector<uint8_t> quote;    ///< TPM quote payload (not parsed here).
};

/** The measurement returned by spdmd. */
struct Measurement
{
    std::string version;            ///< SPDM version reported by spdmd.
    std::string hashAlgo;           ///< e.g. "SHA256", "SHA384".
    std::string certPem;            ///< responder certificate (PEM).
    std::string measurement;        ///< base64 measurement blocks, as
                                    ///< received (not decoded).
    std::vector<QuoteFrame> quotes; ///< parsed from the opaque data.
};

/** Header of one opaque-data entry. */
struct OpaqueDataHeader
{
    uint8_t count{};              ///< number of vendor ID + quote pairs.
    std::array<uint8_t, 3> pad{}; ///< alignment padding.
    uint8_t registry{};           ///< SPDM registry identifier.
    uint8_t vendorIdSize{};       ///< length of each vendor ID.
    uint16_t quoteSize{};         ///< length of each quote (little-endian).
};
static_assert(sizeof(OpaqueDataHeader) == 8);

/** Sequential, bounds-checked reader over a raw byte buffer. */
class ByteReader
{
  public:
    explicit ByteReader(std::span<const uint8_t> data) : data_(data) {}

    bool empty() const
    {
        return data_.empty();
    }

    size_t size() const
    {
        return data_.size();
    }

    template <typename T>
        requires std::is_trivially_copyable_v<T>
    bool read(T& out)
    {
        if (data_.size() < sizeof(T))
        {
            return false;
        }
        std::memcpy(&out, data_.data(), sizeof(T));
        data_ = data_.subspan(sizeof(T));
        return true;
    }

    bool take(size_t n, std::span<const uint8_t>& out)
    {
        if (data_.size() < n)
        {
            return false;
        }
        out = data_.first(n);
        data_ = data_.subspan(n);
        return true;
    }

  private:
    std::span<const uint8_t> data_;
};

/**
 * Split the opaque data into TPM quote frames.
 *
 * The opaque data is a sequence of entries:
 *   OpaqueDataSize (2, LE) | OpaqueDataHeader (8) |
 *   count x { VendorId (vendorIdSize) | Quote (quoteSize) }
 * An entry with a zero quoteSize carries no quote and is skipped.
 *
 * @param opaqueData opaque data from spdmd, may be empty.
 * @param error      receives a description when parsing fails.
 * @return the quote frames (empty for empty opaque data), or std::nullopt if
 *         an entry is truncated or inconsistent.
 */
inline std::optional<std::vector<QuoteFrame>> parseOpaqueData(
    std::span<const uint8_t> opaqueData, std::string& error)
{
    ByteReader reader{opaqueData};
    std::vector<QuoteFrame> quotes;

    for (size_t entry = 0; !reader.empty(); ++entry)
    {
        uint16_t entrySize = 0;
        std::span<const uint8_t> entryBytes;
        if (!reader.read(entrySize) || !reader.take(entrySize, entryBytes))
        {
            error = std::format("entry {}: entry size {} exceeds the "
                                "remaining {} bytes",
                                entry, entrySize, reader.size());
            return std::nullopt;
        }

        ByteReader entryReader{entryBytes};
        OpaqueDataHeader header;
        if (!entryReader.read(header))
        {
            error = std::format("entry {}: truncated header", entry);
            return std::nullopt;
        }

        for (uint8_t i = 0; i < header.count; ++i)
        {
            std::span<const uint8_t> vendorId;
            std::span<const uint8_t> quote;
            if (!entryReader.take(header.vendorIdSize, vendorId) ||
                !entryReader.take(header.quoteSize, quote))
            {
                error =
                    std::format("entry {}: truncated vendor ID or quote "
                                "(vendorIdSize {}, quoteSize {})",
                                entry, header.vendorIdSize, header.quoteSize);
                return std::nullopt;
            }
            if (quote.empty())
            {
                continue;
            }
            quotes.push_back({header.registry,
                              {vendorId.begin(), vendorId.end()},
                              {quote.begin(), quote.end()}});
        }
    }
    return quotes;
}

/**
 * Build a Measurement from the fields returned by spdmd.
 *
 * Only the opaque data is parsed. The other fields are stored as received.
 *
 * @param measurement base64 measurement blocks from spdmd.
 * @param opaqueData  opaque data (TPM quote frames), may be empty.
 * @param certPem     responder certificate (PEM).
 * @param hashAlgo    SPDM base hash algorithm.
 * @param version     SPDM version.
 * @param error       receives a description when parsing fails.
 * @return the measurement, or std::nullopt if the opaque data is malformed.
 */
inline std::optional<Measurement> parseMeasurement(
    std::string measurement, const std::vector<uint8_t>& opaqueData,
    std::string certPem, std::string hashAlgo, std::string version,
    std::string& error)
{
    auto quotes = parseOpaqueData(opaqueData, error);
    if (!quotes)
    {
        return std::nullopt;
    }
    return Measurement{std::move(version), std::move(hashAlgo),
                       std::move(certPem), std::move(measurement),
                       std::move(*quotes)};
}
} // namespace spdm_measurement_parser
} // namespace NSNAME
