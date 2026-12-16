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
#include "logger.hpp"
#include "name_space.hpp"

#include <cstddef>
#include <cstdint>
#include <expected>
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
    std::string signAlgo;           ///< e.g. "ECDSA_P256".
    std::string certPem;            ///< responder certificate (PEM).
    std::string measurement;        ///< base64 measurement blocks, as
                                    ///< received (not decoded).
    std::vector<QuoteFrame> quotes; ///< parsed from the opaque data.
};

/** Reply of SPDMGetSignedMeasurements, as received from spdmd. */
struct SignedMeasurements
{
    std::string certPath;    ///< certificate object path
    std::string hashAlgo;    ///< e.g. "SHA256", "SHA384"
    std::string certPem;     ///< responder certificate (PEM)
    std::string measurement; ///< base64 of the measurement blocks + signature
    std::string signAlgo;    ///< e.g. "ECDSA_P256"
    std::string version;
    std::vector<uint8_t> opaqueData; ///< TPM quote frames
};

/** Header of one opaque-data entry (3 padding bytes are skipped on read). */
struct OpaqueDataHeader
{
    uint8_t count{};        ///< number of vendor ID + quote pairs.
    uint8_t registry{};     ///< SPDM registry identifier.
    uint8_t vendorIdSize{}; ///< length of each vendor ID.
    uint16_t quoteSize{};   ///< length of each quote.
};

/// Padding between the count and the registry fields.
constexpr size_t opaqueDataHeaderPadSize = 3;

/**
 * Sequential, bounds-checked reader over a raw byte buffer.
 *
 * Multi-byte integers are decoded explicitly as little-endian, so the result
 * does not depend on the byte order or the alignment of the host.
 */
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

    /**
     * Read an unsigned integer stored little-endian.
     *
     * @return the value, or std::nullopt if fewer than sizeof(T) bytes are
     *         left. Nothing is consumed on failure.
     */
    template <typename T>
        requires std::is_unsigned_v<T>
    std::optional<T> readLe()
    {
        if (data_.size() < sizeof(T))
        {
            return std::nullopt;
        }
        T value = 0;
        for (size_t i = 0; i < sizeof(T); ++i)
        {
            value =
                static_cast<T>(value | (static_cast<T>(data_[i]) << (8 * i)));
        }
        data_ = data_.subspan(sizeof(T));
        return value;
    }

    /**
     * Take the next @p n bytes.
     *
     * @return a view of the bytes, or std::nullopt if fewer than @p n bytes
     *         are left. Nothing is consumed on failure.
     */
    std::optional<std::span<const uint8_t>> take(size_t n)
    {
        if (data_.size() < n)
        {
            return std::nullopt;
        }
        auto bytes = data_.first(n);
        data_ = data_.subspan(n);
        return bytes;
    }

  private:
    std::span<const uint8_t> data_;
};

/**
 * Read one OpaqueDataHeader (8 bytes: count, 3 pad, registry, vendorIdSize,
 * quoteSize). The padding is skipped and its value is ignored.
 *
 * @return the header, or std::nullopt if it is truncated.
 */
inline std::optional<OpaqueDataHeader> readHeader(ByteReader& reader)
{
    auto count = reader.readLe<uint8_t>();
    if (!count || !reader.take(opaqueDataHeaderPadSize))
    {
        return std::nullopt;
    }
    auto registry = reader.readLe<uint8_t>();
    auto vendorIdSize = reader.readLe<uint8_t>();
    auto quoteSize = reader.readLe<uint16_t>();
    if (!registry || !vendorIdSize || !quoteSize)
    {
        return std::nullopt;
    }
    return OpaqueDataHeader{*count, *registry, *vendorIdSize, *quoteSize};
}

/** Lower-case hex string of @p bytes, for logging. */
inline std::string toHex(std::span<const uint8_t> bytes)
{
    std::string out;
    out.reserve(bytes.size() * 2);
    for (uint8_t byte : bytes)
    {
        out += std::format("{:02x}", byte);
    }
    return out;
}

/**
 * Split the opaque data into TPM quote frames.
 *
 * The opaque data is a sequence of entries:
 *   OpaqueDataSize (2, LE) | OpaqueDataHeader (8) |
 *   count x { VendorId (vendorIdSize) | Quote (quoteSize) }
 * An entry with a zero quoteSize carries no quote and is skipped.
 * Bytes left in an entry after its last vendor ID / quote pair are ignored
 * and a warning is logged.
 *
 * The opaque data of a signed measurement must carry at least one quote.
 * Empty opaque data, or data without any quote, is rejected so that a
 * measurement without a quote can never be mistaken for a valid one.
 *
 * @param opaqueData opaque data from spdmd.
 * @return the quote frames (never empty), or a description of why the opaque
 *         data is empty, truncated or inconsistent.
 */
inline std::expected<std::vector<QuoteFrame>, std::string> parseOpaqueData(
    std::span<const uint8_t> opaqueData)
{
    ByteReader reader{opaqueData};
    std::vector<QuoteFrame> quotes;

    for (size_t entry = 0; !reader.empty(); ++entry)
    {
        auto entrySize = reader.readLe<uint16_t>();
        if (!entrySize)
        {
            return std::unexpected(
                std::format("entry {}: truncated entry size", entry));
        }
        auto entryBytes = reader.take(*entrySize);
        if (!entryBytes)
        {
            return std::unexpected(
                std::format("entry {}: entry size {} exceeds the "
                            "remaining {} bytes",
                            entry, *entrySize, reader.size()));
        }

        ByteReader entryReader{*entryBytes};
        auto header = readHeader(entryReader);
        if (!header)
        {
            return std::unexpected(
                std::format("entry {}: truncated header", entry));
        }

        for (uint8_t i = 0; i < header->count; ++i)
        {
            auto vendorId = entryReader.take(header->vendorIdSize);
            auto quote = entryReader.take(header->quoteSize);
            if (!vendorId || !quote)
            {
                return std::unexpected(std::format(
                    "entry {}: truncated vendor ID or quote "
                    "(vendorIdSize {}, quoteSize {})",
                    entry, header->vendorIdSize, header->quoteSize));
            }
            if (quote->empty())
            {
                continue;
            }
            quotes.push_back({header->registry,
                              {vendorId->begin(), vendorId->end()},
                              {quote->begin(), quote->end()}});
            LOG_INFO("entry {} quote {}: registry {} vendorIdSize {} "
                     "quoteSize {}",
                     entry, i, header->registry, vendorId->size(),
                     quote->size());
            LOG_DEBUG("entry {} quote {}: vendorId {} quote {}", entry, i,
                      toHex(*vendorId), toHex(*quote));
        }
        if (!entryReader.empty())
        {
            LOG_WARNING("entry {}: ignoring {} unparsed byte(s) after the "
                        "last vendor ID / quote pair",
                        entry, entryReader.size());
        }
    }
    if (quotes.empty())
    {
        return std::unexpected(std::string("no TPM quote in the opaque data"));
    }
    return quotes;
}

/**
 * Build a Measurement from the reply returned by spdmd.
 *
 * Only the opaque data is parsed. The other fields are stored as received.
 *
 * @param reply the reply of SPDMGetSignedMeasurements.
 * @return the measurement, or a description of why the opaque data is
 *         rejected.
 */
inline std::expected<Measurement, std::string> parseMeasurement(
    SignedMeasurements reply)
{
    auto quotes = parseOpaqueData(reply.opaqueData);
    if (!quotes)
    {
        return std::unexpected(std::move(quotes.error()));
    }
    return Measurement{.version = std::move(reply.version),
                       .hashAlgo = std::move(reply.hashAlgo),
                       .signAlgo = std::move(reply.signAlgo),
                       .certPem = std::move(reply.certPem),
                       .measurement = std::move(reply.measurement),
                       .quotes = std::move(*quotes)};
}
} // namespace spdm_measurement_parser
} // namespace NSNAME
