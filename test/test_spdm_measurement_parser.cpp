/**
 * @file test_spdm_measurement_parser.cpp
 * @brief Unit tests for spdm_measurement_parser.hpp
 *
 * The tests assert the security expectations of the parser:
 * - opaque data without any TPM quote is rejected,
 * - truncated or inconsistent data is rejected and never read out of bounds,
 * - multi-byte fields are decoded as little-endian,
 * - the header padding is skipped and its value is ignored,
 * - the other reply fields are kept as received.
 */

#include <gtest/gtest.h>

#define NSNAME TestNamespace
#include "../src/spdm_measurement_parser.hpp"

#include <array>
#include <cstdint>
#include <vector>

using namespace TestNamespace::spdm_measurement_parser;

namespace
{
using Bytes = std::vector<uint8_t>;
using Padding = std::array<uint8_t, 3>;

/**
 * Build one opaque-data entry:
 *   size (2, LE) | count | pad (3) | registry | vendorIdSize | quoteSize (2,
 * LE) | count x { vendorId | quote }
 */
Bytes makeEntry(uint8_t count, uint8_t registry, const Bytes& vendorId,
                const Bytes& quote, Padding pad = {0, 0, 0})
{
    Bytes body{count,
               pad[0],
               pad[1],
               pad[2],
               registry,
               static_cast<uint8_t>(vendorId.size()),
               static_cast<uint8_t>(quote.size() & 0xff),
               static_cast<uint8_t>(quote.size() >> 8)};
    for (uint8_t i = 0; i < count; ++i)
    {
        body.insert(body.end(), vendorId.begin(), vendorId.end());
        body.insert(body.end(), quote.begin(), quote.end());
    }
    Bytes entry{static_cast<uint8_t>(body.size() & 0xff),
                static_cast<uint8_t>(body.size() >> 8)};
    entry.insert(entry.end(), body.begin(), body.end());
    return entry;
}

Bytes concat(Bytes a, const Bytes& b)
{
    a.insert(a.end(), b.begin(), b.end());
    return a;
}
} // namespace

// ---- Quotes are required -------------------------------------------------

TEST(ParseOpaqueData, EmptyOpaqueDataIsRejected)
{
    auto result = parseOpaqueData({});
    ASSERT_FALSE(result.has_value());
    EXPECT_NE(result.error().find("no TPM quote"), std::string::npos);
}

TEST(ParseOpaqueData, EntryWithoutQuoteIsRejected)
{
    // A zero quoteSize carries no quote; nothing is left to validate.
    auto result = parseOpaqueData(makeEntry(1, 3, {0xAA}, {}));
    ASSERT_FALSE(result.has_value());
    EXPECT_NE(result.error().find("no TPM quote"), std::string::npos);
}

// ---- Valid data ----------------------------------------------------------

TEST(ParseOpaqueData, SingleQuote)
{
    auto result = parseOpaqueData(makeEntry(1, 7, {0xAA, 0xBB}, {1, 2, 3}));
    ASSERT_TRUE(result.has_value());
    ASSERT_EQ(result->size(), 1U);
    EXPECT_EQ((*result)[0].registry, 7);
    EXPECT_EQ((*result)[0].vendorId, (Bytes{0xAA, 0xBB}));
    EXPECT_EQ((*result)[0].quote, (Bytes{1, 2, 3}));
}

TEST(ParseOpaqueData, SeveralEntriesAndPairs)
{
    // Entry 1 holds two pairs, entry 2 holds one.
    auto data =
        concat(makeEntry(2, 1, {0x01}, {1}), makeEntry(1, 2, {0x02}, {2, 2}));
    auto result = parseOpaqueData(data);
    ASSERT_TRUE(result.has_value());
    ASSERT_EQ(result->size(), 3U);
    EXPECT_EQ((*result)[0].registry, 1);
    EXPECT_EQ((*result)[1].registry, 1);
    EXPECT_EQ((*result)[2].registry, 2);
    EXPECT_EQ((*result)[2].quote, (Bytes{2, 2}));
}

TEST(ParseOpaqueData, QuoteSizeIsLittleEndian)
{
    // 0x0102 = 258 bytes; a big-endian decode would give 0x0201 = 513.
    Bytes quote(258, 0x5A);
    auto result = parseOpaqueData(makeEntry(1, 1, {}, quote));
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ((*result)[0].quote.size(), 258U);
}

// ---- Header padding ------------------------------------------------------

TEST(ParseOpaqueData, PaddingValueIsIgnored)
{
    // Non-zero padding must neither change the fields that follow it nor
    // make the entry invalid.
    auto zero = parseOpaqueData(makeEntry(1, 7, {0xAA}, {1, 2, 3}));
    auto nonZero =
        parseOpaqueData(makeEntry(1, 7, {0xAA}, {1, 2, 3}, {0xFF, 0xEE, 0xDD}));
    ASSERT_TRUE(zero.has_value());
    ASSERT_TRUE(nonZero.has_value());
    ASSERT_EQ(nonZero->size(), 1U);
    EXPECT_EQ((*nonZero)[0].registry, (*zero)[0].registry);
    EXPECT_EQ((*nonZero)[0].vendorId, (*zero)[0].vendorId);
    EXPECT_EQ((*nonZero)[0].quote, (*zero)[0].quote);
}

TEST(ParseOpaqueData, HeaderShorterThanEightBytesIsRejected)
{
    // Cut the header after every byte: 0 and 1 end before the padding,
    // 2 to 4 end inside the padding, 5 to 7 end after it.
    for (uint8_t headerBytes = 0; headerBytes < 8; ++headerBytes)
    {
        Bytes data{headerBytes, 0};
        data.insert(data.end(), headerBytes, 0x01);
        auto result = parseOpaqueData(data);
        ASSERT_FALSE(result.has_value()) << "headerBytes " << +headerBytes;
        EXPECT_NE(result.error().find("truncated header"), std::string::npos)
            << "headerBytes " << +headerBytes;
    }
}

// ---- Truncated or inconsistent data --------------------------------------

TEST(ParseOpaqueData, TruncatedEntrySizeIsRejected)
{
    EXPECT_FALSE(parseOpaqueData(Bytes{0x08}).has_value());
}

TEST(ParseOpaqueData, EntrySizeBeyondBufferIsRejected)
{
    auto data = makeEntry(1, 1, {0x01}, {1, 2, 3});
    data.pop_back();
    EXPECT_FALSE(parseOpaqueData(data).has_value());
}

TEST(ParseOpaqueData, QuoteLongerThanEntryIsRejected)
{
    // Header claims quoteSize 100 but the entry holds only 2 bytes of quote.
    Bytes data{10, 0, 1, 0, 0, 0, 1, 0, 100, 0, 0xAA, 0xBB};
    auto result = parseOpaqueData(data);
    ASSERT_FALSE(result.has_value());
    EXPECT_NE(result.error().find("truncated vendor ID or quote"),
              std::string::npos);
}

TEST(ParseOpaqueData, UnparsedBytesInsideEntryAreIgnored)
{
    // The entry size covers one extra byte after the only pair. The byte is
    // ignored (a warning is logged) and the quote is still returned.
    auto data = makeEntry(1, 1, {0x01}, {1, 2});
    data.push_back(0xFF);
    data[0] = static_cast<uint8_t>(data[0] + 1);
    auto result = parseOpaqueData(data);
    ASSERT_TRUE(result.has_value());
    ASSERT_EQ(result->size(), 1U);
    EXPECT_EQ((*result)[0].quote, (Bytes{1, 2}));
}

// ---- parseMeasurement ----------------------------------------------------

TEST(ParseMeasurement, KeepsFieldsAndQuotes)
{
    SignedMeasurements reply{
        .certPath = "/path",
        .hashAlgo = "SHA384",
        .certPem = "PEM",
        .measurement = "BASE64",
        .signAlgo = "ECDSA_P256",
        .version = "1.2",
        .opaqueData = makeEntry(1, 4, {0x01}, {7, 7})};
    auto result = parseMeasurement(std::move(reply));
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->version, "1.2");
    EXPECT_EQ(result->hashAlgo, "SHA384");
    EXPECT_EQ(result->signAlgo, "ECDSA_P256");
    EXPECT_EQ(result->certPem, "PEM");
    EXPECT_EQ(result->measurement, "BASE64");
    ASSERT_EQ(result->quotes.size(), 1U);
    EXPECT_EQ(result->quotes[0].quote, (Bytes{7, 7}));
}

TEST(ParseMeasurement, RejectsOpaqueDataWithoutQuote)
{
    SignedMeasurements reply{
        .certPath = "/path",
        .hashAlgo = "SHA256",
        .certPem = "PEM",
        .measurement = "BASE64",
        .signAlgo = "ECDSA_P256",
        .version = "1.2",
        .opaqueData = {}};
    auto result = parseMeasurement(std::move(reply));
    ASSERT_FALSE(result.has_value());
    EXPECT_NE(result.error().find("no TPM quote"), std::string::npos);
}
