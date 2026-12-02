#pragma once
#ifdef USE_SPDM_ATTESTATION
/**
 * @file spdm_measurement_validation.hpp
 * @brief Inline, header-only SPDM measurement validator
 *
 * Layer 0 – Base64 decode and SPDM DSP0274 measurement block parse. The
 *           per-PCR comparison using Esys_PCR_Read (libtss2-esys, in-process)
 *           is compiled out unless SPDM_VALIDATE_PCR_COMPARE is defined.
 * Layer 2 – TPM quote extraction from length-prefixed opaque-data frames +
 *           Esys_VerifySignature (in-process, no temp files, no subprocesses).
 */

#include <openssl/evp.h>
#include <tss2/tss2_esys.h>
#include <tss2/tss2_mu.h>
#include <tss2/tss2_tpm2_types.h>

#include <array>
#include <cstdint>
#include <cstring>
#include <format>
#include <span>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

// Shared logger, TPM / OpenSSL helpers (Esys RAII types, EVP_PKEY smart
// pointer) and utilities (hexDump, base64Decode)
#include "logger.hpp"
#include "tpm2_cert_manager.hpp"
#include "tpm_handles.hpp"
#include "utilities.hpp"

namespace spdm_validator
{

/**
 * @brief Enumerates the status of each validation step.
 */
enum class ValidationStatus
{
    Ok,                  ///< Step completed successfully.
    Base64DecodeError,   ///< Failed to decode the measurement string from
                         ///< Base64.
    MalformedBlock,      ///< SPDM measurement block has an invalid structure or
                         ///< length.
    UnsupportedHashAlgo, ///< Hash algorithm is not supported by OpenSSL or the
                         ///< local TPM.
    UnsupportedSignAlgo, ///< TPM quote signature algorithm or key type is not
                         ///< supported by OpenSSL or the local TPM.
    PcrOutOfRange, ///< Derived PCR register index exceeds the maximum allowed
                   ///< TPM PCR index.
    PcrReadError,  ///< Esys_PCR_Read failed to read a PCR value from the local
                   ///< TPM.
    PcrMismatch,   ///< Received PCR value does not match the local TPM PCR
                   ///< register value.
    CertInvalid,   ///< Responder certificate (certPem) is invalid or cannot be
                   ///< parsed.
    OpaqueDataMalformed,    ///< Opaque-data frame cannot be unmarshalled or
                            ///< parsed.
    QuoteMissing,           ///< No opaque data (TPM quote) was returned.
    QuoteVerifyError,       ///< Verification of the TPM quote via
                            ///< Esys_VerifySignature failed.
    QuoteNonceMismatch,     ///< Nonce inside the TPM quote does not match the
                            ///< expected value.
    QuotePcrDigestMismatch, ///< PCR digest in the quote differs from the local
                            ///< Esys_Quote digest.
};

/**
 * @brief Represents the PCR value comparison result.
 */
struct PcrComparison
{
    uint8_t measurementIndex{0}; ///< 1-based SPDM measurement block index.
    uint8_t pcrRegister{
        0};       ///< TPM PCR register index (derived as measurementIndex - 1).
    std::vector<uint8_t>
        received; ///< PCR digest received from the SPDM responder.
    std::vector<uint8_t> local; ///< Local PCR digest read from the local TPM.
    bool match{false}; ///< True if received and local digests are identical.
};

/**
 * @brief Consolidated validation report returned to the caller.
 */
struct ValidationReport
{
    std::vector<PcrComparison>
        pcrResults;           ///< PCR value comparison records (Layer 0).
    bool quoteValid{false};   ///< True if Layer 2 TPM quote signature verified.
    bool quotePcrDigestMatch{
        false};               ///< True if Layer 2 TPM quote PCR digest matched.
    bool overall{false};      ///< True only when all applicable layers pass.
    std::string errorMessage; ///< Semicolon-separated human-readable failure
                              ///< descriptions.
    std::vector<ValidationStatus>
        failures; ///< Complete list of failed validation step codes.

    /**
     * @brief Records a validation failure and appends its description.
     * @param s The failed validation status code.
     * @param detail Explanatory text for the failure.
     */
    void addFailure(ValidationStatus s, const std::string& detail)
    {
        failures.push_back(s);
        if (!errorMessage.empty())
        {
            errorMessage += "; ";
        }
        errorMessage += detail;
    }
};

/// Maximum usable TPM PCR index (PCR 0..23 on standard TPM 2.0).
inline constexpr uint8_t TPM2_MAX_PCR_INDEX = 23;

/**
 * @brief Converts a 1-based SPDM measurement block index to a 0-based TPM PCR
 * register index.
 * @param spdmIndex 1-based SPDM measurement index (1..24).
 * @return Derived 0-based PCR index (0..23).
 */
inline constexpr uint8_t spdmIndexToPcr(uint8_t spdmIndex)
{
    return static_cast<uint8_t>(spdmIndex - 1u);
}

namespace detail
{

// ESYS RAII helpers are shared with Tpm2CertManager (tpm2_cert_manager.hpp).
template <typename T>
using EsysPtr = NSNAME::Tpm2CertManager::EsysPtr<T>;

/**
 * @brief Layout matching the alignment of processMeasurementData quote headers.
 */
struct quoteDataHdr
{
    uint8_t count{}; ///< Total number of quote elements in this entry.
    std::array<uint8_t, 3> pad{}; ///< Alignment padding.
    uint8_t registry{};           ///< SPDM registry identifier.
    uint8_t VendorID{};           ///< Length of the vendor ID payload.
    uint16_t quoteSize{}; ///< Length of the quote payload (little-endian).
};

static_assert(sizeof(quoteDataHdr) == 8);

/**
 * @brief Sequential, bounds-checked memory reader for raw byte buffers.
 */
class byteReader
{
  public:
    explicit byteReader(std::span<const uint8_t> data) : data_(data) {}

    bool empty() const
    {
        return this->data_.empty();
    }
    size_t size() const
    {
        return this->data_.size();
    }

    template <typename T>
        requires std::is_trivially_copyable_v<T>
    bool read(T& out)
    {
        if (this->data_.size() < sizeof(T))
        {
            return false;
        }
        std::memcpy(&out, this->data_.data(), sizeof(T));
        this->data_ = this->data_.subspan(sizeof(T));
        return true;
    }

    bool take(size_t n, std::span<const uint8_t>& out)
    {
        if (this->data_.size() < n)
        {
            return false;
        }
        out = this->data_.first(n);
        this->data_ = this->data_.subspan(n);
        return true;
    }

  private:
    std::span<const uint8_t> data_{};
};

#ifdef SPDM_VALIDATE_PCR_COMPARE
/**
 * @brief Reads a single local PCR register value using Esys_PCR_Read.
 * @param esysCtx Initialized ESYS_CONTEXT.
 * @param tpmAlgId TPM Hash Algorithm ID (e.g. TPM2_ALG_SHA256).
 * @param pcrIndex PCR register number (0..23).
 * @param out Vector to receive the read PCR digest.
 * @return True if the read succeeded, false otherwise.
 */
inline bool readLocalPcr(ESYS_CONTEXT* esysCtx, TPMI_ALG_HASH tpmAlgId,
                         uint32_t pcrIndex, std::vector<uint8_t>& out)
{
    constexpr uint8_t PCR_SELECT_SIZE = 3;

    if (pcrIndex >= PCR_SELECT_SIZE * 8)
    {
        return false;
    }

    TPML_PCR_SELECTION selection{};
    selection.count = 1;
    selection.pcrSelections[0].hash = tpmAlgId;
    selection.pcrSelections[0].sizeofSelect = PCR_SELECT_SIZE;
    selection.pcrSelections[0].pcrSelect[pcrIndex / 8] =
        static_cast<uint8_t>(1u << (pcrIndex % 8));

    UINT32 updateCounter = 0;
    TPML_PCR_SELECTION* rawSelectionOut = nullptr;
    TPML_DIGEST* rawValues = nullptr;

    const TSS2_RC rc =
        Esys_PCR_Read(esysCtx, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
                      &selection, &updateCounter, &rawSelectionOut, &rawValues);

    EsysPtr<TPML_PCR_SELECTION> selectionOut{rawSelectionOut};
    EsysPtr<TPML_DIGEST> values{rawValues};

    if (rc != TSS2_RC_SUCCESS || !values || values->count == 0)
    {
        return false;
    }

    const auto& digest = values->digests[0];
    out.assign(digest.buffer, digest.buffer + digest.size);
    return true;
}
#endif // SPDM_VALIDATE_PCR_COMPARE

/**
 * @brief Generates a display-friendly label representing a PCR selection (e.g.
 * "PCR0,PCR1").
 * @param sel The TPML_PCR_SELECTION to convert.
 * @return String label.
 */
inline std::string pcrSelectionLabel(const TPML_PCR_SELECTION& sel)
{
    std::string label;
    for (UINT32 i = 0; i < sel.count && i < std::size(sel.pcrSelections); ++i)
    {
        const auto& s = sel.pcrSelections[i];
        for (size_t byte = 0;
             byte < s.sizeofSelect && byte < sizeof(s.pcrSelect); ++byte)
        {
            for (size_t bit = 0; bit < 8; ++bit)
            {
                if (!(s.pcrSelect[byte] & (1u << bit)))
                {
                    continue;
                }
                if (!label.empty())
                {
                    label += ',';
                }
                label += std::format("PCR{}", byte * 8 + bit);
            }
        }
    }
    return label.empty() ? "no PCR" : label;
}

/**
 * @brief Performs signature verification on a TPM quote.
 *
 * Uses the generic TPM helpers in Tpm2CertManager; the SPDM-specific report and
 * logging stay here.
 * @param esysCtx ESYS_CONTEXT.
 * @param certPem Peer certificate PEM.
 * @param attest Received TPM attestation buffer.
 * @param signature Received signature payload.
 * @param tag Trace identification string.
 * @param report Report object to modify.
 * @return True if signature is verified, false on failure.
 */
inline bool verifyQuoteSignature(
    ESYS_CONTEXT* esysCtx, const std::string& certPem,
    const TPM2B_ATTEST& attest, const TPMT_SIGNATURE& signature,
    const std::string& tag, ValidationReport& report)
{
    using Tpm = NSNAME::Tpm2CertManager;

    const TPMI_ALG_HASH hashAlg = Tpm::hashAlgFromSig(signature);
    const EVP_MD* hashMd = Tpm::tpmAlgToEvpMd(hashAlg);
    if (!hashMd)
    {
        LOG_ERROR("{}: unsupported hashAlg {:#x}", tag, hashAlg);
        report.addFailure(
            ValidationStatus::UnsupportedHashAlgo,
            std::format("{}: unsupported hash sigAlg=0x{:x} "
                        "hashAlg=0x{:x}",
                        tag, static_cast<uint32_t>(signature.sigAlg),
                        static_cast<uint32_t>(hashAlg)));
        return false;
    }

    auto pkey = NSNAME::getPublicKeyFromPem(certPem);
    if (!pkey)
    {
        LOG_ERROR("{}: public key load FAILED", tag);
        report.addFailure(ValidationStatus::CertInvalid,
                          "cannot extract public key from certPem (L2)");
        return false;
    }

    TPM2B_PUBLIC responderKey{};
    if (!Tpm::buildTpmPublic(pkey.get(), hashAlg, signature.sigAlg,
                             responderKey))
    {
        LOG_ERROR("{}: unsupported key type {} for Esys_LoadExternal", tag,
                  EVP_PKEY_base_id(pkey.get()));
        report.addFailure(ValidationStatus::UnsupportedSignAlgo,
                          "unsupported key type for Esys_LoadExternal");
        return false;
    }

    ESYS_TR keyHandle = ESYS_TR_NONE;
    TSS2_RC rc =
        Esys_LoadExternal(esysCtx, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
                          nullptr, &responderKey, ESYS_TR_RH_OWNER, &keyHandle);
    if (rc != TSS2_RC_SUCCESS)
    {
        LOG_ERROR("{}: Esys_LoadExternal FAILED rc={:#x}", tag, rc);
        report.addFailure(
            ValidationStatus::QuoteVerifyError,
            std::format("{}: Esys_LoadExternal rc=0x{:x}", tag, rc));
        return false;
    }

    TPM2B_DIGEST attestDigest{};
    unsigned int digestLen = 0;
    EVP_Digest(attest.attestationData, attest.size, attestDigest.buffer,
               &digestLen, hashMd, nullptr);
    attestDigest.size = static_cast<UINT16>(digestLen);

    TPMT_TK_VERIFIED* rawTicket = nullptr;
    rc = Esys_VerifySignature(esysCtx, keyHandle, ESYS_TR_NONE, ESYS_TR_NONE,
                              ESYS_TR_NONE, &attestDigest, &signature,
                              &rawTicket);
    EsysPtr<TPMT_TK_VERIFIED> ticket{rawTicket};
    Esys_FlushContext(esysCtx, keyHandle);

    if (rc != TSS2_RC_SUCCESS)
    {
        LOG_ERROR("{}: Validate Signature FAILED rc={:#x}  attest digest: {}",
                  tag, rc,
                  NSNAME::hexDump(attestDigest.buffer, attestDigest.size));
        report.addFailure(
            ValidationStatus::QuoteVerifyError,
            std::format("{}: Esys_VerifySignature rc=0x{:x}", tag, rc));
        return false;
    }
    LOG_INFO("{}: Validate Signature PASS", tag);
    return true;
}

/**
 * @brief Reads the public area of the key and selects a signature scheme.
 * @param esysCtx ESYS_CONTEXT.
 * @param keyTr ESYS_TR key reference.
 * @param scheme Structure to populate with the scheme.
 * @return TSS2_RC status code.
 */
inline TSS2_RC quoteSchemeForKey(ESYS_CONTEXT* esysCtx, ESYS_TR keyTr,
                                 TPMT_SIG_SCHEME& scheme)
{
    scheme = {};
    scheme.scheme = TPM2_ALG_NULL;

    TPM2B_PUBLIC* rawPublic = nullptr;
    const TSS2_RC rc =
        Esys_ReadPublic(esysCtx, keyTr, ESYS_TR_NONE, ESYS_TR_NONE,
                        ESYS_TR_NONE, &rawPublic, nullptr, nullptr);
    EsysPtr<TPM2B_PUBLIC> keyPublic{rawPublic};
    if (rc != TSS2_RC_SUCCESS || !keyPublic)
    {
        return rc != TSS2_RC_SUCCESS ? rc : TSS2_ESYS_RC_GENERAL_FAILURE;
    }

    const TPMT_PUBLIC& area = keyPublic->publicArea;
    if (area.type == TPM2_ALG_ECC &&
        area.parameters.eccDetail.scheme.scheme == TPM2_ALG_NULL)
    {
        scheme.scheme = TPM2_ALG_ECDSA;
        scheme.details.ecdsa.hashAlg = area.nameAlg;
    }
    else if (area.type == TPM2_ALG_RSA &&
             area.parameters.rsaDetail.scheme.scheme == TPM2_ALG_NULL)
    {
        scheme.scheme = TPM2_ALG_RSASSA;
        scheme.details.rsassa.hashAlg = area.nameAlg;
    }
    return TSS2_RC_SUCCESS;
}

/**
 * @brief Generates a local TPM quote and returns its PCR digest (Layer 2).
 * @param esysCtx ESYS_CONTEXT.
 * @param keyHandle Persistent TPM handle of the quote signing key.
 * @param pcrSelection Selected PCR registers.
 * @param tag Log identity prefix.
 * @param report Validation report to populate on error.
 * @param pcrDigest Structure to hold the output PCR digest.
 * @return True on success, false on failure.
 */
inline bool localQuotePcrDigest(
    ESYS_CONTEXT* esysCtx, TPM2_HANDLE keyHandle,
    const TPML_PCR_SELECTION& pcrSelection, const std::string& tag,
    ValidationReport& report, TPM2B_DIGEST& pcrDigest)
{
    ESYS_TR keyTr = ESYS_TR_NONE;
    TSS2_RC rc = Esys_TR_FromTPMPublic(esysCtx, keyHandle, ESYS_TR_NONE,
                                       ESYS_TR_NONE, ESYS_TR_NONE, &keyTr);
    if (rc != TSS2_RC_SUCCESS)
    {
        report.addFailure(ValidationStatus::QuoteVerifyError,
                          std::format("{}: signing key 0x{:x} not "
                                      "found rc=0x{:x}",
                                      tag, keyHandle, rc));
        return false;
    }

    struct KeyTrGuard
    {
        ESYS_CONTEXT* ctx = nullptr;
        ESYS_TR* tr = nullptr;

        KeyTrGuard(ESYS_CONTEXT* c, ESYS_TR* t) : ctx(c), tr(t) {}
        ~KeyTrGuard()
        {
            if (ctx && tr)
            {
                Esys_TR_Close(ctx, tr);
            }
        }
        KeyTrGuard(const KeyTrGuard&) = delete;
        KeyTrGuard& operator=(const KeyTrGuard&) = delete;
        KeyTrGuard(KeyTrGuard&&) = delete;
        KeyTrGuard& operator=(KeyTrGuard&&) = delete;
    } keyTrGuard{esysCtx, &keyTr};

    TPMT_SIG_SCHEME scheme{};
    rc = quoteSchemeForKey(esysCtx, keyTr, scheme);
    if (rc != TSS2_RC_SUCCESS)
    {
        report.addFailure(ValidationStatus::QuoteVerifyError,
                          std::format("{}: Esys_ReadPublic(0x{:x}) "
                                      "rc=0x{:x}",
                                      tag, keyHandle, rc));
        return false;
    }

    TPM2B_DATA qualifyingData{};
    TPM2B_ATTEST* rawAttest = nullptr;
    TPMT_SIGNATURE* rawSignature = nullptr;
    rc = Esys_Quote(esysCtx, keyTr, ESYS_TR_PASSWORD, ESYS_TR_NONE,
                    ESYS_TR_NONE, &qualifyingData, &scheme, &pcrSelection,
                    &rawAttest, &rawSignature);
    EsysPtr<TPM2B_ATTEST> localAttest{rawAttest};
    EsysPtr<TPMT_SIGNATURE> localSignature{rawSignature};

    if (rc != TSS2_RC_SUCCESS || !localAttest)
    {
        LOG_ERROR("{}: local Esys_Quote FAILED rc={:#x}  signingKey={:#x}", tag,
                  rc, keyHandle);
        report.addFailure(
            ValidationStatus::QuoteVerifyError,
            std::format("{}: Esys_Quote (local) rc=0x{:x}", tag, rc));
        return false;
    }

    TPMS_ATTEST localInfo{};
    size_t consumed = 0;
    rc = Tss2_MU_TPMS_ATTEST_Unmarshal(
        localAttest->attestationData, localAttest->size, &consumed, &localInfo);
    if (rc != TSS2_RC_SUCCESS)
    {
        LOG_ERROR("{}: local TPMS_ATTEST unmarshal FAILED rc={:#x}", tag, rc);
        report.addFailure(ValidationStatus::OpaqueDataMalformed,
                          std::format("{}: local TPMS_ATTEST unmarshal "
                                      "rc=0x{:x}",
                                      tag, rc));
        return false;
    }

    pcrDigest = localInfo.attested.quote.pcrDigest;
    LOG_INFO("{}: local quote OK  signingKey={:#x}", tag, keyHandle);
    return true;
}

/**
 * @brief Unmarshals and validates one quote entry from the SPDM opaque data.
 * @param esysCtx ESYS_CONTEXT.
 * @param certPem Peer certificate PEM.
 * @param quotePayload Received raw quote data.
 * @param opaqueTag Log identification tag.
 * @param report Report output.
 * @return True on success, false on failure.
 */
inline bool validateQuote(ESYS_CONTEXT* esysCtx, const std::string& certPem,
                          std::span<const uint8_t> quotePayload,
                          const std::string& opaqueTag,
                          ValidationReport& report)
{
    auto reportMalformed = [&](const char* what, TSS2_RC rc) {
        LOG_ERROR("{}: {} unmarshal FAILED rc={:#x}", opaqueTag, what, rc);
        report.addFailure(
            ValidationStatus::OpaqueDataMalformed,
            std::format("{}: {} unmarshal rc=0x{:x}", opaqueTag, what, rc));
        return false;
    };

    size_t consumed = 0;
    TPM2B_ATTEST attest{};
    TPMT_SIGNATURE signature{};
    TSS2_RC rc = Tss2_MU_TPM2B_ATTEST_Unmarshal(
        quotePayload.data(), quotePayload.size(), &consumed, &attest);
    if (rc != TSS2_RC_SUCCESS)
    {
        return reportMalformed("TPM2B_ATTEST", rc);
    }

    rc = Tss2_MU_TPMT_SIGNATURE_Unmarshal(
        quotePayload.data(), quotePayload.size(), &consumed, &signature);
    if (rc != TSS2_RC_SUCCESS)
    {
        return reportMalformed("TPMT_SIGNATURE", rc);
    }

    TPMS_ATTEST attestInfo{};
    size_t attestOffset = 0;
    rc = Tss2_MU_TPMS_ATTEST_Unmarshal(attest.attestationData, attest.size,
                                       &attestOffset, &attestInfo);
    if (rc != TSS2_RC_SUCCESS)
    {
        return reportMalformed("TPMS_ATTEST", rc);
    }

    const TPML_PCR_SELECTION& quotedPcrs = attestInfo.attested.quote.pcrSelect;
    const std::string pcrLabel = pcrSelectionLabel(quotedPcrs);
    const std::string tag = std::format("{} {}", opaqueTag, pcrLabel);

    LOG_INFO("{}: Validating TPM_ATTEST and TPM_SIGNATURE  attest={} bytes "
             "sigAlg={:#x}",
             tag, attest.size, signature.sigAlg);

    if (!verifyQuoteSignature(esysCtx, certPem, attest, signature, tag, report))
    {
        return false;
    }

    if (attestInfo.magic != TPM2_GENERATED_VALUE)
    {
        LOG_ERROR("{}: magic {:#x} != expected {:#x}", tag, attestInfo.magic,
                  TPM2_GENERATED_VALUE);
        report.addFailure(ValidationStatus::QuoteVerifyError,
                          std::format("{}: TPMS_ATTEST magic mismatch "
                                      "(not TPM-generated)",
                                      tag));
        return false;
    }
    if (attestInfo.type != TPM2_ST_ATTEST_QUOTE)
    {
        LOG_ERROR("{}: type {:#x} != TPM2_ST_ATTEST_QUOTE {:#x}", tag,
                  attestInfo.type, TPM2_ST_ATTEST_QUOTE);
        report.addFailure(
            ValidationStatus::QuoteVerifyError,
            std::format("{}: TPMS_ATTEST type=0x{:x} != "
                        "TPM2_ST_ATTEST_QUOTE",
                        tag, static_cast<uint32_t>(attestInfo.type)));
        return false;
    }
    LOG_INFO("{}: AK qualifiedSigner ({} bytes): {}", tag,
             attestInfo.qualifiedSigner.size,
             NSNAME::hexDump(attestInfo.qualifiedSigner.name,
                             attestInfo.qualifiedSigner.size));

    TPM2B_DIGEST localPcrDigest{};
    if (!localQuotePcrDigest(esysCtx, TPM_QUOTE_SIGNING_KEY_HANDLE, quotedPcrs,
                             tag, report, localPcrDigest))
    {
        return false;
    }

    const TPM2B_DIGEST& remotePcrDigest = attestInfo.attested.quote.pcrDigest;
    const bool digestsMatch =
        remotePcrDigest.size == localPcrDigest.size &&
        std::memcmp(remotePcrDigest.buffer, localPcrDigest.buffer,
                    localPcrDigest.size) == 0;

    LOG_INFO("Compare with local quote digest for {}: remote={} local={} -> {}",
             pcrLabel,
             NSNAME::hexDump(remotePcrDigest.buffer, remotePcrDigest.size),
             NSNAME::hexDump(localPcrDigest.buffer, localPcrDigest.size),
             digestsMatch ? "MATCH" : "MISMATCH");

    if (!digestsMatch)
    {
        report.addFailure(ValidationStatus::QuotePcrDigestMismatch,
                          std::format("{}: remote pcrDigest != local "
                                      "pcrDigest -> PCR state mismatch",
                                      tag));
        return false;
    }
    return true;
}

} // namespace detail

// ---------------------------------------------------------------------------
// SPDM measurement validator class
// ---------------------------------------------------------------------------
class SpdmMeasurementValidator
{
  public:
    SpdmMeasurementValidator() = default;
    ~SpdmMeasurementValidator() = default;

    SpdmMeasurementValidator(const SpdmMeasurementValidator&) = delete;
    SpdmMeasurementValidator& operator=(const SpdmMeasurementValidator&) =
        delete;
    SpdmMeasurementValidator(SpdmMeasurementValidator&&) = default;
    SpdmMeasurementValidator& operator=(SpdmMeasurementValidator&&) = default;

    /**
     * @brief Run the measurement validation (Layer 0 parse + Layer 2 quote).
     *
     * @param measurementB64 Base64 measurement blocks from spdmd.
     * @param opaqueData     Length-prefixed frames from spdmd.
     * @param certPem        PEM certificate from the SPDM responder.
     * @param hashAlgo       Hash algorithm string (e.g. "SHA256"); only used by
     *                       the optional PCR comparison.
     * @return               Populated ValidationReport.
     */
    [[nodiscard]] static inline ValidationReport validate(
        const std::string& measurementB64,
        const std::vector<uint8_t>& opaqueData, const std::string& certPem,
        [[maybe_unused]] const std::string& hashAlgo)
    {
        ValidationReport report;
        bool allPcrMatch = true;

        auto esysOwner = NSNAME::Tpm2CertManager::openEsysContext();
        ESYS_CONTEXT* esysCtx = esysOwner.get();

        std::vector<uint8_t> raw;
        if (!NSNAME::base64Decode(measurementB64, raw))
        {
            report.addFailure(ValidationStatus::Base64DecodeError,
                              "base64 decode of measurement failed");
            return report;
        }

        if (!parseMeasurementBlocks(raw, report))
        {
            return report;
        }

#ifdef SPDM_VALIDATE_PCR_COMPARE
        const uint16_t tpmAlg = spdmHashAlgoToTpmAlgId(hashAlgo);
        if (tpmAlg == 0)
        {
            report.addFailure(
                ValidationStatus::UnsupportedHashAlgo,
                std::format("unsupported hash algorithm '{}'", hashAlgo));
            return report;
        }

        if (report.pcrResults.empty())
        {
            report.addFailure(ValidationStatus::MalformedBlock,
                              "no DMTF measurement blocks to validate");
            return report;
        }

        if (!esysCtx)
        {
            report.addFailure(ValidationStatus::PcrReadError,
                              "ESYS_CONTEXT unavailable — cannot read PCRs");
            return report;
        }

        for (auto& pcr : report.pcrResults)
        {
            if (!detail::readLocalPcr(esysCtx, tpmAlg, pcr.pcrRegister,
                                      pcr.local))
            {
                report.addFailure(ValidationStatus::PcrReadError,
                                  std::format("Esys_PCR_Read failed for PCR {}",
                                              pcr.pcrRegister));
                pcr.match = false;
                allPcrMatch = false;
                continue;
            }

            pcr.match = (pcr.received == pcr.local);
            LOG_INFO("PCR{} (SPDM index {}): remote={} local={} -> {}",
                     pcr.pcrRegister, pcr.measurementIndex,
                     NSNAME::hexDump(pcr.received.data(), pcr.received.size()),
                     NSNAME::hexDump(pcr.local.data(), pcr.local.size()),
                     pcr.match ? "MATCH" : "MISMATCH");
            if (!pcr.match)
            {
                allPcrMatch = false;
                report.addFailure(
                    ValidationStatus::PcrMismatch,
                    std::format("PCR {} mismatch (SPDM index {})",
                                pcr.pcrRegister, pcr.measurementIndex));
            }
        }
#endif // SPDM_VALIDATE_PCR_COMPARE

        if (opaqueData.empty())
        {
            // The TPM quote is the only evidence validated, so a response
            // without one must be rejected.
            report.addFailure(ValidationStatus::QuoteMissing,
                              "no opaque data (TPM quote) returned");
        }
        else if (validateTpmQuote(opaqueData, certPem, esysCtx, report))
        {
            report.quoteValid = true;
            report.quotePcrDigestMatch = true;
        }

        report.overall = allPcrMatch && report.quoteValid &&
                         report.quotePcrDigestMatch;

#ifdef SPDM_VALIDATE_PCR_COMPARE
        for (const auto& pcr : report.pcrResults)
        {
            LOG_INFO("  PCR[{}] reg={} → {}", pcr.measurementIndex,
                     pcr.pcrRegister, pcr.match ? "MATCH" : "MISMATCH");
        }
#endif // SPDM_VALIDATE_PCR_COMPARE
        LOG_INFO("  TPM Quote → {}  PCR Digest → {}",
                 report.quoteValid ? "VALID" : "INVALID",
                 report.quotePcrDigestMatch ? "MATCH" : "MISMATCH");
        LOG_INFO("  Overall → {}{}", report.overall ? "VALID" : "INVALID",
                 report.overall ? ""
                                : std::format("  ({})", report.errorMessage));
        LOG_INFO("  ─────────────────────────────────────────────────");

        return report;
    }

  private:
    /**
     * @brief Parses individual SPDM measurement blocks from the raw stream.
     * @param raw Raw decoded SPDM measurement buffer.
     * @param report Report object to append parsed results and failures.
     * @return True if parsing succeeded, false if any block was malformed.
     */
    static inline bool parseMeasurementBlocks(const std::vector<uint8_t>& raw,
                                              ValidationReport& report)
    {
        detail::byteReader reader{raw};
        size_t blockCount = 0;
        bool allBlocksValid = true;

        for (; !reader.empty(); ++blockCount)
        {
            uint8_t index = 0;
            uint8_t spec = 0;
            uint16_t measSize = 0;
            std::span<const uint8_t> body;

            if (!reader.read(index) || !reader.read(spec) ||
                !reader.read(measSize) || !reader.take(measSize, body))
            {
                report.addFailure(ValidationStatus::MalformedBlock,
                                  std::format("block {}: truncated header or "
                                              "body (MeasurementSize {})",
                                              blockCount, measSize));
                return false;
            }

            if (spec != 0x01)
            {
                continue;
            }

            detail::byteReader bodyReader{body};
            uint8_t valueType = 0;
            uint16_t valueSize = 0;
            std::span<const uint8_t> value;

            if (!bodyReader.read(valueType) || !bodyReader.read(valueSize) ||
                !bodyReader.take(valueSize, value) || !bodyReader.empty())
            {
                report.addFailure(
                    ValidationStatus::MalformedBlock,
                    std::format("block {}: DMTFSpecMeasurementValue"
                                "Size {} inconsistent with "
                                "MeasurementSize {}",
                                blockCount, valueSize, measSize));
                return false;
            }

            const uint8_t pcr = spdmIndexToPcr(index);
            if (pcr > TPM2_MAX_PCR_INDEX)
            {
                report.addFailure(
                    ValidationStatus::PcrOutOfRange,
                    std::format("block {}: index {} → PCR {} "
                                "exceeds max {}",
                                blockCount, index, pcr, TPM2_MAX_PCR_INDEX));
                allBlocksValid = false;
                continue;
            }

            PcrComparison entry;
            entry.measurementIndex = index;
            entry.pcrRegister = pcr;
            entry.received.assign(value.begin(), value.end());
            report.pcrResults.push_back(std::move(entry));
        }

        if (blockCount == 0)
        {
            report.addFailure(ValidationStatus::MalformedBlock,
                              "no measurement blocks found in decoded buffer");
            return false;
        }
        return allBlocksValid;
    }

#ifdef SPDM_VALIDATE_PCR_COMPARE
    /**
     * @brief Translates an SPDM hash algorithm name string to the corresponding
     * TPM alg ID.
     * @param algo Hash algorithm name (e.g. "SHA256").
     * @return TPM algorithm ID.
     */
    static inline uint16_t spdmHashAlgoToTpmAlgId(const std::string& algo)
    {
        if (algo == "SHA256")
            return TPM2_ALG_SHA256;
        if (algo == "SHA384")
            return TPM2_ALG_SHA384;
        if (algo == "SHA512")
            return TPM2_ALG_SHA512;
        return 0;
    }
#endif // SPDM_VALIDATE_PCR_COMPARE

    /**
     * @brief Unmarshals and validates all TPM quotes within the SPDM opaque
     * data (Layer 2).
     * @param opaqueData Raw accumulated opaque-data buffer from spdmd.
     * @param certPem Peer certificate PEM.
     * @param esysCtx Initialized ESYS_CONTEXT.
     * @param report Report object to populate.
     * @return True if all parsed TPM quotes are valid and matched.
     */
    static inline bool validateTpmQuote(
        const std::vector<uint8_t>& opaqueData, const std::string& certPem,
        ESYS_CONTEXT* esysCtx, ValidationReport& report)
    {
        if (!esysCtx)
        {
            report.addFailure(
                ValidationStatus::QuoteVerifyError,
                "ESYS_CONTEXT unavailable for TPM quote validation");
            return false;
        }

        LOG_INFO("validateTpmQuote: ENTER  accumulatedOpaque={} bytes",
                 opaqueData.size());

        detail::byteReader accumulatedOpaque(opaqueData);
        size_t opaqueDataCount = 0;
        bool allQuotesValid = true;

        for (; !accumulatedOpaque.empty(); ++opaqueDataCount)
        {
            const std::string opaqueTag =
                std::format("Quote[{}]", opaqueDataCount);

            uint16_t opaqueDataSize = 0;
            std::span<const uint8_t> opaqueDataBytes;
            if (!accumulatedOpaque.read(opaqueDataSize))
            {
                report.addFailure(
                    ValidationStatus::OpaqueDataMalformed,
                    std::format("{}: truncated opaqueDataSize", opaqueTag));
                return false;
            }
            if (!accumulatedOpaque.take(opaqueDataSize, opaqueDataBytes))
            {
                report.addFailure(ValidationStatus::OpaqueDataMalformed,
                                  std::format("{}: opaqueDataSize={} extends "
                                              "beyond the remaining {} bytes",
                                              opaqueTag, opaqueDataSize,
                                              accumulatedOpaque.size()));
                return false;
            }

            detail::byteReader opaqueDataReader(opaqueDataBytes);
            detail::quoteDataHdr header{};
            if (!opaqueDataReader.read(header))
            {
                report.addFailure(
                    ValidationStatus::OpaqueDataMalformed,
                    std::format("{}: truncated quoteDataHdr", opaqueTag));
                return false;
            }
            LOG_INFO("{}: count={}  registry=0x{:02X}  VendorID={}  "
                     "quoteSize={}  opaqueDataSize={}",
                     opaqueTag, header.count, header.registry, header.VendorID,
                     header.quoteSize, opaqueDataSize);

            for (uint8_t quoteIdx = 0; quoteIdx < header.count; ++quoteIdx)
            {
                std::span<const uint8_t> vendorId;
                if (!opaqueDataReader.take(header.VendorID, vendorId))
                {
                    report.addFailure(
                        ValidationStatus::OpaqueDataMalformed,
                        std::format("{}: truncated vendor ID", opaqueTag));
                    return false;
                }
                if (!vendorId.empty())
                {
                    LOG_INFO("{}: VendorID: {}", opaqueTag,
                             NSNAME::hexDump(vendorId.data(), vendorId.size()));
                }

                std::span<const uint8_t> quotePayload;
                if (!opaqueDataReader.take(header.quoteSize, quotePayload))
                {
                    report.addFailure(
                        ValidationStatus::OpaqueDataMalformed,
                        std::format("{}: quoteSize={} but only {} "
                                    "bytes remain in the entry",
                                    opaqueTag, header.quoteSize,
                                    opaqueDataReader.size()));
                    return false;
                }
                if (quotePayload.empty())
                {
                    LOG_INFO("{}: quoteSize=0 — skip", opaqueTag);
                    continue;
                }

                LOG_INFO(
                    "{}: quote payload {} bytes: {}", opaqueTag,
                    quotePayload.size(),
                    NSNAME::hexDump(quotePayload.data(), quotePayload.size()));

                if (!detail::validateQuote(esysCtx, certPem, quotePayload,
                                           opaqueTag, report))
                {
                    allQuotesValid = false;
                }
            }
        }

        LOG_INFO("validateTpmQuote: EXIT  opaqueData entries={} overall={}",
                 opaqueDataCount, allQuotesValid ? "PASS" : "FAIL");
        return allQuotesValid;
    }
};

} // namespace spdm_validator
#endif // USE_SPDM_ATTESTATION
