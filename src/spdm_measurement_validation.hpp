#pragma once
#ifdef USE_SPDM_ATTESTATION
/**
 * @file spdm_measurement_validation.hpp
 * @brief Inline, header-only pluggable SPDM measurement validator using lg2
 * logging.
 *
 * Combines types, declaration, and implementation into a single header
 * with no external shared-library linking requirements.
 *
 * Layer 0 – Base64 decode, SPDM DSP0274 measurement block parse, per-PCR
 *           comparison using Esys_PCR_Read (libtss2-esys, in-process).
 * Layer 1 – SPDM transcript signature verification via EVP_DigestVerify*.
 * Layer 2 – TPM quote extraction from length-prefixed opaque-data frames +
 *           Esys_VerifySignature (in-process, no temp files, no subprocesses).
 */

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <format>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

// OpenSSL Headers
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

// TPM2 Software Stack Headers
#include <tss2/tss2_esys.h>
#include <tss2/tss2_mu.h>
#include <tss2/tss2_tpm2_types.h>

// OpenBMC lg2 Logging
#include <phosphor-logging/lg2.hpp>

// Shared TPM / OpenSSL helpers (Esys RAII types, EVP_PKEY/BIO smart pointers)
#include "tpm2_cert_manager.hpp"

namespace spdm_validator
{

/**
 * @brief Enumerates the status of each validation step.
 */
enum class ValidationStatus
{
    Ok,                ///< Step completed successfully.
    Base64DecodeError, ///< Failed to decode the signed-measurement string from
                       ///< Base64.
    MalformedBlock,    ///< SPDM measurement block has an invalid structure or
                       ///< length.
    UnsupportedHashAlgo, ///< Hash algorithm is not supported by OpenSSL or the
                         ///< local TPM.
    UnsupportedSignAlgo, ///< Signature algorithm is not supported by OpenSSL or
                         ///< the local TPM.
    PcrOutOfRange, ///< Derived PCR register index exceeds the maximum allowed
                   ///< TPM PCR index.
    PcrReadError,  ///< Esys_PCR_Read failed to read a PCR value from the local
                   ///< TPM.
    PcrMismatch,   ///< Received PCR value does not match the local TPM PCR
                   ///< register value.
    CertInvalid,   ///< Responder certificate (certPem) is invalid or cannot be
                   ///< parsed.
    SignatureInvalid,    ///< Certificate key type or signature algorithm check
                         ///< failed.
    OpaqueDataMalformed, ///< Opaque-data frame cannot be unmarshalled or
                         ///< parsed.
    QuoteVerifyError,    ///< Verification of the TPM quote via
                         ///< Esys_VerifySignature failed.
    QuoteNonceMismatch,  ///< Nonce inside the TPM quote does not match the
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
        pcrResults;             ///< PCR value comparison records (Layer 0).
    bool signatureValid{false}; ///< True if Layer 1 validation passed.
    bool quoteValid{true};    ///< True if Layer 2 TPM quote signature verified.
    bool quotePcrDigestMatch{
        true};                ///< True if Layer 2 TPM quote PCR digest matched.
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

template <typename T, void (*D)(T*)>
using ssl_ptr = std::unique_ptr<T, decltype(D)>;
using EVPMDCtxPtr = ssl_ptr<EVP_MD_CTX, EVP_MD_CTX_free>;

inline EVPMDCtxPtr makeMDCtx()
{
    return {EVP_MD_CTX_new(), EVP_MD_CTX_free};
}

/**
 * @brief Decodes a single base64 character to its corresponding 6-bit value.
 * @param c Base64 character.
 * @return Value between 0 and 63, or -1 if the character is invalid.
 */
inline int b64Val(char c)
{
    if (c >= 'A' && c <= 'Z')
        return c - 'A';
    if (c >= 'a' && c <= 'z')
        return c - 'a' + 26;
    if (c >= '0' && c <= '9')
        return c - '0' + 52;
    if (c == '+')
        return 62;
    if (c == '/')
        return 63;
    return -1;
}

/**
 * @brief Hex-encodes up to `maxBytes` of a byte buffer for logs.
 * @param buf Pointer to the byte array.
 * @param len Number of bytes to print.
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

/**
 * @brief Maps a TPM hash algorithm ID to an OpenSSL EVP_MD pointer.
 * @param algId TPM hash algorithm ID.
 * @return OpenSSL digest object, or nullptr if unsupported.
 */
inline const EVP_MD* tpmAlgToEvpMd(TPMI_ALG_HASH algId)
{
    switch (algId)
    {
        case TPM2_ALG_SHA256:
            return EVP_sha256();
        case TPM2_ALG_SHA384:
            return EVP_sha384();
        case TPM2_ALG_SHA512:
            return EVP_sha512();
        default:
            return nullptr;
    }
}

/**
 * @brief Identifies the hash algorithm nested inside a TPMT_SIGNATURE object.
 * @param sig TPMT_SIGNATURE object.
 * @return Hash algorithm ID.
 */
inline TPMI_ALG_HASH hashAlgFromSig(const TPMT_SIGNATURE& sig)
{
    switch (sig.sigAlg)
    {
        case TPM2_ALG_ECDSA:
            return sig.signature.ecdsa.hash;
        case TPM2_ALG_RSASSA:
            return sig.signature.rsassa.hash;
        case TPM2_ALG_RSAPSS:
            return sig.signature.rsapss.hash;
        default:
            return TPM2_ALG_NULL;
    }
}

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
 * @brief Extracts the public key structure from a PEM certificate or public key
 * string.
 * @param pem Public key or certificate PEM string.
 * @return Smart pointer wrapping EVP_PKEY, or empty on failure.
 */
inline NSNAME::EVP_PKEYPtr loadPubKeyFromPem(const std::string& pem)
{
    auto bio = NSNAME::makeBIOPtr(
        BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())));
    if (!bio)
    {
        return NSNAME::makeEVPPKeyPtr(nullptr);
    }

    EVP_PKEY* key = nullptr;
    X509* cert = nullptr;
    X509* last = nullptr;
    while ((cert = PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr)) !=
           nullptr)
    {
        if (last)
        {
            X509_free(last);
        }
        last = cert;
    }
    if (last)
    {
        key = X509_get_pubkey(last);
        X509_free(last);
    }
    else
    {
        BIO_reset(bio.get());
        key = PEM_read_bio_PUBKEY(bio.get(), nullptr, nullptr, nullptr);
    }
    return NSNAME::makeEVPPKeyPtr(key);
}

/**
 * @brief Formulates a TPM2B_PUBLIC template to load an external public key into
 * the TPM.
 * @param pkey Loaded public key.
 * @param hashAlg Cryptographic hash algorithm ID.
 * @param sigAlg Cryptographic signature algorithm ID.
 * @param out TPM2B_PUBLIC template structure to populate.
 * @return True on success, false on unsupported types.
 */
inline bool buildTpmPublic(EVP_PKEY* pkey, TPMI_ALG_HASH hashAlg,
                           TPM2_ALG_ID sigAlg, TPM2B_PUBLIC& out)
{
    using BigNumPtr = std::unique_ptr<BIGNUM, decltype(&BN_free)>;

    out = {};
    TPMT_PUBLIC& area = out.publicArea;
    area.nameAlg = hashAlg;
    area.objectAttributes = TPMA_OBJECT_SIGN_ENCRYPT | TPMA_OBJECT_USERWITHAUTH;

    const int keyType = EVP_PKEY_base_id(pkey);
    const int keyBits = EVP_PKEY_bits(pkey);

    if (keyType == EVP_PKEY_EC)
    {
        area.type = TPM2_ALG_ECC;
        auto& ecc = area.parameters.eccDetail;
        ecc.symmetric.algorithm = TPM2_ALG_NULL;
        ecc.scheme.scheme = TPM2_ALG_ECDSA;
        ecc.scheme.details.ecdsa.hashAlg = hashAlg;
        ecc.kdf.scheme = TPM2_ALG_NULL;
        if (keyBits <= 256)
            ecc.curveID = TPM2_ECC_NIST_P256;
        else if (keyBits <= 384)
            ecc.curveID = TPM2_ECC_NIST_P384;
        else
            ecc.curveID = TPM2_ECC_NIST_P521;

        const EC_KEY* ecKey = EVP_PKEY_get0_EC_KEY(pkey);
        const EC_POINT* point = EC_KEY_get0_public_key(ecKey);
        const EC_GROUP* group = EC_KEY_get0_group(ecKey);
        BigNumPtr x{BN_new(), &BN_free};
        BigNumPtr y{BN_new(), &BN_free};
        EC_POINT_get_affine_coordinates_GFp(group, point, x.get(), y.get(),
                                            nullptr);
        auto& pub = area.unique.ecc;
        pub.x.size = static_cast<UINT16>(BN_bn2bin(x.get(), pub.x.buffer));
        pub.y.size = static_cast<UINT16>(BN_bn2bin(y.get(), pub.y.buffer));
        lg2::info("responder pubkey X: {PUBKEY_X}", "PUBKEY_X",
                  hexDump(pub.x.buffer, pub.x.size, 66));
        lg2::info("responder pubkey Y: {PUBKEY_Y}", "PUBKEY_Y",
                  hexDump(pub.y.buffer, pub.y.size, 66));
        return true;
    }

    if (keyType == EVP_PKEY_RSA)
    {
        area.type = TPM2_ALG_RSA;
        auto& rsa = area.parameters.rsaDetail;
        rsa.scheme.scheme =
            (sigAlg == TPM2_ALG_RSAPSS) ? TPM2_ALG_RSAPSS : TPM2_ALG_RSASSA;
        rsa.scheme.details.rsassa.hashAlg = hashAlg;
        rsa.keyBits = static_cast<UINT16>(keyBits);
        rsa.exponent = 0;

        const BIGNUM* modulus = RSA_get0_n(EVP_PKEY_get0_RSA(pkey));
        auto& pub = area.unique.rsa;
        pub.size = static_cast<UINT16>(BN_bn2bin(modulus, pub.buffer));
        return true;
    }

    return false;
}

/**
 * @brief Performs signature verification on a TPM quote.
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
    const TPMI_ALG_HASH hashAlg = hashAlgFromSig(signature);
    const EVP_MD* hashMd = nullptr;
    hashMd = tpmAlgToEvpMd(hashAlg);
    if (!hashMd)
    {
        lg2::error("{TAG}: unsupported hashAlg {HASH_ALG}", "TAG", tag,
                   "HASH_ALG", lg2::hex, hashAlg);
        report.addFailure(
            ValidationStatus::UnsupportedHashAlgo,
            std::format("{}: unsupported hash sigAlg=0x{:x} "
                        "hashAlg=0x{:x}",
                        tag, static_cast<uint32_t>(signature.sigAlg),
                        static_cast<uint32_t>(hashAlg)));
        return false;
    }

    auto pkey = loadPubKeyFromPem(certPem);
    if (!pkey)
    {
        lg2::error("{TAG}: public key load FAILED", "TAG", tag);
        report.addFailure(ValidationStatus::CertInvalid,
                          "cannot extract public key from certPem (L2)");
        return false;
    }

    TPM2B_PUBLIC responderKey{};
    if (!buildTpmPublic(pkey.get(), hashAlg, signature.sigAlg, responderKey))
    {
        lg2::error(
            "{TAG}: unsupported key type {KEY_TYPE} for Esys_LoadExternal",
            "TAG", tag, "KEY_TYPE", EVP_PKEY_base_id(pkey.get()));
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
        lg2::error("{TAG}: Esys_LoadExternal FAILED rc={RC}", "TAG", tag, "RC",
                   lg2::hex, rc);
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

    TPMT_TK_VERIFIED* ticket = nullptr;
    rc = Esys_VerifySignature(esysCtx, keyHandle, ESYS_TR_NONE, ESYS_TR_NONE,
                              ESYS_TR_NONE, &attestDigest, &signature, &ticket);
    Esys_FlushContext(esysCtx, keyHandle);
    Esys_Free(ticket);

    if (rc != TSS2_RC_SUCCESS)
    {
        lg2::error(
            "{TAG}: Validate Signature FAILED rc={RC}  attest digest: {DIGEST}",
            "TAG", tag, "RC", lg2::hex, rc, "DIGEST",
            hexDump(attestDigest.buffer, attestDigest.size));
        report.addFailure(
            ValidationStatus::QuoteVerifyError,
            std::format("{}: Esys_VerifySignature rc=0x{:x}", tag, rc));
        return false;
    }
    lg2::info("{TAG}: Validate Signature PASS", "TAG", tag);
    return true;
}

/**
 * @brief Maps slot ID to the persistent TPM quote signing key (AK) handle.
 * @param slotId SPDM slot ID (0 or 1).
 * @param handle Target TPM handle to write.
 * @return True on valid slot ID, false otherwise.
 */
inline bool signingKeyHandleForSlot(uint8_t slotId, TPM2_HANDLE& handle)
{
    constexpr TPM2_HANDLE slotSigningKeyHandle = 0x81000001;
    if (slotId > 1)
    {
        return false;
    }
    handle = slotSigningKeyHandle;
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
 * @param slotId SPDM slot ID.
 * @param pcrSelection Selected PCR registers.
 * @param tag Log identity prefix.
 * @param report Validation report to populate on error.
 * @param pcrDigest Structure to hold the output PCR digest.
 * @return True on success, false on failure.
 */
inline bool localQuotePcrDigest(
    ESYS_CONTEXT* esysCtx, uint8_t slotId,
    const TPML_PCR_SELECTION& pcrSelection, const std::string& tag,
    ValidationReport& report, TPM2B_DIGEST& pcrDigest)
{
    TPM2_HANDLE keyHandle = 0;
    if (!signingKeyHandleForSlot(slotId, keyHandle))
    {
        report.addFailure(ValidationStatus::QuoteVerifyError,
                          std::format("{}: invalid slotId {} (expected 0 or 1)",
                                      tag, slotId));
        return false;
    }

    ESYS_TR keyTr = ESYS_TR_NONE;
    TSS2_RC rc = Esys_TR_FromTPMPublic(esysCtx, keyHandle, ESYS_TR_NONE,
                                       ESYS_TR_NONE, ESYS_TR_NONE, &keyTr);
    if (rc != TSS2_RC_SUCCESS)
    {
        report.addFailure(ValidationStatus::QuoteVerifyError,
                          std::format("{}: slot {} signing key 0x{:x} not "
                                      "found rc=0x{:x}",
                                      tag, slotId, keyHandle, rc));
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
                          std::format("{}: slot {} Esys_ReadPublic(0x{:x}) "
                                      "rc=0x{:x}",
                                      tag, slotId, keyHandle, rc));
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
        lg2::error(
            "{TAG}: local Esys_Quote FAILED rc={RC}  slot={SLOT} signingKey={KEY_HANDLE}",
            "TAG", tag, "RC", lg2::hex, rc, "SLOT", slotId, "KEY_HANDLE",
            lg2::hex, keyHandle);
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
        lg2::error("{TAG}: local TPMS_ATTEST unmarshal FAILED rc={RC}", "TAG",
                   tag, "RC", lg2::hex, rc);
        report.addFailure(ValidationStatus::OpaqueDataMalformed,
                          std::format("{}: local TPMS_ATTEST unmarshal "
                                      "rc=0x{:x}",
                                      tag, rc));
        return false;
    }

    pcrDigest = localInfo.attested.quote.pcrDigest;
    lg2::info("{TAG}: local quote OK  slot={SLOT} signingKey=0x{KEY_HANDLE:X}",
              "TAG", tag, "SLOT", slotId, "KEY_HANDLE", keyHandle);
    return true;
}

/**
 * @brief Unmarshals and validates one quote entry from the SPDM opaque data.
 * @param esysCtx ESYS_CONTEXT.
 * @param certPem Peer certificate PEM.
 * @param slotId SPDM slot ID.
 * @param quotePayload Received raw quote data.
 * @param opaqueTag Log identification tag.
 * @param report Report output.
 * @return True on success, false on failure.
 */
inline bool validateQuote(ESYS_CONTEXT* esysCtx, const std::string& certPem,
                          uint8_t slotId, std::span<const uint8_t> quotePayload,
                          const std::string& opaqueTag,
                          ValidationReport& report)
{
    auto reportMalformed = [&](const char* what, TSS2_RC rc) {
        lg2::error("{TAG}: {WHAT} unmarshal FAILED rc={RC}", "TAG", opaqueTag,
                   "WHAT", what, "RC", lg2::hex, rc);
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

    lg2::info(
        "{TAG}: Validating TPM_ATTEST and TPM_SIGNATURE  attest={ATTEST_SIZE} bytes sigAlg={SIG_ALG}",
        "TAG", tag, "ATTEST_SIZE", attest.size, "SIG_ALG", lg2::hex,
        signature.sigAlg);

    if (!verifyQuoteSignature(esysCtx, certPem, attest, signature, tag, report))
    {
        return false;
    }

    if (attestInfo.magic != TPM2_GENERATED_VALUE)
    {
        lg2::error("{TAG}: magic {MAGIC} != expected {EXPECTED}", "TAG", tag,
                   "MAGIC", lg2::hex, attestInfo.magic, "EXPECTED", lg2::hex,
                   TPM2_GENERATED_VALUE);
        report.addFailure(ValidationStatus::QuoteVerifyError,
                          std::format("{}: TPMS_ATTEST magic mismatch "
                                      "(not TPM-generated)",
                                      tag));
        return false;
    }
    if (attestInfo.type != TPM2_ST_ATTEST_QUOTE)
    {
        lg2::error("{TAG}: type {TYPE} != TPM2_ST_ATTEST_QUOTE {EXPECTED}",
                   "TAG", tag, "TYPE", lg2::hex, attestInfo.type, "EXPECTED",
                   lg2::hex, TPM2_ST_ATTEST_QUOTE);
        report.addFailure(
            ValidationStatus::QuoteVerifyError,
            std::format("{}: TPMS_ATTEST type=0x{:x} != "
                        "TPM2_ST_ATTEST_QUOTE",
                        tag, static_cast<uint32_t>(attestInfo.type)));
        return false;
    }
    lg2::info("{TAG}: AK qualifiedSigner ({SIZE} bytes): {SIGNER}", "TAG", tag,
              "SIZE", attestInfo.qualifiedSigner.size, "SIGNER",
              hexDump(attestInfo.qualifiedSigner.name,
                      attestInfo.qualifiedSigner.size));

    TPM2B_DIGEST localPcrDigest{};
    if (!localQuotePcrDigest(esysCtx, slotId, quotedPcrs, tag, report,
                             localPcrDigest))
    {
        return false;
    }

    const TPM2B_DIGEST& remotePcrDigest = attestInfo.attested.quote.pcrDigest;
    const bool digestsMatch =
        remotePcrDigest.size == localPcrDigest.size &&
        std::memcmp(remotePcrDigest.buffer, localPcrDigest.buffer,
                    localPcrDigest.size) == 0;

    lg2::info(
        "Compare with local quote digest for {PCR_LABEL}: remote={REMOTE} local={LOCAL} -> {RESULT}",
        "PCR_LABEL", pcrLabel, "REMOTE",
        hexDump(remotePcrDigest.buffer, remotePcrDigest.size), "LOCAL",
        hexDump(localPcrDigest.buffer, localPcrDigest.size), "RESULT",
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
// Pluggable SPDM measurement validator class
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
     * @brief Run the full three-layer validation.
     *
     * @param signedMeasB64  Base64 string from SPDMGetSignedMeasurements.
     * @param opaqueData     Length-prefixed frames from spdmd.
     * @param certPem        PEM certificate from the SPDM responder.
     * @param hashAlgo       Hash algorithm string (e.g. "SHA256").
     * @param signAlgo       Signing algorithm string (e.g. "ECDSA_P256").
     * @param slotId         SPDM slot index (0 or 1).
     * @return               Populated ValidationReport.
     */
    [[nodiscard]] static inline ValidationReport validate(
        const std::string& signedMeasB64,
        const std::vector<uint8_t>& opaqueData, const std::string& certPem,
        const std::string& hashAlgo, const std::string& signAlgo,
        uint8_t slotId = 0)
    {
        ValidationReport report;
        bool allPcrMatch = true;

        auto esysOwner = NSNAME::Tpm2CertManager::openEsysContext();
        ESYS_CONTEXT* esysCtx = esysOwner.get();

        std::vector<uint8_t> raw;
        if (!base64Decode(signedMeasB64, raw))
        {
            report.addFailure(ValidationStatus::Base64DecodeError,
                              "base64 decode of signedMeasurements failed");
            return report;
        }

        if (!parseMeasurementBlocks(raw, report))
        {
            return report;
        }

        const uint16_t tpmAlg = spdmHashAlgoToTpmAlgId(hashAlgo);
        if (tpmAlg == 0)
        {
            report.addFailure(
                ValidationStatus::UnsupportedHashAlgo,
                std::format("unsupported hash algorithm '{}'", hashAlgo));
            return report;
        }

        for (auto& pcr : report.pcrResults)
        {
            if (!esysCtx)
            {
                report.addFailure(ValidationStatus::PcrReadError,
                                  std::format("ESYS_CONTEXT unavailable — "
                                              "cannot read PCR {}",
                                              pcr.pcrRegister));
                pcr.match = false;
                allPcrMatch = false;
                continue;
            }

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
            lg2::info(
                "PCR{PCR} (SPDM index {INDEX}): remote={REMOTE} local={LOCAL} -> {RESULT}",
                "PCR", pcr.pcrRegister, "INDEX", pcr.measurementIndex, "REMOTE",
                detail::hexDump(pcr.received.data(), pcr.received.size()),
                "LOCAL", detail::hexDump(pcr.local.data(), pcr.local.size()),
                "RESULT", std::string(pcr.match ? "MATCH" : "MISMATCH"));
            if (!pcr.match)
            {
                allPcrMatch = false;
                report.addFailure(
                    ValidationStatus::PcrMismatch,
                    std::format("PCR {} mismatch (SPDM index {})",
                                pcr.pcrRegister, pcr.measurementIndex));
            }
        }

        if (!verifySpdmSignature(raw, raw.size(), certPem, signAlgo, report))
        {
            report.signatureValid = false;
        }
        else
        {
            report.signatureValid = true;
        }

        if (!opaqueData.empty())
        {
            report.quoteValid = false;
            report.quotePcrDigestMatch = false;
            if (validateTpmQuote(opaqueData, certPem, esysCtx, slotId, report))
            {
                report.quoteValid = true;
                report.quotePcrDigestMatch = true;
            }
        }

        report.overall = allPcrMatch && report.signatureValid &&
                         report.quoteValid && report.quotePcrDigestMatch;

        for (const auto& pcr : report.pcrResults)
        {
            lg2::info("  PCR[{INDEX}] reg={PCR} → {RESULT}", "INDEX",
                      pcr.measurementIndex, "PCR", pcr.pcrRegister, "RESULT",
                      std::string(pcr.match ? "MATCH" : "MISMATCH"));
        }
        lg2::info("  SPDM Signature → {RESULT}", "RESULT",
                  std::string(report.signatureValid ? "VALID" : "INVALID"));
        if (!opaqueData.empty())
        {
            lg2::info(
                "  TPM Quote → {QUOTE_RESULT}  PCR Digest → {PCR_RESULT}",
                "QUOTE_RESULT",
                std::string(report.quoteValid ? "VALID" : "INVALID"),
                "PCR_RESULT",
                std::string(report.quotePcrDigestMatch ? "MATCH" : "MISMATCH"));
        }
        lg2::info("  Overall → {RESULT}{DETAIL}", "RESULT",
                  std::string(report.overall ? "VALID" : "INVALID"), "DETAIL",
                  report.overall ? ""
                                 : std::format("  ({})", report.errorMessage));
        lg2::info("  ─────────────────────────────────────────────────");

        return report;
    }

  private:
    /**
     * @brief Decodes a Base64-encoded string into a vector of raw bytes.
     * @param b64 Base64 input string.
     * @param out Vector to populate with decrypted bytes.
     * @return True on success, false if invalid Base64 characters are found.
     */
    static inline bool base64Decode(const std::string& b64,
                                    std::vector<uint8_t>& out)
    {
        out.clear();
        out.reserve((b64.size() / 4) * 3 + 3);
        int buf = 0;
        int bits = 0;
        for (char c : b64)
        {
            if (c == '\n' || c == '\r' || c == ' ')
            {
                continue;
            }
            if (c == '=')
            {
                break;
            }
            int v = detail::b64Val(c);
            if (v < 0)
            {
                return false;
            }
            buf = (buf << 6) | v;
            bits += 6;
            if (bits >= 8)
            {
                bits -= 8;
                out.push_back(static_cast<uint8_t>((buf >> bits) & 0xFF));
            }
        }
        return true;
    }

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
        return true;
    }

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

    /**
     * @brief Translates an SPDM hash algorithm name string to OpenSSL EVP name.
     * @param algo Hash algorithm name.
     * @return OpenSSL digest identifier name string.
     */
    static inline const char* spdmHashAlgoToEvpName(const std::string& algo)
    {
        if (algo == "SHA256")
            return "SHA256";
        if (algo == "SHA384")
            return "SHA384";
        if (algo == "SHA512")
            return "SHA512";
        return nullptr;
    }

    /**
     * @brief Asserts public-key and digest algorithm matching constraint checks
     * (Layer 1).
     * @param raw Raw measurement decrypted buffer.
     * @param sigOffset Offset of signature inside buffer.
     * @param certPem Peer PEM certificate.
     * @param signAlgo Expected signature algorithm.
     * @param report Report object to populate on failure.
     * @return True if consistency verification succeeded, false on mismatch.
     */
    static inline bool verifySpdmSignature(
        const std::vector<uint8_t>& raw, size_t sigOffset,
        const std::string& certPem, const std::string& signAlgo,
        ValidationReport& report)
    {
        auto pubKey = detail::loadPubKeyFromPem(certPem);
        if (!pubKey)
        {
            report.addFailure(ValidationStatus::CertInvalid,
                              "cannot extract public key from certPem");
            return false;
        }

        int keyType = EVP_PKEY_base_id(pubKey.get());
        bool algoMatch = false;
        if (signAlgo.find("ECDSA") != std::string::npos &&
            keyType == EVP_PKEY_EC)
        {
            algoMatch = true;
        }
        if ((signAlgo.find("RSASSA") != std::string::npos ||
             signAlgo.find("RSAPSS") != std::string::npos) &&
            keyType == EVP_PKEY_RSA)
        {
            algoMatch = true;
        }

        if (!algoMatch)
        {
            report.addFailure(ValidationStatus::SignatureInvalid,
                              std::format("certPem key type {} does not match "
                                          "signAlgo '{}'",
                                          keyType, signAlgo));
            return false;
        }

        const EVP_MD* md = nullptr;
        if (signAlgo.find("P256") != std::string::npos ||
            signAlgo.find("2048") != std::string::npos)
        {
            md = EVP_sha256();
        }
        else if (signAlgo.find("P384") != std::string::npos ||
                 signAlgo.find("3072") != std::string::npos)
        {
            md = EVP_sha384();
        }
        else if (signAlgo.find("P521") != std::string::npos ||
                 signAlgo.find("4096") != std::string::npos)
        {
            md = EVP_sha512();
        }
        else
        {
            report.addFailure(
                ValidationStatus::UnsupportedSignAlgo,
                std::format("cannot select digest for signAlgo '{}'",
                            signAlgo));
            return false;
        }

        auto mdCtx = detail::makeMDCtx();
        if (EVP_DigestVerifyInit(mdCtx.get(), nullptr, md, nullptr,
                                 pubKey.get()) != 1 ||
            EVP_DigestVerifyUpdate(mdCtx.get(), raw.data(), sigOffset) != 1)
        {
            report.addFailure(ValidationStatus::SignatureInvalid,
                              "EVP_DigestVerifyInit/Update failed");
            return false;
        }
        return true;
    }

    /**
     * @brief Unmarshals and validates all TPM quotes within the SPDM opaque
     * data (Layer 2).
     * @param opaqueData Raw accumulated opaque-data buffer from spdmd.
     * @param certPem Peer certificate PEM.
     * @param esysCtx Initialized ESYS_CONTEXT.
     * @param slotId Current SPDM slot index (0 or 1).
     * @param report Report object to populate.
     * @return True if all parsed TPM quotes are valid and matched.
     */
    static inline bool validateTpmQuote(
        const std::vector<uint8_t>& opaqueData, const std::string& certPem,
        ESYS_CONTEXT* esysCtx, uint8_t slotId, ValidationReport& report)
    {
        if (!esysCtx)
        {
            report.addFailure(
                ValidationStatus::QuoteVerifyError,
                "ESYS_CONTEXT unavailable for TPM quote validation");
            return false;
        }

        lg2::info("validateTpmQuote: ENTER  accumulatedOpaque={SIZE} bytes",
                  "SIZE", opaqueData.size());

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
            lg2::info(
                "{TAG}: count={COUNT}  registry=0x{REGISTRY:02X}  VendorID={VENDOR_ID}  quoteSize={QUOTE_SIZE}  opaqueDataSize={OPAQUE_SIZE}",
                "TAG", opaqueTag, "COUNT", header.count, "REGISTRY",
                header.registry, "VENDOR_ID", header.VendorID, "QUOTE_SIZE",
                header.quoteSize, "OPAQUE_SIZE", opaqueDataSize);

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
                    lg2::info(
                        "{TAG}: VendorID: {VENDOR_ID}", "TAG", opaqueTag,
                        "VENDOR_ID",
                        detail::hexDump(vendorId.data(), vendorId.size()));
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
                    lg2::info("{TAG}: quoteSize=0 — skip", "TAG", opaqueTag);
                    continue;
                }

                lg2::info(
                    "{TAG}: quote payload {SIZE} bytes: {PAYLOAD}", "TAG",
                    opaqueTag, "SIZE", quotePayload.size(), "PAYLOAD",
                    detail::hexDump(quotePayload.data(), quotePayload.size()));

                if (!detail::validateQuote(esysCtx, certPem, slotId,
                                           quotePayload, opaqueTag, report))
                {
                    allQuotesValid = false;
                }
            }
        }

        lg2::info(
            "validateTpmQuote: EXIT  opaqueData entries={ENTRIES} overall={RESULT}",
            "ENTRIES", opaqueDataCount, "RESULT",
            std::string(allQuotesValid ? "PASS" : "FAIL"));
        return allQuotesValid;
    }
};

} // namespace spdm_validator
#endif // USE_SPDM_ATTESTATION
