#pragma once
#ifdef USE_SPDM_ATTESTATION
/**
 * @file spdm_measurement_validator.hpp
 * @brief Validates the measurement returned by spdmd (SPDM slot 1).
 *
 * SpdmMeasurementValidator::validate() trusts a measurement only if:
 *  1. the responder certificate chain is verified against the trust anchor
 *     read from the filesystem,
 *  2. every TPM quote carries a valid ECDSA signature of the leaf certificate
 *     key, is a TPM generated quote and selects at least one PCR, and
 *  3. the PCR digest of every quote equals the PCR digest of a quote taken
 *     by the local TPM over the same PCRs.
 *
 * Only ECDSA quote signatures are accepted. RSA is not supported. Post
 * quantum signatures are rejected until the TSS library can unmarshal them.
 *
 * The quote request does not carry a nonce yet, so the freshness of a quote
 * is not checked. Certificate revocation is not checked either.
 */
#include "cert_generator.hpp"
#include "logger.hpp"
#include "spdm_measurement_parser.hpp"
#include "tpm2_cert_manager.hpp"
#include "tpm_handles.hpp"

#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/ecdsa.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <tss2/tss2_esys.h>
#include <tss2/tss2_mu.h>

#include <cstddef>
#include <cstdint>
#include <format>
#include <iterator>
#include <memory>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace NSNAME
{
class SpdmMeasurementValidator
{
  public:
    /**
     * @param trustAnchorPath PEM file with the trusted root CA certificate
     *                        that the responder certificate chain must end at.
     */
    explicit SpdmMeasurementValidator(std::string trustAnchorPath) :
        trustAnchorPath_(std::move(trustAnchorPath))
    {}

    /**
     * Validate the measurement of one responder.
     *
     * @param measurement the measurement returned by spdmd.
     * @param error       receives a description when validation fails.
     * @return true if the certificate chain is trusted and every quote is
     *         valid.
     */
    bool validate(const spdm_measurement_parser::Measurement& measurement,
                  std::string& error) const
    {
        EVP_PKEYPtr key = verifyCertificateChain(measurement.certPem, error);
        if (!key)
        {
            return false;
        }

        // A measurement without a quote has nothing that could be validated.
        if (measurement.quotes.empty())
        {
            error = "no TPM quote returned";
            return false;
        }

        auto esysCtx = Tpm::openEsysContext();
        if (!esysCtx)
        {
            error = "cannot open the ESAPI context";
            return false;
        }
        for (size_t i = 0; i < measurement.quotes.size(); ++i)
        {
            std::string quoteError;
            if (!validateQuote(esysCtx.get(), key.get(),
                               measurement.quotes[i].quote, quoteError))
            {
                error = std::format("quote {}: {}", i, quoteError);
                return false;
            }
        }
        LOG_INFO("Validated {} TPM quote(s)", measurement.quotes.size());
        return true;
    }

  private:
    using Tpm = Tpm2CertManager;

    /**
     * Verify the responder certificate chain.
     *
     * The chain is in SPDM order: the root CA first and the leaf last.
     *  1. The leaf is verified against the root CA of the chain with
     *     X509_verify_cert: signature, validity dates and that the root is a
     *     CA allowed to sign certificates. The signature of the self-signed
     *     root CA is checked as well. The key usage of the leaf is not
     *     checked.
     *  2. The root CA of the chain has to be the same certificate as the one
     *     in the trust anchor file.
     *
     * @param chainPem PEM chain from spdmd, root CA first, leaf last.
     * @param error    receives a description when verification fails.
     * @return the public key of the verified leaf, or an empty pointer if the
     *         chain is not trusted.
     */
    EVP_PKEYPtr verifyCertificateChain(const std::string& chainPem,
                                       std::string& error) const
    {
        std::vector<X509Ptr> chain;
        if (!readChain(chainPem, chain, error))
        {
            return makeEVPPKeyPtr(nullptr);
        }
        if (chain.size() != 2)
        {
            error = std::format("certificate chain has {} certificates, "
                                "expected the root CA and the leaf",
                                chain.size());
            return makeEVPPKeyPtr(nullptr);
        }
        X509* root = chain[0].get();
        X509* leaf = chain[1].get();

        // 1. Leaf against the root CA of the chain.
        std::unique_ptr<X509_STORE, decltype(&X509_STORE_free)> store{
            X509_STORE_new(), &X509_STORE_free};
        std::unique_ptr<X509_STORE_CTX, decltype(&X509_STORE_CTX_free)> ctx{
            X509_STORE_CTX_new(), &X509_STORE_CTX_free};
        if (!store || !ctx || X509_STORE_add_cert(store.get(), root) != 1 ||
            X509_STORE_set_flags(store.get(), X509_V_FLAG_CHECK_SS_SIGNATURE) !=
                1 ||
            X509_STORE_CTX_init(ctx.get(), store.get(), leaf, nullptr) != 1)
        {
            ERR_clear_error();
            error = "cannot start the certificate verification";
            return makeEVPPKeyPtr(nullptr);
        }
        if (X509_verify_cert(ctx.get()) != 1)
        {
            error = std::format("leaf certificate is not valid for the root "
                                "CA: {}",
                                X509_verify_cert_error_string(
                                    X509_STORE_CTX_get_error(ctx.get())));
            ERR_clear_error();
            return makeEVPPKeyPtr(nullptr);
        }

        // 2. Root CA of the chain against the trust anchor.
        X509Ptr anchor = loadCertificate(trustAnchorPath_);
        if (!anchor)
        {
            ERR_clear_error();
            error = std::format("cannot load the trust anchor {}",
                                trustAnchorPath_);
            return makeEVPPKeyPtr(nullptr);
        }
        if (X509_cmp(root, anchor.get()) != 0)
        {
            error = std::format("root CA of the chain is not the trust "
                                "anchor {}",
                                trustAnchorPath_);
            return makeEVPPKeyPtr(nullptr);
        }

        EVP_PKEYPtr key = makeEVPPKeyPtr(X509_get_pubkey(leaf));
        if (!key)
        {
            error = "cannot get the public key of the leaf certificate";
            return makeEVPPKeyPtr(nullptr);
        }
        LOG_INFO("Certificate chain verified against {}", trustAnchorPath_);
        return key;
    }

    /**
     * Verify the ECDSA signature of a quote with the public key of the
     * responder.
     *
     * @param key       public key of the verified leaf certificate.
     * @param attest    quote data that was signed.
     * @param signature signature of the quote.
     * @param error     receives a description when verification fails.
     * @return true if the signature is valid.
     */
    static bool verifyQuoteSignature(EVP_PKEY* key, const TPM2B_ATTEST& attest,
                                     const TPMT_SIGNATURE& signature,
                                     std::string& error)
    {
        if (signature.sigAlg != TPM2_ALG_ECDSA)
        {
            error = std::format("quote signature algorithm 0x{:x} is not "
                                "accepted, only ECDSA",
                                static_cast<uint32_t>(signature.sigAlg));
            return false;
        }
        if (EVP_PKEY_base_id(key) != EVP_PKEY_EC)
        {
            error = "certificate key is not an EC key";
            return false;
        }
        const EVP_MD* md = digestFor(signature.signature.ecdsa.hash);
        if (!md)
        {
            error = std::format(
                "quote hash algorithm 0x{:x} is not accepted",
                static_cast<uint32_t>(signature.signature.ecdsa.hash));
            return false;
        }

        // The TPM gives r and s, OpenSSL verifies a DER encoded signature.
        const auto& r = signature.signature.ecdsa.signatureR;
        const auto& s = signature.signature.ecdsa.signatureS;
        std::unique_ptr<ECDSA_SIG, decltype(&ECDSA_SIG_free)> ecSig{
            ECDSA_SIG_new(), &ECDSA_SIG_free};
        BIGNUM* bnR = BN_bin2bn(std::data(r.buffer), r.size, nullptr);
        BIGNUM* bnS = BN_bin2bn(std::data(s.buffer), s.size, nullptr);
        // ECDSA_SIG_set0 takes the ownership of both numbers on success.
        if (!ecSig || !bnR || !bnS ||
            ECDSA_SIG_set0(ecSig.get(), bnR, bnS) != 1)
        {
            BN_free(bnR);
            BN_free(bnS);
            error = "cannot read the ECDSA signature";
            return false;
        }
        const int len = i2d_ECDSA_SIG(ecSig.get(), nullptr);
        if (len <= 0)
        {
            error = "cannot encode the ECDSA signature";
            return false;
        }
        std::vector<uint8_t> der(static_cast<size_t>(len));
        uint8_t* out = der.data();
        if (i2d_ECDSA_SIG(ecSig.get(), &out) != len)
        {
            error = "cannot encode the ECDSA signature";
            return false;
        }

        std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> mdCtx{
            EVP_MD_CTX_new(), &EVP_MD_CTX_free};
        if (!mdCtx ||
            EVP_DigestVerifyInit(mdCtx.get(), nullptr, md, nullptr, key) != 1)
        {
            ERR_clear_error();
            error = "cannot start the quote signature verification";
            return false;
        }
        if (EVP_DigestVerify(mdCtx.get(), der.data(), der.size(),
                             std::data(attest.attestationData), attest.size) !=
            1)
        {
            ERR_clear_error();
            error = "quote signature is not valid";
            return false;
        }
        return true;
    }

    /**
     * True if the selection has at least one PCR selected. The counts of a
     * selection come from the TSS unmarshal, which already bounds them.
     */
    static bool hasPcrSelected(const TPML_PCR_SELECTION& selection)
    {
        for (UINT32 i = 0; i < selection.count; ++i)
        {
            const auto& bank = selection.pcrSelections[i];
            for (UINT8 byte = 0; byte < bank.sizeofSelect; ++byte)
            {
                if (bank.pcrSelect[byte] != 0)
                {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * Read every certificate of a PEM string, in the order of the PEM.
     *
     * @param pem   PEM string with one or more certificates.
     * @param chain receives the certificates.
     * @param error receives a description when reading fails.
     * @return true if at least one certificate was read.
     */
    static bool readChain(const std::string& pem, std::vector<X509Ptr>& chain,
                          std::string& error)
    {
        BIOPtr bio = makeBIOPtr(
            BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())));
        if (!bio)
        {
            error = "cannot read the certificate chain";
            return false;
        }

        while (
            X509* raw = PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr))
        {
            chain.push_back(makeX509Ptr(raw));
        }
        ERR_clear_error();

        if (chain.empty())
        {
            error = "no certificate found in the certificate chain";
            return false;
        }
        return true;
    }

    /** Map a TPM hash algorithm to an OpenSSL digest. SHA-1 is not accepted. */
    static const EVP_MD* digestFor(TPMI_ALG_HASH alg)
    {
        switch (alg)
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
     * Take a quote with the local TPM and return its PCR digest.
     *
     * A quote key without a signing scheme gets ECDSA with its name
     * algorithm. The local quote is not verified, it comes from the local TPM.
     *
     * @param esysCtx   ESYS context. Its handles are released with the context.
     * @param selection PCRs to quote.
     * @param digest    receives the PCR digest of the local quote.
     * @param error     receives a description when the quote fails.
     * @return true on success.
     */
    static bool localQuotePcrDigest(ESYS_CONTEXT* esysCtx,
                                    const TPML_PCR_SELECTION& selection,
                                    TPM2B_DIGEST& digest, std::string& error)
    {
        uint32_t keyHandle = 0;
        if (!Tpm::parseHandle(TPM_QUOTE_SIGNING_KEY_HANDLE, keyHandle))
        {
            error = std::format("invalid quote key handle {}",
                                TPM_QUOTE_SIGNING_KEY_HANDLE);
            return false;
        }
        ESYS_TR keyTr = ESYS_TR_NONE;
        TSS2_RC rc = Esys_TR_FromTPMPublic(esysCtx, keyHandle, ESYS_TR_NONE,
                                           ESYS_TR_NONE, ESYS_TR_NONE, &keyTr);
        if (rc != TSS2_RC_SUCCESS)
        {
            error = std::format("quote key {} not found, rc=0x{:x}",
                                TPM_QUOTE_SIGNING_KEY_HANDLE, rc);
            return false;
        }

        TPM2B_PUBLIC* rawPublic = nullptr;
        rc = Esys_ReadPublic(esysCtx, keyTr, ESYS_TR_NONE, ESYS_TR_NONE,
                             ESYS_TR_NONE, &rawPublic, nullptr, nullptr);
        Tpm::EsysPtr<TPM2B_PUBLIC> keyPublic{rawPublic};
        if (rc != TSS2_RC_SUCCESS || !keyPublic)
        {
            error = std::format("cannot read the quote key, rc=0x{:x}", rc);
            return false;
        }

        TPMT_SIG_SCHEME scheme{};
        scheme.scheme = TPM2_ALG_NULL;
        const TPMT_PUBLIC& area = keyPublic->publicArea;
        if (area.type == TPM2_ALG_ECC &&
            area.parameters.eccDetail.scheme.scheme == TPM2_ALG_NULL)
        {
            scheme.scheme = TPM2_ALG_ECDSA;
            scheme.details.ecdsa.hashAlg = area.nameAlg;
        }

        TPM2B_DATA qualifyingData{};
        TPM2B_ATTEST* rawAttest = nullptr;
        TPMT_SIGNATURE* rawSignature = nullptr;
        rc = Esys_Quote(esysCtx, keyTr, ESYS_TR_PASSWORD, ESYS_TR_NONE,
                        ESYS_TR_NONE, &qualifyingData, &scheme, &selection,
                        &rawAttest, &rawSignature);
        Tpm::EsysPtr<TPM2B_ATTEST> localAttest{rawAttest};
        Tpm::EsysPtr<TPMT_SIGNATURE> localSignature{rawSignature};
        if (rc != TSS2_RC_SUCCESS || !localAttest)
        {
            error = std::format("local quote failed, rc=0x{:x}", rc);
            return false;
        }

        TPMS_ATTEST localInfo{};
        size_t offset = 0;
        rc = Tss2_MU_TPMS_ATTEST_Unmarshal(
            std::data(localAttest->attestationData), localAttest->size, &offset,
            &localInfo);
        if (rc != TSS2_RC_SUCCESS || localInfo.type != TPM2_ST_ATTEST_QUOTE)
        {
            error = std::format("cannot read the local quote, rc=0x{:x}", rc);
            return false;
        }
        digest = localInfo.attested.quote.pcrDigest;
        return true;
    }

    /**
     * Validate one quote of the measurement.
     *
     * @param esysCtx ESYS context.
     * @param key     public key of the verified leaf certificate.
     * @param quote   quote payload: TPM2B_ATTEST followed by TPMT_SIGNATURE.
     * @param error   receives a description when validation fails.
     * @return true if the quote is valid and its PCR digest matches the local
     *         PCR digest.
     */
    static bool validateQuote(ESYS_CONTEXT* esysCtx, EVP_PKEY* key,
                              std::span<const uint8_t> quote,
                              std::string& error)
    {
        size_t offset = 0;
        TPM2B_ATTEST attest{};
        TSS2_RC rc = Tss2_MU_TPM2B_ATTEST_Unmarshal(quote.data(), quote.size(),
                                                    &offset, &attest);
        if (rc != TSS2_RC_SUCCESS)
        {
            error = std::format("cannot read the quote data, rc=0x{:x}", rc);
            return false;
        }
        TPMT_SIGNATURE signature{};
        rc = Tss2_MU_TPMT_SIGNATURE_Unmarshal(quote.data(), quote.size(),
                                              &offset, &signature);
        if (rc != TSS2_RC_SUCCESS || offset != quote.size())
        {
            error =
                std::format("cannot read the quote signature, rc=0x{:x}", rc);
            return false;
        }

        if (!verifyQuoteSignature(key, attest, signature, error))
        {
            return false;
        }

        // The signature is valid, so the attest data is from the responder.
        TPMS_ATTEST info{};
        size_t attestOffset = 0;
        rc = Tss2_MU_TPMS_ATTEST_Unmarshal(std::data(attest.attestationData),
                                           attest.size, &attestOffset, &info);
        if (rc != TSS2_RC_SUCCESS || attestOffset != attest.size)
        {
            error =
                std::format("cannot read the quote attest data, rc=0x{:x}", rc);
            return false;
        }
        if (info.magic != TPM2_GENERATED_VALUE)
        {
            error = "quote was not generated by a TPM";
            return false;
        }
        // Only a quote has the quote member of the union set.
        if (info.type != TPM2_ST_ATTEST_QUOTE)
        {
            error = std::format("attest type 0x{:x} is not a quote",
                                static_cast<uint32_t>(info.type));
            return false;
        }
        const TPML_PCR_SELECTION& selection = info.attested.quote.pcrSelect;
        if (!hasPcrSelected(selection))
        {
            error = "quote does not select any PCR";
            return false;
        }

        TPM2B_DIGEST localDigest{};
        if (!localQuotePcrDigest(esysCtx, selection, localDigest, error))
        {
            return false;
        }
        const TPM2B_DIGEST& remoteDigest = info.attested.quote.pcrDigest;
        if (remoteDigest.size != localDigest.size || remoteDigest.size == 0 ||
            CRYPTO_memcmp(std::data(remoteDigest.buffer),
                          std::data(localDigest.buffer), localDigest.size) != 0)
        {
            error = "PCR digest of the quote differs from the local PCR digest";
            return false;
        }
        return true;
    }

    std::string trustAnchorPath_;
};
} // namespace NSNAME
#endif // USE_SPDM_ATTESTATION
