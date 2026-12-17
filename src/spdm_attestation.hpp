#pragma once
#ifdef USE_SPDM_ATTESTATION
#include "beastdefs.hpp"
#include "dbusproperty_watcher.hpp"
#include "logger.hpp"
#include "sdbus_calls.hpp"
#include "spdm_measurement.hpp"
#include "spdm_measurement_validator.hpp"

#include <format>
#include <memory>
#include <optional>
#include <string>

namespace NSNAME
{
namespace spdm_attestation
{
/**
 * SecureDataExchanged is emitted by the SPDM responder after it stores the
 * application data sent by the requester.
 */
constexpr auto secureDataExchangedPath = "/org/dmtf/SecureExchange";
constexpr auto secureDataExchangedIntf = "org.dmtf.SecureExchange";
constexpr auto secureDataExchangedSignal = "SecureDataExchanged";

/// PEM file with the root CA that the responder certificate chain must end at.
/// Fixed for testing.
constexpr auto trustAnchorPath = "/etc/ssl/certs/authority/root_ca_cert.pem";
} // namespace spdm_attestation

/**
 * Strategy that performs attestation by calling SPDM directly.
 *
 * attest() validates the platform certificate (SPDM slot 0), gets the
 * measurement (SPDM slot 1) of every MeasurementSet responder and validates
 * it: the certificate chain against the trust anchor and the TPM quotes
 * against the local TPM. For each responder, application data is then
 * exchanged over the SPDM secure session (ExchangeAppData).
 */
struct SpdmAttestationStrategy
{
    static net::awaitable<bool> attest(
        std::shared_ptr<sdbusplus::asio::connection> conn,
        [[maybe_unused]] std::string deviceName)
    {
        auto subtree = co_await spdm_measurement::findMeasurementSets(conn);
        if (subtree.empty())
        {
            LOG_ERROR("No MeasurementSet responders found");
            co_return false;
        }

        const SpdmMeasurementValidator validator{
            spdm_attestation::trustAnchorPath};
        for (const auto& [objPath, serviceMap] : subtree)
        {
            // We assume a MeasurementSet object is owned by exactly one
            // service (spdmd), so the first entry is the responder.
            if (serviceMap.size() != 1)
            {
                LOG_ERROR(
                    "{} has {} services, expected 1. Using only the first: {}",
                    objPath, serviceMap.size(), serviceMap.begin()->first);
            }
            const auto& service = serviceMap.begin()->first;
            auto measurement = co_await spdm_measurement::getMeasurement(
                conn, service, objPath);
            if (!measurement)
            {
                co_return false;
            }
            std::string error;
            if (!validator.validate(*measurement, error))
            {
                LOG_ERROR("AttestationFailed: measurement of {} is not "
                          "valid: {}",
                          objPath, error);
                co_return false;
            }
            if (!co_await spdm_measurement::exchangeAppData(conn, service))
            {
                co_return false;
            }
        }
        co_return true;
    }

    /**
     * Responder side: the requester's exchange completed once the
     * SecureDataExchanged signal is emitted. Report it to @c handler as a
     * successful attestation (true).
     *
     * The signal carries no payload: the SPDM responder emits it after it
     * has stored the application data sent by the requester. There is
     * therefore no value to read from the message.
     */
    static void watchAttestationState(
        net::io_context& ioc,
        const std::shared_ptr<sdbusplus::asio::connection>& conn,
        WatchHandler<bool> auto handler)
    {
        LOG_INFO("Watching {} signal on {} ({})",
                 spdm_attestation::secureDataExchangedSignal,
                 spdm_attestation::secureDataExchangedIntf,
                 spdm_attestation::secureDataExchangedPath);
        DbusSignalWatcher<sdbusplus::message_t>::watch(
            ioc, conn,
            [handler = std::move(handler)](
                boost::system::error_code ec,
                const std::optional<sdbusplus::message_t>& msg) {
                if (ec || !msg)
                {
                    LOG_ERROR("{} watch failed: {}",
                              spdm_attestation::secureDataExchangedSignal,
                              ec.message());
                    return handler(ec, std::nullopt);
                }
                LOG_INFO("{} signal received on {} - attestation succeeded",
                         spdm_attestation::secureDataExchangedSignal,
                         spdm_attestation::secureDataExchangedIntf);
                // The SPDM responder sends no data in this signal. Its
                // arrival alone means success, so true is not read from the
                // message but sent as the signal is received.
                return handler(ec, std::optional<bool>(true));
            },
            std::format("type='signal',path='{}',interface='{}',member='{}'",
                        spdm_attestation::secureDataExchangedPath,
                        spdm_attestation::secureDataExchangedIntf,
                        spdm_attestation::secureDataExchangedSignal));
    }
};
} // namespace NSNAME
#endif // USE_SPDM_ATTESTATION
