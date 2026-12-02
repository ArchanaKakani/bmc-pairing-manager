#pragma once
#ifdef USE_SPDM_ATTESTATION
#include "beastdefs.hpp"
#include "dbusproperty_watcher.hpp"
#include "logger.hpp"
#include "sdbus_calls.hpp"
#include "spdm_measurement.hpp"

#include <com/ibm/Attestation/SecureExchange/SecureExchange/common.hpp>
#include <xyz/openbmc_project/Attestation/IdentityAuthentication/common.hpp>

#include <format>
#include <memory>
#include <optional>
#include <string>

namespace NSNAME
{
namespace spdm_attestation
{
using IdentityAuthCommon = sdbusplus::common::xyz::openbmc_project::
    attestation::IdentityAuthentication;
using SecureExchangeCommon =
    sdbusplus::common::com::ibm::attestation::secure_exchange::SecureExchange;

/** @brief D-Bus object path on which spdmd hosts ExchangeAppData. */
constexpr auto secureExchangePath =
    "/com/ibm/Attestation/SecureExchange/SecureExchange";

/**
 * SecureDataExchanged is emitted by the SPDM responder (spdm-emu oem_ibm lib)
 * on the responder BMC after it stores the exchanged application data.
 */
constexpr auto secureDataExchangedPath = "/org/dmtf/SecureExchange";
constexpr auto secureDataExchangedIntf = "org.dmtf.SecureExchange";
constexpr auto secureDataExchangedSignal = "SecureDataExchanged";

/**
 * Publish the attestation outcome on
 * IdentityAuthentication.ResponderVerificationStatus of the spdmd object.
 * A failed D-Bus Set is logged and does not change the attestation result.
 */
inline net::awaitable<void> setResponderVerificationStatus(
    std::shared_ptr<sdbusplus::asio::connection> conn, std::string service,
    std::string objPath, IdentityAuthCommon::VerificationStatus status)
{
    auto [ec] = co_await setProperty(
        *conn, service, objPath, IdentityAuthCommon::interface,
        IdentityAuthCommon::property_names::responder_verification_status,
        IdentityAuthCommon::convertVerificationStatusToString(status));
    if (ec)
    {
        LOG_ERROR("Failed to set ResponderVerificationStatus on {}: {}",
                  objPath, ec.message());
    }
}

/**
 * @brief Exchange application data with the responder (requester side).
 *
 * Calls ExchangeAppData on the SecureExchange object hosted by spdmd at
 * secureExchangePath.
 *
 * @param[in] conn     D-Bus connection.
 * @param[in] service  D-Bus service hosting the SecureExchange object (spdmd).
 *
 * @return true if the exchange completed, false on a D-Bus error.
 */
inline net::awaitable<bool> exchangeAppData(
    std::shared_ptr<sdbusplus::asio::connection> conn, std::string service)
{
    LOG_INFO("ExchangeAppData: calling {}.{} on {} (svc {})",
             SecureExchangeCommon::interface,
             SecureExchangeCommon::method_names::exchange_app_data,
             secureExchangePath, service);

    auto [ec] = co_await awaitable_dbus_method_call_void(
        *conn, service, secureExchangePath, SecureExchangeCommon::interface,
        SecureExchangeCommon::method_names::exchange_app_data);
    if (ec)
    {
        LOG_ERROR("ExchangeAppData failed on {}: {}", secureExchangePath,
                  ec.message());
        co_return false;
    }
    LOG_INFO("ExchangeAppData completed on {}", secureExchangePath);
    co_return true;
}
} // namespace spdm_attestation

/**
 * Strategy that performs attestation by calling SPDM directly.
 *
 * attest() validates the platform certificate (SPDM slot 0) and then gets and
 * validates the measurement (SPDM slot 1) of every MeasurementSet responder.
 * Once a responder is verified, application data is exchanged with it over
 * the SPDM secure session (ExchangeAppData).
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

        for (const auto& [objPath, serviceMap] : subtree)
        {
            if (serviceMap.empty())
            {
                LOG_ERROR("No owning service for {}", objPath);
                co_return false;
            }
            const auto& service = serviceMap.begin()->first;
            auto measurement =
                co_await spdm_measurement::getAndVerifyMeasurement(
                    conn, service, objPath);
            co_await spdm_attestation::setResponderVerificationStatus(
                conn, service, objPath,
                measurement ? spdm_attestation::IdentityAuthCommon::
                                  VerificationStatus::Success
                            : spdm_attestation::IdentityAuthCommon::
                                  VerificationStatus::Failed);
            if (!measurement)
            {
                co_return false;
            }
            if (!co_await spdm_attestation::exchangeAppData(conn, service))
            {
                co_return false;
            }
        }
        co_return true;
    }

    /**
     * Responder side: the requester's ExchangeAppData completed once the
     * SecureDataExchanged signal is emitted. Report it to @c handler as a
     * successful attestation (true).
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
            [handler =
                 std::move(handler)](boost::system::error_code ec,
                                     std::optional<sdbusplus::message_t> msg) {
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
