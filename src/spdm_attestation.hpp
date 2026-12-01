#pragma once
#include "beastdefs.hpp"
#include "dbusproperty_watcher.hpp"
#include "logger.hpp"
#include "sdbus_calls.hpp"
#include "spdm_measurement.hpp"

#include <xyz/openbmc_project/Attestation/IdentityAuthentication/common.hpp>

#include <memory>
#include <string>

namespace NSNAME
{
namespace spdm_attestation
{
using IdentityAuthCommon = sdbusplus::common::xyz::openbmc_project::
    attestation::IdentityAuthentication;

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
} // namespace spdm_attestation

/**
 * Strategy that performs attestation by calling SPDM directly.
 *
 * attest() validates the platform certificate (SPDM slot 0) and then gets the
 * measurement (SPDM slot 1) of every MeasurementSet responder. The
 * measurements are not validated yet.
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
        }
        co_return true;
    }

    static void watchAttestationState(
        [[maybe_unused]] net::io_context& ioc,
        [[maybe_unused]] const std::shared_ptr<sdbusplus::asio::connection>&
            conn,
        [[maybe_unused]] WatchHandler<bool> auto handler)
    {
        LOG_ERROR("SPDM attestation state watcher is not implemented");
    }
};
} // namespace NSNAME
