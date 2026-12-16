#pragma once
#include "beastdefs.hpp"
#include "dbusproperty_watcher.hpp"
#include "logger.hpp"
#include "sdbus_calls.hpp"
#include "spdm_measurement.hpp"

#include <memory>
#include <string>

namespace NSNAME
{
/**
 * Strategy that performs attestation by calling SPDM directly.
 *
 * attest() validates the platform certificate (SPDM slot 0) and then gets the
 * measurement (SPDM slot 1) of every MeasurementSet responder. The
 * measurements are not validated yet. For each responder, application data is
 * then exchanged over the SPDM secure session (ExchangeAppData).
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
            if (!co_await spdm_measurement::exchangeAppData(conn, service))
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
