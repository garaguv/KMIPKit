#pragma once

#include <chrono>
#include <cstdint>
#include <optional>
#include <vector>

#include "arena.hpp"
#include "convert.hpp"

namespace kmipkit::detail {

PollResponse from_c(const kmip_poll_response& c);

/// A wait on this thread: `send` is the function of C, given the value, the wait, the call, and where
/// the response and the error go. `stops` says whether to stop.
template <typename Stops, typename Send>
PollResponse blocking_wait(const std::vector<std::uint8_t>& value,
    std::optional<std::chrono::milliseconds> up_to,
    const WaitOptions& how,
    const Stops& stops,
    const Send& send) {
    Arena arena;
    kmip_wait* wait = arena.wait(up_to, how);
    wait->stop = [](void* user) -> bool { return (*static_cast<const Stops*>(user))(); };
    wait->stop_user = const_cast<Stops*>(&stops);
    kmip_poll_response polled = {};
    polled.size = sizeof(polled);
    ResponseGuard guard(&polled);
    kmip_error* err = nullptr;
    const kmip_status st = send(arena.bytes(value), wait, arena.call_options(how.call), &polled, &err);
    if (st != KMIP_STATUS_OK) {
        throw_error(st, err);
    }
    return from_c(polled);
}

} // namespace kmipkit::detail
