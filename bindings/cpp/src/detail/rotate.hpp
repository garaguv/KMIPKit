#pragma once

#include <cstdint>
#include <optional>
#include <span>

#include "convert.hpp"
#include "kmipkit/rotate.hpp"

namespace kmipkit::detail {

/// A copy of what a rotation did.
inline RotatedKey get_rotated(const kmip_rotated_key& c) {
    const auto state = [](std::uint32_t of) {
        return of == 0 ? std::nullopt : std::optional(static_cast<spec::State>(of));
    };
    RotatedKey rotated;
    rotated.unique_identifier = get_id(c.unique_identifier);
    rotated.state = state(c.state);
    rotated.public_state = state(c.public_state);
    rotated.replaced = get_id(c.replaced);
    rotated.replaced_state = state(c.replaced_state);
    rotated.replaced_public_state = state(c.replaced_public_state);
    if (c.is_pair) {
        rotated.public_key = get_id(c.public_key);
        rotated.replaced_public_key = get_id(c.replaced_public_key);
    }
    for (const kmip_key_problem& problem : std::span(c.problems.items, c.problems.count)) {
        rotated.problems.push_back({static_cast<KeyProblemKind>(problem.kind), get_text(problem.message)});
    }
    return rotated;
}

} // namespace kmipkit::detail
