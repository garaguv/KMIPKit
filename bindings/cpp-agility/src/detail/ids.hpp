#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <utility>

#include <kmipkit/types.hpp>

#include "detail/call.hpp"
#include "kmipkit_agility.h"

namespace kmipkit::agility::detail {

/// The identifier `text`, of the kind of number `kind` (`KMIP_ID_*`).
inline Id id_of(std::string text, std::uint32_t kind) {
    return Id{std::move(text), static_cast<IdKind>(kind), 0};
}

/// A copy of the one the library gave; none if it has none.
inline std::optional<Id> id_of(const kmip_id& id) {
    return id.text == nullptr ? std::nullopt : std::optional(id_of(id.text, id.kind));
}

/// The identifier `text` for the library, a reference or not; it points to `text`.
inline kmip_id c_id(const char* text, bool reference) noexcept {
    return {text, reference ? KMIP_ID_REFERENCE : KMIP_ID_TEXT, 0};
}

}  // namespace kmipkit::agility::detail
