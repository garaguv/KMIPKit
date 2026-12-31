#pragma once

#include <kmipkit.h>

#include "kmipkit/errors.hpp"
#include "kmipkit/kem.hpp"

namespace kmipkit::detail {

/// A copy of what was left.
std::vector<Left> get_left(const kmip_left_list& list);

/// A copy of a shared key.
SharedKey get_shared(const kmip_shared_key& c);

/// The usage as C takes it: 0 if it is not said, and never if it says none.
std::uint32_t usage_of(const SharedKeyOptions& how);

}  // namespace kmipkit::detail
