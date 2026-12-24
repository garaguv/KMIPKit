#pragma once

#include <cstdint>
#include <vector>

#include "detail/json.hpp"
#include "kmipkit/agility/central.hpp"
#include "kmipkit/agility/check.hpp"
#include "kmipkit/agility/error.hpp"
#include "kmipkit/agility/keys.hpp"

namespace kmipkit::agility::detail {

// What the library's answers say, in the types of this package. A word or a number it does not
// know is `Other` or `Unknown`, and a key of JSON it does not know is passed over.

SignatureCheck signature_check_of(std::uint32_t number, const char* why);
std::vector<RotationProblem> problems_of(const Json& json);
Rotated rotated_of(const Json& json);
Inventory inventory_of(const Json& json);
KmsReport report_of(const Json& json);
std::vector<CheckAnswer> answers_of(const Json& json);
std::vector<ClientReport> clients_of(const Json& json);

} // namespace kmipkit::agility::detail
