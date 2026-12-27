#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "detail/json.hpp"
#include "kmipkit/agility/central.hpp"
#include "kmipkit/agility/certificates.hpp"
#include "kmipkit/agility/check.hpp"
#include "kmipkit/agility/error.hpp"
#include "kmipkit/agility/keys.hpp"

namespace kmipkit::agility::detail {

// What the library's answers say, in the types of this package. A word or a number it does not
// know is `Other` or `Unknown`, and a key of JSON it does not know is passed over.

/// The identifier `name` of an object, of the kind next to it (a text, from a library older than
/// 1.5.0); none for null.
std::optional<Id> id_in(const Json& json, const std::string& name);
SignatureCheck signature_check_of(std::uint32_t number, const char* why);
std::vector<RotationProblem> problems_of(const Json& json);
Rotated rotated_of(const Json& json);
Inventory inventory_of(const Json& json);
KmsReport report_of(const Json& json);
std::vector<CheckAnswer> answers_of(const Json& json);
std::vector<ClientReport> clients_of(const Json& json);
/// All but `has_trouble`.
CentralStatus status_of(const Json& json);

/// The JSON the library reads, of the keys, or the certificates, there are now.
std::string json_of(const Inventory& inventory);
std::string json_of(const CertificateInventory& inventory);

} // namespace kmipkit::agility::detail
