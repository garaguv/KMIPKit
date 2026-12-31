#pragma once

#include <cstdint>
#include <optional>
#include <ostream>
#include <string>
#include <vector>

#include "kmipkit/enums.hpp"
#include "kmipkit/errors.hpp"
#include "kmipkit/types.hpp"

namespace kmipkit {

namespace detail {
struct Purging;
} // namespace detail

/// What an object is linked to (`PurgePlan::links`). From 2.0.0 on.
struct PurgeLink {
    /// How.
    spec::LinkType link_type{};
    /// To which object.
    Id object{};
};

/// What `Client::purge` would do to an object, and all that it compares before: what
/// `Client::plan_purge` read. Of one moment: it is not for later, nor for a second time. To change a
/// field changes nothing of what a purge does. From 2.0.0 on.
class PurgePlan {
public:
    /// The version of KMIP of the connection, as `"3.0"`.
    std::string kmip_version{};
    /// Who the server says it is. With the two after it, what tells one server from another.
    std::optional<std::string> vendor_identification{};
    /// Its *Server Name*.
    std::optional<std::string> server_name{};
    /// Its *Server Serial Number*.
    std::optional<std::string> server_serial_number{};
    /// The object, as the server identifies it.
    Id unique_identifier{};
    /// Its *Object Type*.
    spec::ObjectType object_type{};
    /// When it was made: its *Initial Date*, in seconds since 1970.
    std::int64_t initial_date{};
    /// Its *State*.
    spec::State state{};
    /// Its names.
    std::vector<std::string> names{};
    /// Its *Cryptographic Algorithm*, if the server says one.
    std::optional<spec::CryptographicAlgorithm> cryptographic_algorithm{};
    /// Its *Cryptographic Length*, if the server says one.
    std::optional<std::int32_t> cryptographic_length{};
    /// What it is linked to, which stays as it is.
    std::vector<PurgeLink> links{};
    /// Why, as the program said it.
    std::optional<spec::RevocationReasonCode> reason_code{};
    /// The message of that reason.
    std::optional<std::string> reason_message{};
    /// What would be asked for, in order.
    std::vector<spec::Operation> steps{};
    /// All of it as text of several lines, for a person to read before saying yes.
    std::string text{};

private:
    friend struct detail::Purging;
    PurgePlan() = default;
    std::vector<std::uint8_t> plan_{};
};

/// Writes `plan.text`.
inline std::ostream& operator<<(std::ostream& out, const PurgePlan& plan) { return out << plan.text; }

/// What `Client::purge` did. From 2.0.0 on.
struct Purged {
    /// The object that was.
    Id unique_identifier{};
    /// What was done to it, in order.
    std::vector<Done> done{};
    /// Whether the server, asked after, says that there is no such object: that it no longer shows it
    /// to this client, and nothing of its disks.
    bool confirmed{false};
};

} // namespace kmipkit
