#pragma once

#include <chrono>
#include <cstdint>
#include <future>
#include <optional>
#include <stop_token>
#include <string>
#include <string_view>
#include <tuple>
#include <vector>

#include <kmipkit/attributes.hpp>
#include <kmipkit/async_pool.hpp>
#include <kmipkit/client.hpp>
#include <kmipkit/generated/constants.hpp>

#include "kmipkit/agility/keys.hpp"

namespace kmipkit::agility {

// The certificates of a server: which end soon, and their renewal (docs/certificates.md). They
// need no `Guard`. From 1.3.0 on.

/// What is added to the name of a certificate while `renew_certificate` has a *Certify* make the
/// new one.
inline constexpr std::string_view kRenewingSuffix = "-renewing";

/// A certificate of a server: its attributes, and what its X.509 value says. Its texts come from
/// the server: escape their control characters before a terminal sees them.
struct InventoryCertificate {
    Id unique_identifier{};
    /// Its names; one that was renewed has none.
    std::vector<std::string> names{};
    /// None if the server does not say it, or if it cannot be read, which `error` says.
    std::optional<spec::State> state{};
    /// Its subject, `CN=web.example.com, O=Example`.
    std::optional<std::string> subject{};
    /// Its *Subject Alternative Names*, `DNS:web.example.com`.
    std::vector<std::string> alternative_names{};
    /// The subject of who signed it.
    std::optional<std::string> issuer{};
    /// In hexadecimal.
    std::optional<std::string> serial_number{};
    /// In seconds, which hold any year of X.509: a `system_clock::time_point` may not.
    std::optional<std::chrono::sys_seconds> not_before{};
    /// Until when it is valid: the date in the certificate, not the *Deactivation Date* of the
    /// object.
    std::optional<std::chrono::sys_seconds> not_after{};
    /// The identifier of its public key in the server.
    std::optional<Id> public_key{};
    /// The identifier of the certificate that replaces it.
    std::optional<Id> replaced_by{};
    /// Whether it ends within the time asked, or has ended; false if it is not in use; none if it
    /// is not known, which is not a no.
    std::optional<bool> expiring{};
    /// Why it, or its *State*, could not be read.
    std::optional<std::string> error{};
    /// What it was signed with, by its name in OpenSSL: `sha256WithRSAEncryption`. From 1.4.0 on, as
    /// the two that follow.
    std::optional<std::string> signature_algorithm{};
    /// The algorithm of its public key, by its name in KMIP: `RSA`, `EC`, `ML-DSA-65`.
    std::optional<std::string> key_algorithm{};
    /// The bits of an RSA, a DSA or an EC key.
    std::optional<std::int32_t> key_length{};

    /// The three algorithms follow from the certificate, and are not compared.
    bool operator==(const InventoryCertificate& other) const {
        const auto compared = [](const InventoryCertificate& one) {
            return std::tie(one.unique_identifier, one.names, one.state, one.subject,
                one.alternative_names, one.issuer, one.serial_number, one.not_before, one.not_after,
                one.public_key, one.replaced_by, one.expiring, one.error);
        };
        return compared(*this) == compared(other);
    }
};

/// The certificates a client sees (`certificates`).
struct CertificateInventory {
    std::vector<InventoryCertificate> certificates{};
    /// False if the server did not give every certificate it says it has.
    bool complete{false};
    /// The library's JSON of it, as it was read (from 1.4.0 on). `Inventory::cbom` does not look at
    /// it: it writes the `certificates` there are.
    std::string json{};

    /// `json` says the same as the other two again, and is not compared.
    bool operator==(const CertificateInventory& other) const {
        return certificates == other.certificates && complete == other.complete;
    }
};

/// What `renew_certificate` did: the server has the new certificate, whatever the problems are.
struct Renewed {
    /// The new certificate, read afterwards.
    InventoryCertificate created{};
    /// The one it replaces, which the server keeps.
    InventoryCertificate replaced{};
    /// What is not as it should be; empty if nothing is. Look at them before you install the new
    /// one.
    std::vector<RotationProblem> problems{};

    bool operator==(const Renewed&) const = default;
};

/// The options of `renew_certificate`.
struct RenewOptions {
    /// After how long the new certificate is *Active* in the server; none for at once.
    std::optional<std::chrono::seconds> offset{};
    /// The public key of a new pair in the server, for a certificate of another key (*Certify*);
    /// none for the same key (*Re-certify*).
    std::optional<std::string> public_key{};
    /// A PKCS#10 certificate request, DER or PEM; not together with `public_key`. If its key is
    /// that of the certificate it is a *Re-certify*, otherwise a *Certify*.
    std::optional<std::vector<std::uint8_t>> certificate_request{};
    /// The attributes of the request, without a *Name* and, with an `offset`, without an
    /// *Activation Date*. If there are none, a *Certify* of a `public_key` has the subject of the
    /// old certificate.
    Attributes attributes{};
    /// Whether `public_key` is a *Reference* of KMIP 3.0. From 1.4.0 on.
    bool public_key_reference{false};
};

/// The certificates `client` sees, and which end within `within` or have ended
/// (`InventoryCertificate::expiring`). It only reads: a *Locate* for each page of `page_size`
/// certificates (0 for 500), then two requests for each one, whose dates are read from the
/// certificate itself. It fails only if they cannot be listed: one that cannot be read has its
/// `error`, and no `expiring`, of which a program that warns has to warn too. `time_limit` is as in
/// `inventory` (from 1.6.0 on).
[[nodiscard]] CertificateInventory certificates(
    Client& client, std::chrono::seconds within, std::uint32_t page_size = 0,
    std::chrono::milliseconds time_limit = {});

/// `certificates` over the connections of `pool`, without blocking a thread. From 1.4.0 on.
[[nodiscard]] std::future<CertificateInventory> certificates_async(
    AsyncPool& pool, std::chrono::seconds within, std::uint32_t page_size = 0,
    std::stop_token stop = {}, std::chrono::milliseconds time_limit = {});

/// `certificates` a request at a time, which the program sends with a client of KMIP `version`. From
/// 1.6.0 on.
[[nodiscard]] Steps<CertificateInventory> certificates_steps(
    Version version, std::chrono::seconds within, std::uint32_t page_size = 0,
    std::chrono::milliseconds time_limit = {});

/// Renews a certificate: the server issues another for the same subject, by *Re-certify* or, for
/// another key, by *Certify*, and its names move to it. The old one is neither revoked nor
/// destroyed.
///
/// Look at `Renewed::problems` before you install the new one: once the server made it this does
/// not fail. Before it, it throws `AgilityError`, or what the request threw: many servers do not
/// have *Re-certify*. `Status::NotKnown` if the certificate cannot be read, `Status::Several` if
/// it is not known which one renews it, `Status::Refused` if what is asked cannot be done. Call it
/// again with the same options if it was interrupted or has problems: it goes on with the
/// certificate made before.
Renewed renew_certificate(
    Client& client, std::string_view certificate, const RenewOptions& options = {});

/// `renew_certificate` of a certificate that may be an `Id::reference`, a *Reference* of KMIP 3.0.
/// From 1.4.0 on, a reference.
Renewed renew_certificate(Client& client, const Id& certificate, const RenewOptions& options = {});

/// `renew_certificate` over the connections of `pool`, without blocking a thread. It stops, once
/// `stop` asks, before its next request: once the new certificate is made it gives what was done,
/// with the rest in `Renewed::problems`. From 1.4.0 on.
[[nodiscard]] std::future<Renewed> renew_certificate_async(
    AsyncPool& pool, std::string_view certificate, const RenewOptions& options = {},
    std::stop_token stop = {});

/// The same, of a certificate that may be an `Id::reference`. From 1.4.0 on.
[[nodiscard]] std::future<Renewed> renew_certificate_async(
    AsyncPool& pool, const Id& certificate, const RenewOptions& options = {},
    std::stop_token stop = {});

/// `renew_certificate` a request at a time, as `certificates_steps`. From 1.6.0 on.
[[nodiscard]] Steps<Renewed> renew_certificate_steps(
    Version version, const Id& certificate, const RenewOptions& options = {});

} // namespace kmipkit::agility
