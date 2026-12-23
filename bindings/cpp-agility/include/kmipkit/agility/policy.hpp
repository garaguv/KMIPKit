#pragma once

#include <array>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include <kmipkit/client.hpp>
#include <kmipkit/generated/constants.hpp>
#include <kmipkit/item.hpp>

#include "kmipkit/agility/check.hpp"

struct kmip_agility_policy;
struct kmip_agility_signing_key;
struct kmip_agility_trusted_key;

namespace kmipkit::agility {

namespace detail {
struct Access;
} // namespace detail

/// A public key that signed policies are checked with. Copies share the key.
class TrustedKey {
public:
    /// The public key in `pem`. Throws `Status::Signature` if it is not one.
    [[nodiscard]] static TrustedKey from_pem(std::string_view pem);

private:
    friend struct detail::Access;
    TrustedKey() = default;
    std::shared_ptr<kmip_agility_trusted_key> key_;
};

/// A private key that signs policies (docs/rust/agility.md#signed-policies). Copies share the key.
class SigningKey {
public:
    /// The private key in `pem`, of any algorithm OpenSSL signs with. Throws `Status::Signature`
    /// if it is not one. The caller wipes `pem` (`secure_erase`).
    [[nodiscard]] static SigningKey from_pem(std::string_view pem);

    /// `text`, a policy, with its signature as the last line.
    [[nodiscard]] std::string sign(std::string_view text) const;

private:
    friend struct detail::Access;
    SigningKey() = default;
    std::shared_ptr<kmip_agility_signing_key> key_;
};

/// A policy, read and checked (docs/agility/policy-format.md): what may be sent, and how each key
/// of a recipe is made. It does not change once read, and copies share it.
class Policy {
public:
    /// Reads and checks the policy in `text`, YAML. Throws `Status::InvalidPolicy`, with the line,
    /// column and key of the problem.
    [[nodiscard]] static Policy from_yaml(std::string_view text);

    /// Reads and checks the policy in the file `path`. Throws `Status::Io` or
    /// `Status::InvalidPolicy`.
    [[nodiscard]] static Policy from_file(std::string_view path);

    /// Reads and checks the policy in `text`, which must be signed by one of `keys`
    /// (docs/rust/agility.md#signed-policies). Throws `Status::InvalidPolicy`.
    [[nodiscard]] static Policy from_signed_yaml(
        std::string_view text, const std::vector<TrustedKey>& keys);

    /// Its `name`: what the policy is known by.
    [[nodiscard]] const std::string& name() const noexcept { return name_; }
    /// Its version: the first 16 hexadecimal digits of the SHA-256 of the text it was read from,
    /// signature included.
    [[nodiscard]] const std::string& version() const noexcept { return version_; }
    /// Its `serial`.
    [[nodiscard]] std::uint64_t serial() const noexcept { return serial_; }
    /// Whether it says `deprecated: true`: it is then no longer applied.
    [[nodiscard]] bool deprecated() const noexcept { return deprecated_; }
    /// The names of its recipes.
    [[nodiscard]] const std::vector<std::string>& recipes() const noexcept { return recipes_; }

    /// Whether the server of `client` can make the key of each recipe, as far as can be known
    /// without making one: a *Query* is sent and nothing else, and the policy is not applied
    /// (docs/agility.md#can-the-kms-do-it). The *Query* passes the client's hook, as any other
    /// request. If it fails, throws the client's own error, and `AgilityError` if its answer
    /// cannot be read.
    [[nodiscard]] KmsReport check(Client& client) const;

    /// What `check_answer` reads of a *Query*. From 1.3.0 on.
    static constexpr std::array kCheckAsks{
        spec::QueryFunction::QueryOperations, spec::QueryFunction::QueryObjects,
        spec::QueryFunction::QueryServerInformation};

    /// The report of `check` from the answer of a server to a *Query* of `kCheckAsks` that the
    /// program sent itself, with an asynchronous pool for example: nothing is sent. `answer` is its
    /// payload, as `send_raw` of a client or of a pool gives it, and `version` that of KMIP it was
    /// asked over. Throws `AgilityError` if it cannot be read. From 1.3.0 on.
    [[nodiscard]] KmsReport check_answer(const Item& answer, Version version) const;

private:
    friend struct detail::Access;
    explicit Policy(kmip_agility_policy* policy);

    std::shared_ptr<kmip_agility_policy> policy_;
    std::string name_{};
    std::string version_{};
    std::uint64_t serial_{0};
    bool deprecated_{false};
    std::vector<std::string> recipes_{};
};

} // namespace kmipkit::agility
