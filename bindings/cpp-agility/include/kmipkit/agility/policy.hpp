#pragma once

#include <array>
#include <chrono>
#include <cstdint>
#include <future>
#include <memory>
#include <optional>
#include <stop_token>
#include <string>
#include <string_view>
#include <vector>

#include <kmipkit/async_pool.hpp>
#include <kmipkit/client.hpp>
#include <kmipkit/generated/constants.hpp>
#include <kmipkit/item.hpp>

#include "kmipkit/agility/check.hpp"
#include "kmipkit/agility/keys.hpp"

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

    /// `text`, a policy, with its signature as the last line. A key that signs a digest signs the
    /// SHA-256.
    [[nodiscard]] std::string sign(std::string_view text) const;

    /// As `sign`, with the digest named `digest`: "sha256", "sha384", "sha512", "sha3-256",
    /// "sha3-384", "sha3-512" or "sm3"; none for a key that signs the text itself (Ed25519, ML-DSA).
    /// Throws `Status::Signature` for any other, or if the key does not sign that way. From 1.4.0
    /// on, with kmipkit_agility_c 1.3.0 or later.
    [[nodiscard]] std::string sign_with(
        std::string_view text, std::optional<std::string_view> digest) const;

private:
    friend struct detail::Access;
    SigningKey() = default;
    std::shared_ptr<kmip_agility_signing_key> key_;
};

/// What a recipe of a policy says (`Policy::recipe`). From 1.4.0 on.
struct Recipe {
    std::string name{};
    /// What it makes and the attributes it sets, as the request that makes it: a *Create*, or a
    /// *Create Key Pair* for a pair. As written: it has no name nor the mark of the policies, which
    /// `Guard::key_request` adds.
    KeyRequest makes{};
    /// Its `rotate_every`: how old a key may be before `Guard::rotate_if_due` rotates it; none if it
    /// is never due.
    std::optional<std::chrono::seconds> rotate_every{};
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

    /// What its recipe `name` says; none if it does not have it. From 1.4.0 on, with
    /// kmipkit_agility_c 1.3.0 or later.
    [[nodiscard]] std::optional<Recipe> recipe(std::string_view name) const;

    /// This policy limited by `floor`: the floor's rules come first and are always applied, with
    /// `floor/` before their names, then this policy's own. The floor's recipes are not used, and of
    /// a deprecated policy only the floor is left. Throws `Status::InvalidPolicy` if a recipe of this
    /// policy breaks a rule of the floor. From 1.4.0 on, with kmipkit_agility_c 1.3.0 or later.
    [[nodiscard]] Policy under(const Policy& floor) const;

    /// Whether the server of `client` can make the key of each recipe, as far as can be known
    /// without making one: a *Query* is sent and nothing else, and the policy is not applied
    /// (docs/agility.md#can-the-kms-do-it). The *Query* passes the client's hook, as any other
    /// request. If it fails, throws the client's own error, and `AgilityError` if its answer
    /// cannot be read.
    [[nodiscard]] KmsReport check(Client& client) const;

    /// `check` over the connections of `pool`, without blocking a thread: what the other gives, or
    /// throws, is in the future. From 1.4.0 on.
    [[nodiscard]] std::future<KmsReport> check_async(
        AsyncPool& pool, std::stop_token stop = {}) const;

    /// What `check_answer` reads of a *Query*. From 1.3.0 on.
    static constexpr std::array kCheckAsks{
        spec::QueryFunction::QueryOperations, spec::QueryFunction::QueryObjects,
        spec::QueryFunction::QueryServerInformation};

    /// The report of `check` from the answer of a server to a *Query* of `kCheckAsks` that the
    /// program sent itself: nothing is sent. `answer` is its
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
