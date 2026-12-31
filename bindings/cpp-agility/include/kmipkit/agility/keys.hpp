#pragma once

#include <chrono>
#include <cstdint>
#include <future>
#include <optional>
#include <stop_token>
#include <string>
#include <string_view>
#include <tuple>
#include <variant>
#include <vector>

#include <kmipkit/async_pool.hpp>
#include <kmipkit/client.hpp>
#include <kmipkit/generated/constants.hpp>
#include <kmipkit/generated/operations.hpp>
#include <kmipkit/item.hpp>
#include <kmipkit/types.hpp>

#include "kmipkit/agility/steps.hpp"

namespace kmipkit::agility {

/// The request that makes a key by recipe (`Guard::key_request`), with the mark of the policies:
/// to send another way than `Guard::create_key`, in a batch or through a pool.
using KeyRequest = std::variant<CreateRequest, CreateKeyPairRequest>;

/// The key `Guard::create_key`, `Guard::rotate` or `Guard::migrate` made.
struct Created {
    /// The *Unique Identifier* of the object made, as the server wrote it (`Id::reference` if as a
    /// *Reference* of KMIP 3.0); of a pair, of the private key.
    Id unique_identifier{};
    /// Of a pair, the public key's.
    std::optional<Id> public_key{};

    bool operator==(const Created&) const = default;
};

/// What `Guard::key_or_create` gives. From 2.0.0 on.
struct KeyInUse {
    /// The *Unique Identifier* of the key, *Active* and compared with the recipe; as the server wrote it
    /// (`Id::reference` if as a *Reference* of KMIP 3.0).
    Id key{};
    /// Whether this call made it.
    bool created{false};
    /// What this call may have made besides, when its *Create* had no answer and the key of
    /// another was found; empty if nothing.
    std::vector<Left> left{};
};

/// Something that is not as it should be after a `Guard::rotate`, a `Guard::migrate` or a
/// `renew_certificate`, although the new key or certificate was made.
struct RotationProblem {
    enum class Kind {
        /// A new key does not have the name: another program rotated the key first, or the server
        /// does not move names. A migration that stopped before its end always has it: call it
        /// again.
        NameNotMoved,
        /// A new key is not *Active*, and does not wait for an *Offset*.
        NotActive,
        /// A date of a new key ends its use, or will before its next rotation.
        Dates,
        /// With an *Offset*, a replaced key was not left *Active*: no key protects data until it
        /// passes.
        ReplacedNotActive,
        /// A new key does not have the mark of the policies in force.
        NotMarked,
        /// Something could not be read, so it is not known to be right.
        Unread,
        /// The server made a key that is not what the recipe says, or answered with the one to
        /// replace. A rotation neither activates nor marks it; a migration does not move the name
        /// to it.
        NotAsRecipe,
        /// Of a migration: the links between the two keys could not be written, or one has
        /// another: another program replaces the key too. The name was not moved.
        NotLinked,
        /// Of a migration: the replaced key has other names, which lead to it.
        OtherNames,
        /// Of a renewal: the new certificate is not for the subject, the names or the key it had
        /// to be, or the server answered with the one to replace. Do not install it. From 1.3.0
        /// on.
        NotAsReplaced,
        /// Of a migration: the trial of the new pair could not be made, as when the program may not
        /// sign (`MigrateOptions::trial`). The name was not moved. From 2.0.0 on.
        NotTried,
        /// Of a migration: in the trial, the server did not say *Valid* of what the new pair signed,
        /// or said it of another text. The name was not moved. From 2.0.0 on.
        WrongAnswer,
        /// A kind of a newer library that this package does not know.
        Other,
    };

    /// What it is, for a program to decide by.
    Kind kind{Kind::Other};
    /// The same in words, with the identifier of the key; text of a server: escape its control
    /// characters before a terminal sees it.
    std::string message{};

    bool operator==(const RotationProblem&) const = default;
};

/// Its name: `"NAME_NOT_MOVED"`.
[[nodiscard]] std::string_view to_string(RotationProblem::Kind kind) noexcept;

/// What `Guard::rotate` or `Guard::migrate` did. A state is read afterwards; none if it could not
/// be read, and those of the public keys if it is not a pair.
struct Rotated {
    /// The new key, which has the name now.
    Created created{};
    std::optional<spec::State> state{};
    std::optional<spec::State> public_state{};
    /// The key it replaces, which the server keeps: what decrypts the data encrypted before.
    Created replaced{};
    std::optional<spec::State> replaced_state{};
    std::optional<spec::State> replaced_public_state{};
    /// What is not as it should be; empty if nothing is.
    std::vector<RotationProblem> problems{};

    bool operator==(const Rotated&) const = default;
};

/// The options of `Guard::migrate`. From 2.0.0 on.
struct MigrateOptions {
    /// Whether the new pair signs something of the library's own, and has it verified, before the
    /// name moves to it: turn it off if this program may not sign. Only pairs of Ed25519, Ed448,
    /// ML-DSA and SLH-DSA are tried.
    bool trial{true};
};

/// A key of a `MigrationPlan`. What is none, the server or the recipe did not say. From 2.0.0 on.
struct PlannedKey {
    /// The key; none if it is still to be made.
    std::optional<Id> unique_identifier{};
    std::optional<spec::CryptographicAlgorithm> algorithm{};
    /// In bits.
    std::optional<std::int32_t> length{};
    std::optional<spec::CryptographicUsageMask> usage{};
    /// None too if it is still to be made.
    std::optional<spec::State> state{};

    bool operator==(const PlannedKey&) const = default;
};

/// What `Guard::migrate` would do, as the server was when it was asked. It is advice: `migrate`
/// looks at everything again. From 2.0.0 on.
struct MigrationPlan {
    /// The recipe of the new key, and the name that moves.
    std::string recipe{};
    std::string name{};
    /// The key that loses the name, which stays in the server (of a pair, the private one), and its
    /// public key.
    PlannedKey replaced{};
    std::optional<PlannedKey> replaced_public{};
    /// The key that gets the name, and its public key.
    PlannedKey replacement{};
    std::optional<PlannedKey> replacement_public{};
    /// Whether an earlier migration made the new key and did not end: `migrate` goes on with it, and
    /// makes no other.
    bool goes_on{false};
    /// The certificates of the replaced public key, as its *Certificate Link* says: they are not of
    /// the new one, which needs its own. None if the server did not let it be read.
    std::optional<std::vector<Id>> certificates{};
    /// The usages of the replaced key, or of its public key, that neither new one has: 0 if none,
    /// none if a usage is not known.
    std::optional<spec::CryptographicUsageMask> other_operation{};
    /// Whether the new pair is tried before it gets the name, unless `MigrateOptions::trial` turns it
    /// off; none if the server did not say whether its uses are counted.
    std::optional<bool> trial{};
    /// All of it in words, a line for each thing.
    std::string text{};

    bool operator==(const MigrationPlan&) const = default;
};

/// A policy that the mark of a key names.
struct MarkedPolicy {
    std::string name{};
    /// Its version, 16 digits of its text's SHA-256.
    std::string version{};
    std::uint64_t serial{0};

    bool operator==(const MarkedPolicy&) const = default;
};

/// Whether the rules in force would allow a key to be made today.
struct RulesToday {
    enum class Answer {
        /// It could be made today.
        Allowed,
        /// A rule refuses it.
        Refused,
        /// Something is not known; or an answer of a newer library that this package does not know.
        Unknown,
        /// They were not asked, in an inventory without policies (the function `inventory`). From
        /// 1.4.0 on.
        NotAsked,
    };

    Answer answer{Answer::Unknown};
    /// With `Answer::Refused`, the policy.
    std::optional<std::string> policy{};
    /// With `Answer::Refused`, its rule.
    std::optional<std::string> rule{};
    /// Why it is refused, or what is not known; none if it is allowed.
    std::optional<std::string> why{};

    bool operator==(const RulesToday&) const = default;
};

/// A key of an `Inventory`. Its texts come from the server: escape their control characters
/// before a terminal sees them.
/// In an inventory without policies (the function `inventory`) nothing is said of them: `made_under`
/// and `today.answer` are `NotAsked`, `policies` is empty, and `recipe` and `due` are none.
struct InventoryKey {
    /// Which policies a key was made under, as its mark says.
    enum class MadeUnder {
        /// Those in force.
        InForce,
        /// Another version, or another set of policies.
        Other,
        /// It has no mark.
        Unmarked,
        /// Its mark cannot be read; or an answer of a newer library that this package does not
        /// know.
        Unknown,
        /// Not looked at, in an inventory without policies (the function `inventory`). From 1.4.0
        /// on.
        NotAsked,
    };

    Id unique_identifier{};
    spec::ObjectType object_type{};
    std::vector<std::string> names{};
    /// None if the server does not say it, as the two that follow.
    std::optional<spec::State> state{};
    std::optional<spec::CryptographicAlgorithm> algorithm{};
    /// Its *Cryptographic Length*.
    std::optional<std::int32_t> length{};
    MadeUnder made_under{MadeUnder::Unknown};
    /// The policies its mark names.
    std::vector<MarkedPolicy> policies{};
    /// The recipe its mark names.
    std::optional<std::string> recipe{};
    RulesToday today{};
    /// Whether it is older than its recipe's `rotate_every`; none if it is not known.
    std::optional<bool> due{};
    /// Why the key could not be read; in an inventory without policies, also which attribute the
    /// server gave and cannot be read.
    std::optional<std::string> error{};
    /// Whether it resists a quantum computer, from its algorithm and length; none if it is not
    /// known (from 1.2.0 on).
    std::optional<bool> quantum_safe{};

    /// `quantum_safe` follows from the algorithm and the length, and is not compared.
    bool operator==(const InventoryKey& other) const {
        const auto compared = [](const InventoryKey& key) {
            return std::tie(key.unique_identifier, key.object_type, key.names, key.state,
                key.algorithm, key.length, key.made_under, key.policies, key.recipe, key.today,
                key.due, key.error);
        };
        return compared(*this) == compared(other);
    }
};

/// Its name: `"IN_FORCE"`.
[[nodiscard]] std::string_view to_string(InventoryKey::MadeUnder made_under) noexcept;

struct CertificateInventory;

/// The keys a client sees (`Guard::inventory`, or the function `inventory` without policies).
struct Inventory {
    std::vector<InventoryKey> keys{};
    /// False if the server did not give every key it says it has.
    bool complete{false};
    /// The library's JSON of it, as it was read (from 1.2.0 on). `csv` and `cbom` do not look at it:
    /// they write the `keys` there are.
    std::string json{};

    /// The `keys` as CSV: a header, then a row for each. No request is sent. From 1.2.0 on.
    [[nodiscard]] std::string csv() const;
    /// The `keys` as a CycloneDX 1.6 CBOM in JSON. No request is sent. From 1.2.0 on.
    [[nodiscard]] std::string cbom() const;
    /// `cbom()` with the certificates of the same server, that `certificates` gave
    /// (docs/agility.md, "The certificates in the CBOM"). From 1.4.0 on.
    [[nodiscard]] std::string cbom(const CertificateInventory& certificates) const;

    /// `json` says the same as the other two again, and is not compared.
    bool operator==(const Inventory& other) const {
        return keys == other.keys && complete == other.complete;
    }
};

/// The keys `client` sees, compared with nothing: for a program without policies that wants to know
/// what is in the server. It needs no `Guard`. It only reads: a *Locate* for each page of
/// `page_size` keys (0 for 500), then a request for each key. It fails only if the keys cannot be
/// listed: one that cannot be read has its `error`. From 1.4.0 on.
///
/// `time_limit` is how long it may take in all; zero: an hour; negative: for as long as it takes. If
/// the server has not ended its list by then, it fails; if it has, those left have their `error`
/// (from 1.6.0 on).
[[nodiscard]] Inventory inventory(
    Client& client, std::uint32_t page_size = 0, std::chrono::milliseconds time_limit = {});

/// `inventory` over the connections of `pool`, without blocking a thread. From 1.4.0 on.
[[nodiscard]] std::future<Inventory> inventory_async(
    AsyncPool& pool, std::uint32_t page_size = 0, std::stop_token stop = {},
    std::chrono::milliseconds time_limit = {});

/// `inventory` without policies a request at a time, which the program sends with a client of KMIP
/// `version`. From 1.6.0 on.
[[nodiscard]] Steps<Inventory> inventory_steps(
    Version version, std::uint32_t page_size = 0, std::chrono::milliseconds time_limit = {});

/// Data a key encrypted, and all that *Decrypt* needs: what a program keeps, whole.
struct Encrypted {
    /// The identifier of the key, and not its name, which will lead to another.
    std::string unique_identifier{};
    /// The ciphertext.
    std::vector<std::uint8_t> data{};
    std::optional<std::vector<std::uint8_t>> iv_counter_nonce{};
    std::optional<std::vector<std::uint8_t>> authenticated_encryption_tag{};
    /// What was authenticated with it.
    std::optional<std::vector<std::uint8_t>> authenticated_encryption_additional_data{};
    /// The *Cryptographic Parameters* it was encrypted with; none for the key's own.
    std::optional<Item> cryptographic_parameters{};
    /// Whether `unique_identifier` is a *Reference* of KMIP 3.0, as a server that names its keys so
    /// gives it, and not an *Identifier*. From 1.4.0 on.
    bool reference{false};

    /// The key as a request of the core takes it. From 1.4.0 on.
    [[nodiscard]] Id id() const {
        return reference ? Id::reference(unique_identifier) : Id::of(unique_identifier);
    }

    /// What *Encrypt* answered, with what an answer does not have: the *Authenticated Encryption
    /// Additional Data* and the *Cryptographic Parameters* of the request. The answer has to have
    /// data and name the key with the identifier the server assigned, or a *Reference* of KMIP 3.0
    /// to it: a *Name* will lead to another key, and is refused.
    [[nodiscard]] static Encrypted of(
        const EncryptResponse& answer,
        std::optional<std::vector<std::uint8_t>> additional_data = std::nullopt,
        std::optional<Item> cryptographic_parameters = std::nullopt);

    bool operator==(const Encrypted&) const = default;
};

/// An old key, and how the data under it was encrypted: what the program knows of it, and not what
/// the data says (`ReencryptOptions::old_keys`). From 1.6.0 on.
struct OldKey {
    /// The identifier of the key.
    std::string unique_identifier{};
    /// The *Cryptographic Parameters* the data under it has to say, all of them; none if it has to
    /// say none, and they are the key's own.
    std::optional<Item> cryptographic_parameters{};
    /// Whether `unique_identifier` is a *Reference* of KMIP 3.0, as in `Encrypted`.
    bool reference{false};
};

/// The options of `Guard::reencrypt`.
struct ReencryptOptions {
    /// Whether the plaintext may come to this program and go back, if the server cannot do
    /// without it.
    bool through_the_client{false};
    /// Those of the new data; none for the key's own. For a mode with an IV, with *Random IV*.
    std::optional<Item> cryptographic_parameters{};
    /// The old keys whose data is encrypted again, each with the parameters of its data: the key and
    /// the parameters that the data says have to be those of one of them. Without any, the key has to
    /// be the one in use, or one it replaced, as the server's links say, and the data has to have a
    /// tag that the server checks. From 1.6.0 on.
    std::vector<OldKey> old_keys{};
};

/// One of the two keys of a `Guard::sign_dual`: the one in use named `name`.
struct SignWith {
    /// A recipe that makes a pair.
    std::string recipe{};
    std::string name{};
    /// Those to sign with; none for the key's own.
    std::optional<Item> cryptographic_parameters{};
};

/// A signature, and what verifies it.
struct KeySignature {
    /// The identifier of the public key of the one that signed.
    std::string public_key{};
    std::vector<std::uint8_t> signature{};
    /// Those it was made with; none for the key's own. If they come with the data, trust them as
    /// little as `public_key`: somebody else may choose a weak hash.
    std::optional<Item> cryptographic_parameters{};
    /// Whether `public_key` is a *Reference* of KMIP 3.0, as in `Encrypted`. From 1.4.0 on.
    bool reference{false};

    /// The public key as a request of the core takes it. From 1.4.0 on.
    [[nodiscard]] Id id() const {
        return reference ? Id::reference(public_key) : Id::of(public_key);
    }

    bool operator==(const KeySignature&) const = default;
};

/// The options of `Guard::verify_dual`. What each accepts is less than two good signatures of two
/// sound keys.
struct VerifyOptions {
    /// For a verifier that does not know one of the algorithms; who can forge either can forge the
    /// whole.
    bool one_is_enough{false};
    /// A signature counts although the policies refuse its key or its parameters today, or none is
    /// in force.
    bool accept_denied{false};
    /// Also if the server does not say the private key, as of a public key imported alone; then
    /// nobody says that it is *Compromised*.
    bool without_private_key{false};
};

} // namespace kmipkit::agility
