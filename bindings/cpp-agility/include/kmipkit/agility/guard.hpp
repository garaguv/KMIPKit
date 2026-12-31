#pragma once

#include <array>
#include <chrono>
#include <cstdint>
#include <functional>
#include <future>
#include <memory>
#include <optional>
#include <span>
#include <stop_token>
#include <string>
#include <string_view>
#include <vector>

#include <kmipkit/async_pool.hpp>
#include <kmipkit/client.hpp>
#include <kmipkit/generated/constants.hpp>
#include <kmipkit/item.hpp>
#include <kmipkit/request_hook.hpp>

#include "kmipkit/agility/error.hpp"
#include "kmipkit/agility/keys.hpp"
#include "kmipkit/agility/policy.hpp"
#include "kmipkit/agility/steps.hpp"

namespace kmipkit::agility {

namespace detail {
struct GuardState;
} // namespace detail

/// What a guard does with what its policies find. A number that is not here is one of a newer
/// library.
enum class Mode : std::uint32_t {
    /// Nothing: every request is sent as it is.
    Off = 0u,
    /// Only report: what would be refused or filled in is sent as it is, and told to the listener.
    Warn = 1u,
    /// Refuse what the policies do not allow, and fill in what they say.
    Enforce = 2u,
};

/// Its name: `"ENFORCE"`.
[[nodiscard]] std::string_view to_string(Mode mode) noexcept;

/// Where a guard writes, in each object it makes, which policies it was made under
/// (docs/agility.md#which-policies-each-object-was-made-under). A number that is not here is one
/// of a newer library.
enum class PolicyTag : std::uint32_t {
    /// An *Application Specific Information* of namespace `Guard::kTagNamespace` (the default).
    ApplicationSpecificInformation = 0u,
    /// A vendor attribute `Guard::kTagVendor` / `Guard::kTagAttribute`.
    VendorAttribute = 1u,
    /// The *Description*.
    Description = 2u,
    /// Nowhere.
    Off = 3u,
};

/// What a rule of a policy did or found in a request.
struct Finding {
    /// What a finding is. A number that is not here is one of a newer library: the message says
    /// what happened.
    enum class Kind : std::uint32_t {
        /// The request was refused, or would have been.
        Refused = 1u,
        /// A rule of `effect: warn` matched.
        Warned = 2u,
        /// A field was filled in, or would have been.
        Filled = 3u,
        /// The policy could not be had, and the store refuses.
        Unavailable = 4u,
        /// The object was sent unmarked: the program wrote the attribute the mark goes in
        /// (`Guard::set_tag`) itself.
        NotMarked = 5u,
    };

    /// The policy's `name`.
    std::string policy{};
    /// The rule's `rule`; "" for `Kind::Unavailable` and `Kind::NotMarked`.
    std::string rule{};
    Kind kind{};
    /// The operation, or 0.
    spec::Operation operation{};
    /// What it found, in words: `Cryptographic Algorithm DES is denied`.
    std::string message{};
    /// Whether it was applied: false in `Mode::Warn` for a refusal or a field filled in, which
    /// were only reported.
    bool enforced{false};
};

/// Policies applied to every request of the clients it is the request hook of (`hook`), and keys
/// made by recipe (`create_key`). Move-only. Its functions may be called from any thread, and
/// `close` while another call of it runs, which ends as if it had not been closed. Closed, or
/// destroyed, it refuses every request. A guard of a store keeps the store alive, so that it
/// keeps following it.
///
/// ```cpp
/// const auto policy = agility::Policy::from_file("payments.yaml");
/// agility::Guard guard(policy, agility::Mode::Enforce);
/// options.request_hook = guard.hook();
/// auto client = Client::connect(options);
/// const auto key = guard.create_key(client, "payments-dek", "orders-2026");
/// ```
class Guard {
public:
    /// The namespace of the mark in an *Application Specific Information*.
    static constexpr std::string_view kTagNamespace = "kmipkit-agility";
    /// The vendor of the mark as a vendor attribute.
    static constexpr std::string_view kTagVendor = "kmipkit";
    /// The name of the mark as a vendor attribute.
    static constexpr std::string_view kTagAttribute = "agility-policy";
    /// What the name of the public key of a pair ends with.
    static constexpr std::string_view kPublicSuffix = "-public";
    /// What is added to a name while `migrate` makes the new key.
    static constexpr std::string_view kMigratingSuffix = "-migrating";

    /// A guard with `policy` in `mode`.
    Guard(const Policy& policy, Mode mode);

    Guard(const Guard&) = delete;
    Guard& operator=(const Guard&) = delete;
    Guard(Guard&&) noexcept = default;
    Guard& operator=(Guard&& other) noexcept;
    ~Guard() noexcept;

    /// From now on it refuses every request, and its listener is called no more. Closing twice
    /// does nothing.
    void close() noexcept;

    /// Puts `policy` in force, alone, for the requests from now on.
    void set_policy(const Policy& policy);

    /// Changes the mode for the requests from now on.
    void set_mode(Mode mode);
    [[nodiscard]] Mode mode() const;

    /// Changes where the guard writes which policies each object was made under;
    /// `PolicyTag::ApplicationSpecificInformation` by default.
    void set_tag(PolicyTag tag);
    [[nodiscard]] PolicyTag tag() const;

    /// The policies in force, by name, taken at once.
    [[nodiscard]] std::vector<Policy> policies() const;

    /// Calls `listener` with every finding from now on, on the thread that sends the request,
    /// before it is sent; an empty one stops it. Once that returns, or once the guard is closed,
    /// the old listener is called no more. It must be quick and must not block; what it throws is
    /// logged. It may use its guard (a request of its own is decided, and its findings told, on
    /// the same thread), but not change its own listener (`Status::InvalidArgument`).
    /// Called from inside a listener, of any guard or store, this does not wait for the calls in
    /// progress on other threads.
    void on_finding(std::function<void(const Finding&)> listener);

    /// What the policies say of the request message `message`: the request hook's answer.
    [[nodiscard]] Verdict decide(const Item& message) const;

    /// The request hook of this guard, for `ClientOptions::request_hook` or
    /// `Client::set_request_hook`. A message the guard cannot read is refused, not sent: the
    /// policies are always followed. It may outlive the guard, and then refuses everything.
    [[nodiscard]] RequestHook hook() const;

    /// The request `create_key` sends: the key the recipe `recipe` says, named `name` (of a pair,
    /// the private key), in the KMIP version of the client it is sent with, with the mark of the
    /// policies. Throws `Status::Refused` if no policy in force has the recipe, or its policy is
    /// deprecated.
    [[nodiscard]] KeyRequest key_request(
        std::string_view recipe, std::string_view name, Version version) const;

    /// Makes the key the recipe `recipe` of a policy in force says, named `name` (a pair: the
    /// private key `name`, the public key `name` + `kPublicSuffix`). This guard should be the hook
    /// of `client`. Throws `Status::Refused` if no policy in force has the recipe, before anything
    /// is sent, and `Status::Internal` if the server answered without the text of an identifier: it
    /// may have made the key.
    Created create_key(Client& client, std::string_view recipe, std::string_view name) const;

    // The functions with `_async` do the same over the connections of an `AsyncPool`, whose hook
    // this guard should be, without blocking a thread: what the other gives, or throws, is in the
    // future. The pool may be destroyed or closed meanwhile: the requests left fail. From 1.4.0
    // on.

    /// `create_key` over `pool`.
    [[nodiscard]] std::future<Created> create_key_async(
        AsyncPool& pool, std::string_view recipe, std::string_view name,
        std::stop_token stop = {}) const;

    /// The *Unique Identifier* of the *Active* key named `name`; of a pair, the private key's, and
    /// `name` + `kPublicSuffix` leads to the public one. It asks the server each time, so it
    /// follows a rotation. `client` sends each request, which its hook sees, as in the functions
    /// that follow. Throws `Status::NotFound` or `Status::Several` if it is not one key;
    /// `Status::NotKnown` if the server did not look at the name. The identifier is as the server
    /// wrote it: `Id::reference` if as a *Reference* of KMIP 3.0.
    [[nodiscard]] Id key(Client& client, std::string_view name) const;

    /// `key` over `pool`.
    [[nodiscard]] std::future<Id> key_async(
        AsyncPool& pool, std::string_view name, std::stop_token stop = {}) const;

    /// `key` a request at a time, which the program sends with a client of KMIP `version`; so do the
    /// functions with `_steps` that follow. From 1.6.0 on.
    [[nodiscard]] Steps<Id> key_steps(Version version, std::string_view name) const;

    /// The key in use named `name`, or a new one that the recipe `recipe` says if nobody has the
    /// name: for a program that starts and wants its key. The key was read, and it is *Active*
    /// and compared with the recipe. Unlike `create_key`, which leaves a key *Pre-Active*, this
    /// one gives it *Active*. Symmetric keys only. From 2.0.0 on.
    ///
    /// What is compared with the recipe: the type, the algorithm, the length and the usage mask;
    /// *Sensitive* and *Extractable*, if it says them; a *Protection Storage Mask* or a *NIST Key
    /// Type* that the server gives; and the recipe that the mark of the key names. Nothing else
    /// that the recipe sets is, as an *Object Group*: the server or somebody may have changed it
    /// since.
    ///
    /// It never destroys, renames nor activates what another made, and what it made stays. Nothing
    /// is made if an archived object has the name, or if a key waits for it
    /// (`Status::Unfinished`): `migrate`, called again, ends that. More than 16 objects with the
    /// name are `Status::NotKnown`.
    ///
    /// KMIP has no request that makes a key only if there is none. Where names are unique, as KMIP
    /// says, two programs at once end with one key. On a server that repeats names (Eviden KMS
    /// does) they may make two, and one of them at least gets `Status::Several`: make the keys of
    /// such a server from one place, or before the programs start.
    ///
    /// Throws as `rotate`, and `Status::Interrupted` after a *Create* whose answer did not come, or
    /// if something failed after it.
    KeyInUse key_or_create(
        Client& client, std::string_view recipe, std::string_view name) const;

    /// `key_or_create` over `pool`. One that `stop` stops sends no more: if the server had made the
    /// key by then, it is `Status::Interrupted`. From 2.0.0 on.
    [[nodiscard]] std::future<KeyInUse> key_or_create_async(
        AsyncPool& pool, std::string_view recipe, std::string_view name,
        std::stop_token stop = {}) const;

    /// `key_or_create` a request at a time. From 2.0.0 on.
    [[nodiscard]] Steps<KeyInUse> key_or_create_steps(
        Version version, std::string_view recipe, std::string_view name) const;

    /// Gives the key named `name`, made as the recipe `recipe` says, new material with *Re-key*
    /// (*Re-key Key Pair* for a pair): a new key that has its name, *Active* after `offset`, or at
    /// once. The old one is left as the server leaves it.
    ///
    /// Look at `Rotated::problems`: once the server made the new key this does not fail, whatever
    /// the requests that follow throw (the connection lost, the client closed, a hook that
    /// refuses). Before it, it throws `AgilityError`, or what the request threw. If that was the
    /// *Re-key*, and not a refusal, the server may have made the key: ask `key` before trying
    /// again.
    ///
    /// Throws `Status::NotFound`, `Several`, `NotAsRecipe`, `NotKnown` or `Expired`, and
    /// `Status::Refused` if no policy in force has the recipe.
    Rotated rotate(
        Client& client,
        std::string_view recipe,
        std::string_view name,
        std::optional<std::chrono::seconds> offset = std::nullopt) const;

    /// `rotate` over `pool`.
    ///
    /// It stops, once `stop` asks, before its next request and never in the middle of one: once
    /// the new key is made it gives what was done, with the rest in `Rotated::problems`.
    [[nodiscard]] std::future<Rotated> rotate_async(
        AsyncPool& pool,
        std::string_view recipe,
        std::string_view name,
        std::optional<std::chrono::seconds> offset = std::nullopt,
        std::stop_token stop = {}) const;

    /// `rotate` a request at a time. From 1.6.0 on.
    [[nodiscard]] Steps<Rotated> rotate_steps(
        Version version, std::string_view recipe, std::string_view name,
        std::optional<std::chrono::seconds> offset = std::nullopt) const;

    /// `rotate` if the key is older than the `rotate_every` of its recipe; none if it is not, or
    /// its recipe has none. Nothing calls it by itself: call it from one program, or one scheduled
    /// task.
    std::optional<Rotated> rotate_if_due(
        Client& client,
        std::string_view recipe,
        std::string_view name,
        std::optional<std::chrono::seconds> offset = std::nullopt) const;

    /// `rotate_if_due` over `pool`; it stops as `rotate_async`.
    [[nodiscard]] std::future<std::optional<Rotated>> rotate_if_due_async(
        AsyncPool& pool,
        std::string_view recipe,
        std::string_view name,
        std::optional<std::chrono::seconds> offset = std::nullopt,
        std::stop_token stop = {}) const;

    /// `rotate_if_due` a request at a time. From 1.6.0 on.
    [[nodiscard]] Steps<std::optional<Rotated>> rotate_if_due_steps(
        Version version, std::string_view recipe, std::string_view name,
        std::optional<std::chrono::seconds> offset = std::nullopt) const;

    /// The keys `client` sees, and of each, which policies it was made under, whether the rules
    /// would allow it today and whether it is due to rotate. It only reads: a *Locate* for each
    /// `page_size` keys (0: 500), then a request for each key. It fails only if the keys cannot be
    /// listed. `time_limit` is as in the `inventory` without policies (from 1.6.0 on).
    [[nodiscard]] Inventory inventory(
        Client& client, std::uint32_t page_size = 0,
        std::chrono::milliseconds time_limit = {}) const;

    /// `inventory` over `pool`.
    [[nodiscard]] std::future<Inventory> inventory_async(
        AsyncPool& pool, std::uint32_t page_size = 0, std::stop_token stop = {},
        std::chrono::milliseconds time_limit = {}) const;

    /// `inventory` a request at a time. From 1.6.0 on.
    [[nodiscard]] Steps<Inventory> inventory_steps(
        Version version, std::uint32_t page_size = 0,
        std::chrono::milliseconds time_limit = {}) const;

    /// Replaces the *Active* key named `name` with a new one, made as the recipe says now, if it
    /// is not what the recipe says (its algorithm, length or usage mask, of either key of a pair);
    /// none if it is already. The old key is left *Active* and without the name, for the data
    /// under it (`reencrypt`); nothing here revokes or destroys a key.
    ///
    /// Look at `Rotated::problems`: once the server made the new key this does not fail. With
    /// `RotationProblem::Kind::NameNotMoved` it stopped before its end: call it again, and it goes
    /// on with the same key. While the name moves, for a moment no key has it. If the request that
    /// makes the key fails without an answer, the server may have made it: the next call finds it
    /// and says so.
    ///
    /// Throws as `rotate`, and `Status::Unfinished` if there are keys of an earlier migration it
    /// cannot go on with (`AgilityError::unfinished`).
    ///
    /// A new pair of Ed25519, Ed448, ML-DSA or SLH-DSA is tried before it gets the name (from 2.0.0
    /// on): it signs a text of the library's own, and the server has to say that the signature is
    /// valid, and that it is not of another text. So this program needs to be allowed to *Sign* and
    /// *Signature Verify*, or to turn it off with `options`. `plan_migration` says what this would do.
    std::optional<Rotated> migrate(
        Client& client, std::string_view recipe, std::string_view name,
        const MigrateOptions& options = {}) const;

    /// `migrate` over `pool`; it stops as `rotate_async`.
    [[nodiscard]] std::future<std::optional<Rotated>> migrate_async(
        AsyncPool& pool, std::string_view recipe, std::string_view name,
        std::stop_token stop = {}) const;
    /// With its options. From 2.0.0 on.
    [[nodiscard]] std::future<std::optional<Rotated>> migrate_async(
        AsyncPool& pool, std::string_view recipe, std::string_view name,
        const MigrateOptions& options, std::stop_token stop = {}) const;

    /// `migrate` a request at a time. From 1.6.0 on.
    [[nodiscard]] Steps<std::optional<Rotated>> migrate_steps(
        Version version, std::string_view recipe, std::string_view name,
        const MigrateOptions& options = {}) const;

    /// What `migrate` would do to the key named `name`; none if there is nothing to do. It changes
    /// nothing: it only looks for the keys and reads their attributes, and it throws where `migrate`
    /// would before it makes a key. It is advice: `migrate` looks at everything again. From 2.0.0 on.
    [[nodiscard]] std::optional<MigrationPlan> plan_migration(
        Client& client, std::string_view recipe, std::string_view name) const;

    /// `plan_migration` over `pool`. From 2.0.0 on.
    [[nodiscard]] std::future<std::optional<MigrationPlan>> plan_migration_async(
        AsyncPool& pool, std::string_view recipe, std::string_view name,
        std::stop_token stop = {}) const;

    /// `plan_migration` a request at a time. From 2.0.0 on.
    [[nodiscard]] Steps<std::optional<MigrationPlan>> plan_migration_steps(
        Version version, std::string_view recipe, std::string_view name) const;

    /// Encrypts `data`, which an old key did, under the key in use named `name`, which has to be
    /// what the recipe says now; none if that key encrypted it already. Store what it gives whole
    /// before letting go of `data`: nothing is given that was not checked, and if it fails `data`
    /// is as good as before.
    ///
    /// The plaintext does not leave the server, and it throws `Status::PlaintextNeeded` if the
    /// server cannot do it, as Cosmian KMS 5.30.0. With `ReencryptOptions::through_the_client` it
    /// comes to this program and goes back; it is never given nor logged, and the memory it was in
    /// is wiped. Throws `Status::WrongData` if what the server encrypted is not the same data;
    /// `Status::Refused`, without decrypting it, if its key or its parameters are not among those
    /// that `ReencryptOptions::old_keys` says; or as `rotate`.
    [[nodiscard]] std::optional<Encrypted> reencrypt(
        Client& client,
        std::string_view recipe,
        std::string_view name,
        const Encrypted& data,
        const ReencryptOptions& options = {}) const;

    /// `reencrypt` over `pool`. What it is given is copied before it returns.
    [[nodiscard]] std::future<std::optional<Encrypted>> reencrypt_async(
        AsyncPool& pool,
        std::string_view recipe,
        std::string_view name,
        const Encrypted& data,
        const ReencryptOptions& options = {},
        std::stop_token stop = {}) const;

    /// `reencrypt` a request at a time. From 1.6.0 on.
    [[nodiscard]] Steps<std::optional<Encrypted>> reencrypt_steps(
        Version version, std::string_view recipe, std::string_view name, const Encrypted& data,
        const ReencryptOptions& options = {}) const;

    /// Signs `data`, which may be empty, with the keys in use of two recipes, of different kinds
    /// (algorithm or length), for the program to keep both signatures, in the order of `keys`. If
    /// either fails it fails, and gives none. Throws `Status::Refused` if the two are of one kind;
    /// or as `rotate`.
    [[nodiscard]] std::array<KeySignature, 2> sign_dual(
        Client& client,
        const std::array<SignWith, 2>& keys,
        std::span<const std::uint8_t> data) const;

    /// `sign_dual` over `pool`. What it is given is copied before it returns.
    [[nodiscard]] std::future<std::array<KeySignature, 2>> sign_dual_async(
        AsyncPool& pool,
        const std::array<SignWith, 2>& keys,
        std::span<const std::uint8_t> data,
        std::stop_token stop = {}) const;

    /// `sign_dual` a request at a time. From 1.6.0 on.
    [[nodiscard]] Steps<std::array<KeySignature, 2>> sign_dual_steps(
        Version version, const std::array<SignWith, 2>& keys,
        std::span<const std::uint8_t> data) const;

    /// Verifies the two signatures of `data`, and gives what each is. It returns only if they are
    /// what was asked for, by default both valid; else it throws `Status::NotVerified`, with what
    /// each is in `AgilityError::checks`.
    ///
    /// Whose the keys are is the program's to know: identifiers that came with the data from
    /// somebody else prove nothing.
    std::array<SignatureCheck, 2> verify_dual(
        Client& client,
        std::span<const std::uint8_t> data,
        const std::array<KeySignature, 2>& signatures,
        const VerifyOptions& options = {}) const;

    /// `verify_dual` over `pool`. What it is given is copied before it returns.
    [[nodiscard]] std::future<std::array<SignatureCheck, 2>> verify_dual_async(
        AsyncPool& pool,
        std::span<const std::uint8_t> data,
        const std::array<KeySignature, 2>& signatures,
        const VerifyOptions& options = {},
        std::stop_token stop = {}) const;

    /// `verify_dual` a request at a time. From 1.6.0 on.
    [[nodiscard]] Steps<std::array<SignatureCheck, 2>> verify_dual_steps(
        Version version, std::span<const std::uint8_t> data,
        const std::array<KeySignature, 2>& signatures, const VerifyOptions& options = {}) const;

private:
    friend class Store;
    friend struct detail::Access;
    explicit Guard(std::shared_ptr<detail::GuardState> state) noexcept;

    std::shared_ptr<detail::GuardState> state_;
};

} // namespace kmipkit::agility
