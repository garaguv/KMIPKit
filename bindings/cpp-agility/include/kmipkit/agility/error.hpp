#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include <kmipkit/errors.hpp>
#include <kmipkit/types.hpp>

namespace kmipkit::agility {

/// What went wrong in a call of kmipkit-agility: the numbers of `kmipkit_agility.h`. One that
/// is not here is another of the core's (`kmipkit::ErrorKind`, the same number), such as a KMS
/// that cannot be asked.
enum class Status : std::uint32_t {
    /// A server profile that does not exist, or a setting that cannot be used.
    Configuration = 1u,
    /// A request that cannot be made in the KMIP version asked for, such as a recipe's attribute
    /// that version does not have.
    InvalidRequest = 5u,
    /// The guard refused: no policy in force has the recipe, or its policy is deprecated.
    Refused = 14u,
    /// An argument that cannot be used, or an object already closed.
    InvalidArgument = 100u,
    /// What the library, or this package, did not expect, such as an answer of a newer library.
    Internal = 101u,
    /// A policy that cannot be read or is not valid.
    InvalidPolicy = 120u,
    /// A file that cannot be read or written.
    Io = 121u,
    /// A key that cannot be read, or a signature that cannot be made. A signed policy whose
    /// signature is missing, of a key not trusted, or wrong is `InvalidPolicy`.
    Signature = 122u,
    /// A store's source could not give its policies the first time.
    Unavailable = 123u,
    /// `deprecate` or `restore` could not write the new version, or `check_with_server` has no
    /// answers.
    Failed = 124u,
    /// No *Active* key has the name; if a *Pre-Active* one has, the message has its identifier.
    NotFound = 125u,
    /// More than one *Active* key has the name; or, in `Guard::key_or_create`, more than one
    /// object and none is *Active*. `AgilityError::several` has them.
    Several = 126u,
    /// The key is not what the recipe says (from 1.6.0 on, *Sensitive* and not *Extractable*
    /// too), or its mark names another recipe.
    NotAsRecipe = 127u,
    /// The server did not say something that has to be known, or says what cannot be.
    NotKnown = 128u,
    /// The new key could not protect data, for the dates it takes from the old one.
    Expired = 129u,
    /// There are keys of a migration that did not end: `AgilityError::unfinished` says which.
    Unfinished = 131u,
    /// The server does not re-encrypt without giving the plaintext to the program, which did not
    /// allow it (`ReencryptOptions::through_the_client`).
    PlaintextNeeded = 132u,
    /// What the server encrypted again is not the data, or cannot be decrypted: keep the old data.
    WrongData = 133u,
    /// The two signatures are not what was asked for: `AgilityError::checks` says what each is.
    NotVerified = 134u,
    /// `Guard::key_or_create` stopped after its *Create*, which was done or may have been:
    /// `AgilityError::left` says what is in the server, `during` what did not go well,
    /// `may_repeat` whether to make the call again, and `cause` is what the request that failed
    /// threw, if it is one. From 2.0.0 on.
    Interrupted = 135u,
};

/// The keys of a migration `Guard::migrate` does not go on with (`Status::Unfinished`).
struct Unfinished {
    /// The *Active* key with the name; none if none has it.
    std::optional<Id> named{};
    /// Those that **have the data, and are not to be destroyed**; empty if they are not known.
    std::vector<Id> replaced{};
    /// The new ones, which wait for the name.
    std::vector<Id> waiting{};

    bool operator==(const Unfinished&) const = default;
};

/// What `Guard::verify_dual` found of one signature.
struct SignatureCheck {
    /// What a signature is. Only `Valid` is good.
    enum class State {
        /// The server says it is valid.
        Valid,
        /// The server says it is not.
        Invalid,
        /// The policies refuse its key or its parameters; the server was not asked.
        Denied,
        /// Not known: the server did not say, no policy is in force, a key of the pair is
        /// *Compromised*; or an answer of a newer library that this package does not know.
        Unknown,
    };

    State state{State::Unknown};
    /// If it is denied or unknown, why, or "". It may have text of a server: escape its control
    /// characters before a terminal sees it.
    std::string why{};

    bool operator==(const SignatureCheck&) const = default;
};

/// Its name: `"VALID"`.
[[nodiscard]] std::string_view to_string(SignatureCheck::State state) noexcept;

/// What every function of this package throws: its status, and for a policy that cannot be read,
/// where in its text. What a request of the program's client throws comes as it is
/// (`kmipkit::Error`).
class AgilityError : public std::runtime_error {
public:
    struct Fields {
        Status status{Status::Internal};
        std::string message{};
        std::size_t line{0};
        std::size_t column{0};
        std::string key{};
        std::optional<Unfinished> unfinished{};
        std::optional<std::array<SignatureCheck, 2>> checks{};
        std::vector<Id> several{};
        std::optional<spec::Operation> during{};
        bool may_repeat{false};
        std::vector<Left> left{};
        std::exception_ptr cause{};
    };

    explicit AgilityError(Fields fields)
        : std::runtime_error(fields.message), fields_(std::move(fields)) {}

    [[nodiscard]] Status status() const noexcept { return fields_.status; }
    /// For a policy that cannot be read, the line of the problem, from 1; else 0.
    [[nodiscard]] std::size_t line() const noexcept { return fields_.line; }
    /// Its column, from 1; else 0.
    [[nodiscard]] std::size_t column() const noexcept { return fields_.column; }
    /// The key of the policy the problem is in (`rules[2].allow`), or "".
    [[nodiscard]] const std::string& key() const noexcept { return fields_.key; }
    /// With `Status::Unfinished`, the keys of the migration that did not end.
    [[nodiscard]] const std::optional<Unfinished>& unfinished() const noexcept {
        return fields_.unfinished;
    }
    /// With `Status::NotVerified`, what each of the two signatures is, in their order; none if
    /// they were not looked at: one key, or one signature, twice, or two keys of the same
    /// algorithm and length.
    [[nodiscard]] const std::optional<std::array<SignatureCheck, 2>>& checks() const noexcept {
        return fields_.checks;
    }
    /// With `Status::Several`, the objects that have the name. From 2.0.0 on.
    [[nodiscard]] const std::vector<Id>& several() const noexcept { return fields_.several; }
    /// With `Status::Interrupted`, the operation that did not go well. From 2.0.0 on.
    [[nodiscard]] std::optional<spec::Operation> during() const noexcept { return fields_.during; }
    /// With `Status::Interrupted`, whether to make the same call again can make nothing twice.
    /// From 2.0.0 on.
    [[nodiscard]] bool may_repeat() const noexcept { return fields_.may_repeat; }
    /// What the call made and is in the server, or may be: with `Status::Interrupted`, and with
    /// `Status::Several` if `Guard::key_or_create` made one of the keys. From 2.0.0 on.
    [[nodiscard]] const std::vector<Left>& left() const noexcept { return fields_.left; }
    /// With `Status::Interrupted`, what the request that failed threw (`std::rethrow_exception`);
    /// null if it is not one. From 2.0.0 on.
    [[nodiscard]] const std::exception_ptr& cause() const noexcept { return fields_.cause; }

private:
    Fields fields_;
};

} // namespace kmipkit::agility
