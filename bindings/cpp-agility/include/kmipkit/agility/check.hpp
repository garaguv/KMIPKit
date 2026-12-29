#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <kmipkit/enums.hpp>

namespace kmipkit::agility {

/// Whether a KMS can make the key of a recipe.
enum class Capability {
    /// The verification made such a key on this product, over this version of KMIP.
    Yes,
    /// The server does not say it can, that version of KMIP does not have what the recipe asks,
    /// or the verification was refused such a key.
    No,
    /// Nothing says; or an answer of a newer library that this package does not know.
    Unknown,
};

/// Its name: `"YES"`.
[[nodiscard]] std::string_view to_string(Capability can) noexcept;

/// What a check found of one recipe.
struct RecipeCheck {
    std::string recipe{};
    /// Whether the KMS can make its key.
    Capability can{Capability::Unknown};
    /// Why, in words.
    std::string why{};

    bool operator==(const RecipeCheck&) const = default;
};

/// The version of a product whose verification a `KmsReport` compares with: the server's own may
/// be another.
struct MeasuredOn {
    std::string product{};
    std::string version{};

    bool operator==(const MeasuredOn&) const = default;
};

/// What a KMS can do of what a policy asks (`Policy::check`).
struct KmsReport {
    /// *Vendor Identification*, as the server says it. This and the next three come from the
    /// server: escape their control characters before a terminal sees them.
    std::optional<std::string> vendor_identification{};
    /// *Server Name*.
    std::optional<std::string> server_name{};
    /// *Product Name*.
    std::optional<std::string> product_name{};
    /// *Server Version*.
    std::optional<std::string> server_version{};
    /// The version of KMIP of the connection; none for one of a newer library that `Version` does
    /// not have.
    std::optional<Version> version{};
    /// What the recipes were compared with; none if the product is not recognised, or was not
    /// verified over this version of KMIP.
    std::optional<MeasuredOn> measured{};
    /// Each recipe of the policy, in its order.
    std::vector<RecipeCheck> recipes{};
    /// The library's JSON of it, as it was read: the document that every language gives (from 1.6.0
    /// on). It is not compared.
    std::string json{};

    bool operator==(const KmsReport& other) const {
        return vendor_identification == other.vendor_identification &&
            server_name == other.server_name &&
            product_name == other.product_name &&
            server_version == other.server_version &&
            version == other.version &&
            measured == other.measured &&
            recipes == other.recipes;
    }
};

/// One connection registered with `Store::check_with`, checked.
struct KmsCheck {
    /// The name it was registered with.
    std::string name{};
    /// The report; none if the KMS could not be asked.
    std::optional<KmsReport> report{};
    /// Why it could not be asked; none if there is a report.
    std::optional<std::string> error{};

    bool operator==(const KmsCheck&) const = default;
};

/// What a program answered to a check, or why there is no answer.
struct CheckOutcome {
    enum class State {
        /// It checked its KMSs.
        Checked,
        /// It registered no connection to check.
        NoConnections,
        /// It cannot read the policy, which is valid for the server (another version of the
        /// library).
        Invalid,
        /// It does not know how to check.
        Unsupported,
        /// The server knows the program, and it has no connection that listens now.
        NotConnected,
        /// It did not answer in time, or its connection ended.
        NoAnswer,
        /// It refused the question, its answer cannot be read, or it has no line in
        /// `clients.yaml` any more and was not asked.
        Failed,
        /// A state of a newer library that this package does not know.
        Other,
    };

    State state{State::Other};
    /// With `State::Checked`, its KMSs, each apart; else none.
    std::vector<KmsCheck> connections{};
    /// With `State::Invalid` and `State::Failed`, why.
    std::optional<std::string> why{};

    bool operator==(const CheckOutcome&) const = default;
};

/// Its name: `"NO_CONNECTIONS"`.
[[nodiscard]] std::string_view to_string(CheckOutcome::State state) noexcept;

/// What one program answered to `CentralServer::check`.
struct CheckAnswer {
    /// The Common Name of the program's certificate.
    std::string cn{};
    /// The number of its connection, from 1, as in the server's status: two programs may have one
    /// name. None if it is not connected.
    std::optional<std::uint64_t> connection{};
    CheckOutcome outcome{};
    /// Whether it did not answer, or one of its KMSs could not be asked or cannot make the key of
    /// a recipe. A recipe not known, or a program without connections to check, is not trouble.
    bool has_trouble{false};
    /// The library's JSON of it, as it was read: the document that every language gives (from 1.6.0
    /// on). It is not compared.
    std::string json{};

    bool operator==(const CheckAnswer& other) const {
        return cn == other.cn &&
            connection == other.connection &&
            outcome == other.outcome &&
            has_trouble == other.has_trouble;
    }
};

} // namespace kmipkit::agility
