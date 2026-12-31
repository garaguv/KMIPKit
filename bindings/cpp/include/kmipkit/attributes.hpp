#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "kmipkit/generated/constants.hpp"
#include "kmipkit/item.hpp"

// The attributes that are a structure: `kmipkit/types.hpp` has them whole.
namespace kmipkit {
struct CryptographicParameters;
} // namespace kmipkit

namespace kmipkit::types {
using kmipkit::CryptographicParameters;
struct AlternativeName;
struct ApplicationSpecificInformation;
struct CryptographicDomainParameters;
struct DeactivationReason;
struct Digest;
struct KeyValueLocation;
struct Link;
struct RevocationReason;
struct RngParameters;
struct RotateName;
struct UsageLimits;
struct X509CertificateIdentifier;
struct X509CertificateIssuer;
struct X509CertificateSubject;
} // namespace kmipkit::types

namespace kmipkit {

/// Collection of KMIP object attributes, usable both as a fluent builder for
/// requests (`Create`, `CreateKeyPair`, `Register`, `Locate`, `ReKey`, ...) and
/// as a reader for responses (`GetAttributes`, `Create`, ...).
class Attributes {
public:
    Attributes() = default;
    explicit Attributes(std::vector<Item> items) 
        : items_(std::move(items)), raw_flags_(items_.size(), false) {}

    Attributes(const Attributes&) = default;
    Attributes(Attributes&&) noexcept = default;
    /// Whole, or not at all.
    Attributes& operator=(Attributes other) noexcept {
        items_.swap(other.items_);
        raw_flags_.swap(other.raw_flags_);
        return *this;
    }

    // ---- Fluent builders ----

    Attributes& cryptographic_algorithm(spec::CryptographicAlgorithm algorithm);
    Attributes& cryptographic_length(std::int32_t bits);
    Attributes& usage(spec::CryptographicUsageMask mask);
    /// An *Activation Date* that has passed (one hour ago), which makes the new object *Active*,
    /// ready to use, in the one request that makes it, without an *Activate*. Of a pair, in the
    /// common attributes. The answer does not have the state: `CreateCall::active` says how to look.
    Attributes& active();
    /// Says for how many years, 1 to 136, what the object protects has to be safe, and how well, also
    /// against a quantum computer: the attributes *Protection Period*, *Protection Level* and
    /// *Quantum Safe*, in the place of those that are in the list. Of a pair, in the common
    /// attributes. KMIP does not say what the server does with them: `get_protection` says what it
    /// kept. Another number of years is an `InvalidRequestError`. A year is of 365.25 days.
    ///
    /// The *NIST Security Category* of KMIP 3.0 is not among them: it is a fact of the algorithm,
    /// which the server may set. A program that has to say it writes
    /// `.add_item(Item::integer(Tag::NISTSecurityCategory, 5))`. From 2.0.0 on.
    Attributes& protection(std::int32_t years, spec::ProtectionLevel level);
    Attributes& object_type(spec::ObjectType type);
    Attributes& name(std::string_view value,
                     spec::NameType type = spec::NameType::UninterpretedTextString);
    Attributes& object_group(std::string_view group);
    Attributes& sensitive(bool value);
    Attributes& always_sensitive(bool value);
    Attributes& extractable(bool value);
    Attributes& never_extractable(bool value);
    Attributes& activation_date(std::int64_t unix_seconds);
    Attributes& activation_date(std::chrono::system_clock::time_point tp);
    Attributes& deactivation_date(std::int64_t unix_seconds);
    Attributes& process_start_date(std::int64_t unix_seconds);
    Attributes& protect_stop_date(std::int64_t unix_seconds);
    Attributes& lease_time(std::uint32_t seconds);
    Attributes& state(spec::State value);
    /// `version` is the one of the client that sends it: KMIP 3.0 gives the identifier another
    /// type.
    Attributes& unique_identifier(std::string_view id, Version version = Version::V2_1);
    Attributes& cryptographic_domain_parameters(
        spec::RecommendedCurve curve, std::int32_t q_length = 0);
    Attributes& cryptographic_parameters(Item params);
    Attributes& link(
        spec::LinkType type,
        std::string_view linked_object_identifier,
        Version version = Version::V2_1);
    /// A vendor attribute, by its name and its value: `vendor_attribute({"example", "tier"}, "gold")`,
    /// `vendor_attribute(cosmian::Attribute::RequestedValidityDays, 365)`.
    Attributes& vendor_attribute(VendorAttributeName name, VendorAttributeValue value);
    Attributes& add_integer(Tag tag, std::int32_t value);
    Attributes& add_long_integer(Tag tag, std::int64_t value);
    Attributes& add_enumeration(Tag tag, std::uint32_t value);
    Attributes& add_mask(Tag tag, std::uint32_t value);
    Attributes& add_boolean(Tag tag, bool value);
    Attributes& add_text(Tag tag, std::string_view value);
    Attributes& add_bytes(Tag tag, std::span<const std::uint8_t> value);
    Attributes& add_date_time(Tag tag, std::int64_t unix_seconds);
    Attributes& add_date_time(Tag tag, std::chrono::system_clock::time_point tp);
    Attributes& add_interval(Tag tag, std::uint32_t seconds);
    Attributes& add_item(Item item);
    /// An attribute sent as it is, without checking it against the specification.
    Attributes& add_raw(Item raw_attribute);
    /// Adds those of another list, in its order.
    Attributes& append(Attributes other);

    // ---- Readers ----

    [[nodiscard]] bool empty() const noexcept { return items_.empty(); }
    [[nodiscard]] std::size_t size() const noexcept { return items_.size(); }
    [[nodiscard]] const std::vector<Item>& items() const noexcept { return items_; }
    [[nodiscard]] const Item& at(std::size_t index) const { return items_.at(index); }

    /// Finds the first attribute item matching `tag`, or `nullptr` if absent.
    [[nodiscard]] const Item* get(Tag tag) const noexcept;
    /// Every attribute with `tag` (an object may have several *Name* or *Link*).
    [[nodiscard]] std::vector<const Item*> all(Tag tag) const;

    /// The value of the first vendor attribute with this name that has one, or `nullptr` if none has:
    /// `vendor_attribute({"example", "tier"})`. Both parts of the name are compared exactly.
    [[nodiscard]] const Item* vendor_attribute(VendorAttributeName name) const noexcept;

    /// Returns the first `Name` attribute's text value, if present.
    [[nodiscard]] std::optional<std::string> name() const;
    [[nodiscard]] std::optional<spec::CryptographicAlgorithm> cryptographic_algorithm() const noexcept;
    [[nodiscard]] std::optional<std::int32_t> cryptographic_length() const noexcept;
    [[nodiscard]] std::optional<spec::CryptographicUsageMask> usage() const noexcept;
    [[nodiscard]] std::optional<spec::State> state() const noexcept;
    [[nodiscard]] std::optional<spec::ObjectType> object_type() const noexcept;
    [[nodiscard]] std::optional<std::string> unique_identifier() const;

    [[nodiscard]] bool is_raw(std::size_t index) const noexcept {
        return index < raw_flags_.size() && raw_flags_[index];
    }

    /// Overwrites sensitive attribute values recursively with zeros.
    void wipe() noexcept;

    // --- Every attribute of KMIP by its name ---
#include "kmipkit/generated/attributes.inc"

    /// Adds an attribute of a new object. It has one *Cryptographic Usage Mask* and one *Activation
    /// Date*: another takes the place of the one that is there. Everything else is as `add_item`.
    Attributes& say(Item item);
    /// `say` of each of another list, in its order.
    Attributes& say(Attributes other);
    /// Takes its *Cryptographic Usage Mask* out, if it has one.
    Attributes& without_usage();

private:
    Attributes& put(Item item, bool raw);

    std::vector<Item> items_;
    std::vector<bool> raw_flags_;
};

} // namespace kmipkit
