#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "kmipkit/generated/constants.hpp"
#include "kmipkit/item.hpp"
#include "kmipkit/secret.hpp"

namespace kmipkit {

/// Typed parameters for building a `Tag::CryptographicParameters` structure.
struct CryptographicParameters {
    std::optional<spec::BlockCipherMode> block_cipher_mode{};
    std::optional<spec::PaddingMethod> padding_method{};
    std::optional<spec::HashingAlgorithm> hashing_algorithm{};
    std::optional<spec::KeyRoleType> key_role_type{};
    std::optional<spec::DigitalSignatureAlgorithm> digital_signature_algorithm{};
    std::optional<spec::CryptographicAlgorithm> cryptographic_algorithm{};
    std::optional<bool> random_iv{};
    /// In bits, as KMIP says.
    std::optional<std::int32_t> iv_length{};
    /// In bytes, as KMIP says.
    std::optional<std::int32_t> tag_length{};
    std::optional<std::int32_t> fixed_field_length{};
    std::optional<std::int32_t> invocation_field_length{};
    std::optional<std::int32_t> counter_length{};
    std::optional<std::int32_t> initial_counter_value{};
    std::optional<std::int32_t> salt_length{};
    std::optional<spec::MaskGenerator> mask_generator{};
    std::optional<spec::HashingAlgorithm> mask_generator_hashing_algorithm{};
    std::optional<std::vector<std::uint8_t>> p_source{};
    std::optional<std::int32_t> trailer_field{};
    std::optional<spec::KEMAlgorithm> kem_algorithm{};
    std::optional<bool> deterministic{};
    std::optional<std::vector<std::uint8_t>> context_string{};
    std::optional<Secret> input_key_material{};
    std::optional<bool> internal{};
    std::optional<bool> external_mu{};
    std::optional<Secret> random{};

    [[nodiscard]] Item to_item() const;
    /// The same, where an item is asked for: a field of a request, a call. From 2.0.0 on.
    [[nodiscard]] operator Item() const { return to_item(); }
    /// What an item says: a field of a response, an attribute. Throws `InvalidArgumentError` if it
    /// is another structure or has a field this one has no place for.
    [[nodiscard]] static CryptographicParameters from_item(const Item& item);
    /// Overwrites its secrets with zeros.
    void wipe() noexcept;

    // Each gives the member of its name, and returns the structure. From 2.0.0 on.
    CryptographicParameters& with_block_cipher_mode(std::optional<spec::BlockCipherMode> value_) {
        this->block_cipher_mode = std::move(value_);
        return *this;
    }
    CryptographicParameters& with_padding_method(std::optional<spec::PaddingMethod> value_) {
        this->padding_method = std::move(value_);
        return *this;
    }
    CryptographicParameters& with_hashing_algorithm(std::optional<spec::HashingAlgorithm> value_) {
        this->hashing_algorithm = std::move(value_);
        return *this;
    }
    CryptographicParameters& with_key_role_type(std::optional<spec::KeyRoleType> value_) {
        this->key_role_type = std::move(value_);
        return *this;
    }
    CryptographicParameters& with_digital_signature_algorithm(std::optional<spec::DigitalSignatureAlgorithm> value_) {
        this->digital_signature_algorithm = std::move(value_);
        return *this;
    }
    CryptographicParameters& with_cryptographic_algorithm(std::optional<spec::CryptographicAlgorithm> value_) {
        this->cryptographic_algorithm = std::move(value_);
        return *this;
    }
    CryptographicParameters& with_random_iv(std::optional<bool> value_) {
        this->random_iv = std::move(value_);
        return *this;
    }
    CryptographicParameters& with_iv_length(std::optional<std::int32_t> value_) {
        this->iv_length = std::move(value_);
        return *this;
    }
    CryptographicParameters& with_tag_length(std::optional<std::int32_t> value_) {
        this->tag_length = std::move(value_);
        return *this;
    }
    CryptographicParameters& with_fixed_field_length(std::optional<std::int32_t> value_) {
        this->fixed_field_length = std::move(value_);
        return *this;
    }
    CryptographicParameters& with_invocation_field_length(std::optional<std::int32_t> value_) {
        this->invocation_field_length = std::move(value_);
        return *this;
    }
    CryptographicParameters& with_counter_length(std::optional<std::int32_t> value_) {
        this->counter_length = std::move(value_);
        return *this;
    }
    CryptographicParameters& with_initial_counter_value(std::optional<std::int32_t> value_) {
        this->initial_counter_value = std::move(value_);
        return *this;
    }
    CryptographicParameters& with_salt_length(std::optional<std::int32_t> value_) {
        this->salt_length = std::move(value_);
        return *this;
    }
    CryptographicParameters& with_mask_generator(std::optional<spec::MaskGenerator> value_) {
        this->mask_generator = std::move(value_);
        return *this;
    }
    CryptographicParameters& with_mask_generator_hashing_algorithm(std::optional<spec::HashingAlgorithm> value_) {
        this->mask_generator_hashing_algorithm = std::move(value_);
        return *this;
    }
    CryptographicParameters& with_p_source(std::optional<std::vector<std::uint8_t>> value_) {
        this->p_source = std::move(value_);
        return *this;
    }
    CryptographicParameters& with_trailer_field(std::optional<std::int32_t> value_) {
        this->trailer_field = std::move(value_);
        return *this;
    }
    CryptographicParameters& with_kem_algorithm(std::optional<spec::KEMAlgorithm> value_) {
        this->kem_algorithm = std::move(value_);
        return *this;
    }
    CryptographicParameters& with_deterministic(std::optional<bool> value_) {
        this->deterministic = std::move(value_);
        return *this;
    }
    CryptographicParameters& with_context_string(std::optional<std::vector<std::uint8_t>> value_) {
        this->context_string = std::move(value_);
        return *this;
    }
    CryptographicParameters& with_input_key_material(std::optional<Secret> value_) {
        this->input_key_material = std::move(value_);
        return *this;
    }
    CryptographicParameters& with_internal(std::optional<bool> value_) {
        this->internal = std::move(value_);
        return *this;
    }
    CryptographicParameters& with_external_mu(std::optional<bool> value_) {
        this->external_mu = std::move(value_);
        return *this;
    }
    CryptographicParameters& with_random(std::optional<Secret> value_) {
        this->random = std::move(value_);
        return *this;
    }
};

/// Helpers for constructing and inspecting standard KMIP composite structures.
namespace Structures {

[[nodiscard]] Item cryptographic_parameters(const CryptographicParameters& params);

/// A `q_length` of 0 is none: one that is really 0 is made with `types::CryptographicDomainParameters`.
[[nodiscard]] Item cryptographic_domain_parameters(
    spec::RecommendedCurve curve, std::int32_t q_length = 0);

[[nodiscard]] Item key_block(
    spec::KeyFormatType format,
    std::span<const std::uint8_t> material,
    std::optional<spec::CryptographicAlgorithm> algorithm = std::nullopt,
    std::optional<std::int32_t> length = std::nullopt);

[[nodiscard]] Item symmetric_key(Item key_block);
[[nodiscard]] Item public_key(Item key_block);
[[nodiscard]] Item private_key(Item key_block);
[[nodiscard]] Item certificate(spec::CertificateType type, std::span<const std::uint8_t> value);
[[nodiscard]] Item secret_data(spec::SecretDataType type, Item key_block);
[[nodiscard]] Item opaque_object(std::uint32_t opaque_data_type, std::span<const std::uint8_t> value);

[[nodiscard]] Item revocation_reason(
    spec::RevocationReasonCode code, std::optional<std::string_view> message = std::nullopt);

/// A link, with the tag `version` gives it: KMIP 3.0 has an attribute for each type of link.
[[nodiscard]] Item link(
    spec::LinkType type,
    std::string_view linked_object_identifier,
    Version version = Version::V2_1);
/// `link` with an identifier of any kind: in KMIP 3.0, an `Id::reference` or, with `Id::by_name`, the
/// *Name* of the object. From 1.6.0 on.
[[nodiscard]] Item link_to(spec::LinkType type, const Id& linked_object, Version version);

[[nodiscard]] Item name(std::string_view value);
[[nodiscard]] Item attribute_reference(Tag tag);
/// The *Attribute Reference* of a vendor attribute.
[[nodiscard]] Item attribute_reference(VendorAttributeName name);
/// A vendor attribute, by its name and its value: the item that *Add Attribute*, *Set Attribute*
/// and *Modify Attribute* take. `Structures::vendor_attribute({"example", "tier"}, "gold")`.
[[nodiscard]] Item vendor_attribute(VendorAttributeName name, VendorAttributeValue value);
[[nodiscard]] Item unique_identifier(
    std::string_view value, Version version = Version::V2_1);

[[nodiscard]] Item username_password_credential(
    std::string_view username, std::string_view password);

/// `version` is the one of the client that sends it: KMIP 3.0 gives the identifier another type.
[[nodiscard]] Item key_wrapping_specification(
    spec::WrappingMethod method,
    std::string_view encryption_key_id,
    std::optional<CryptographicParameters> encryption_params = std::nullopt,
    std::optional<spec::EncodingOption> encoding_option = std::nullopt,
    Version version = Version::V2_1);

/// The key or secret inside an object a *Get* returned, as bytes, as long as it is not wrapped;
/// `version` is the one of the client that got it (`Client::key_bytes` says it on its own).
/// Throws `InvalidArgumentError`, saying why, if the object has no key in bytes.
[[nodiscard]] Secret key_bytes(const Item& object, Version version);

/// The DER of a managed object, the `object` of a `GetResponse` for example: that of an X.509
/// certificate, of a PKCS#10 request, of a public key (SubjectPublicKeyInfo) or of a private one
/// (PKCS#8, not encrypted), which is read in PKCS#8, PKCS#1, *ECPrivateKey* or *Transparent EC
/// Private Key*.
///
/// Another object, one that is wrapped, or a format that is not read here is a
/// `ConfigurationError`: a *Get* with the *Key Format Type* PKCS#8 or X.509 may give it.
[[nodiscard]] Secret to_der(const Item& object);

/// The same as `to_der` in PEM: the text of a `.pem` file.
[[nodiscard]] Secret to_pem(const Item& object);

/// Returns the `ObjectType` implied by a managed object item, if recognized.
[[nodiscard]] std::optional<spec::ObjectType> object_type_of(const Item& object);

/// Returns the `LinkType` of a `Link` structure item, if present.
[[nodiscard]] std::optional<spec::LinkType> link_type_of(const Item& link_item);

/// Returns the linked object identifier from a `Link` structure item, if present.
[[nodiscard]] std::optional<std::string> linked_object_of(const Item& link_item);
/// The same with its kind, which tells the *Name* of the object (KMIP 3.0) from its identifier. From
/// 1.6.0 on.
[[nodiscard]] std::optional<Id> linked_id_of(const Item& link_item);

} // namespace Structures

} // namespace kmipkit
