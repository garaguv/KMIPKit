#include "kmipkit/structures.hpp"
#include "kmipkit/vendors/cosmian.hpp"
#include "detail/arena.hpp"
#include "detail/convert.hpp"
#include "kmipkit/errors.hpp"

#include "kmipkit.h"

namespace kmipkit {

namespace Structures {

Item cryptographic_parameters(const CryptographicParameters& params) {
    return params.to_item();
}

Item cryptographic_domain_parameters(spec::RecommendedCurve curve, std::int32_t q_length) {
    return detail::owned_item(
        kmip_item_cryptographic_domain_parameters(spec::to_raw(curve), q_length),
        "the Cryptographic Domain Parameters");
}

Item key_block(
    spec::KeyFormatType format,
    std::span<const std::uint8_t> material,
    std::optional<spec::CryptographicAlgorithm> algorithm,
    std::optional<std::int32_t> length) {
    Item made = detail::owned_item(
        kmip_item_key_block(
            spec::to_raw(format),
            detail::address(material),
            material.size(),
            algorithm ? spec::to_raw(*algorithm) : 0u,
            length.value_or(0)),
        "the Key Block");
    if (length == 0) {
        // For C it is one not given.
        made.add(Item::integer(Tag::CryptographicLength, 0));
    }
    return made;
}

Item symmetric_key(Item key_block_item) {
    return detail::owned_item(
        kmip_item_symmetric_key(detail::to_c_item(key_block_item).release()),
        "the Symmetric Key");
}

Item public_key(Item key_block_item) {
    return detail::owned_item(
        kmip_item_public_key(detail::to_c_item(key_block_item).release()),
        "the Public Key");
}

Item private_key(Item key_block_item) {
    return detail::owned_item(
        kmip_item_private_key(detail::to_c_item(key_block_item).release()),
        "the Private Key");
}

Item certificate(spec::CertificateType type, std::span<const std::uint8_t> value) {
    return detail::owned_item(
        kmip_item_certificate(spec::to_raw(type), detail::address(value), value.size()),
        "the Certificate");
}

Item secret_data(spec::SecretDataType type, Item key_block_item) {
    return detail::owned_item(
        kmip_item_secret_data(spec::to_raw(type), detail::to_c_item(key_block_item).release()),
        "the Secret Data");
}

Item opaque_object(std::uint32_t opaque_data_type, std::span<const std::uint8_t> value) {
    Item obj = Item::structure(Tag::OpaqueObject);
    obj.add(Item::enumeration(Tag::OpaqueDataType, opaque_data_type));
    obj.add(Item::bytes(Tag::OpaqueDataValue, value));
    return obj;
}

Item revocation_reason(spec::RevocationReasonCode code, std::optional<std::string_view> message) {
    detail::Arena arena;
    return detail::owned_item(
        kmip_item_revocation_reason(spec::to_raw(code), message ? arena.c_str(*message) : nullptr),
        "the Revocation Reason");
}

Item link(spec::LinkType type, std::string_view linked_object_identifier, Version version) {
    return link_to(type, Id::of(std::string(linked_object_identifier)), version);
}

Item link_to(spec::LinkType type, const Id& linked_object, Version version) {
    detail::Arena arena;
    const kmip_id id = arena.id(linked_object);
    return detail::owned_item(
        kmip_item_link_to(spec::to_raw(type), &id, static_cast<std::uint32_t>(version)),
        "the Link");
}

Item name(std::string_view value) {
    detail::Arena arena;
    return detail::owned_item(kmip_item_name(arena.c_str(value)), "the Name");
}

Item attribute_reference(Tag tag) {
    return detail::owned_item(
        kmip_item_attribute_reference(spec::to_raw(tag)),
        "the Attribute Reference");
}

Item attribute_reference(VendorAttributeName name) {
    return Item::structure(
        Tag::AttributeReference,
        {Item::text(Tag::VendorIdentification, std::string(name.vendor_identification)),
         Item::text(Tag::AttributeName, std::string(name.attribute_name))});
}

Item vendor_attribute(VendorAttributeName name, VendorAttributeValue value) {
    if (value.item.tag() != Tag::AttributeValue) {
        throw InvalidArgumentError(
            "an item that is the value of a vendor attribute has the tag Tag::AttributeValue");
    }
    return Item::structure(
        Tag::Attribute,
        {Item::text(Tag::VendorIdentification, std::string(name.vendor_identification)),
         Item::text(Tag::AttributeName, std::string(name.attribute_name)),
         std::move(value.item)});
}

Item unique_identifier(std::string_view value, Version version) {
    detail::Arena arena;
    return detail::owned_item(
        kmip_item_unique_identifier(
            spec::to_raw(Tag::UniqueIdentifier),
            arena.c_str(value),
            static_cast<std::uint32_t>(version)),
        "the Unique Identifier");
}

Item username_password_credential(std::string_view username, std::string_view password) {
    Item cred_value = Item::structure(Tag::CredentialValue);
    cred_value.add(Item::text(Tag::Username, std::string(username)));
    cred_value.add(Item::text(Tag::Password, std::string(password)));

    Item cred = Item::structure(Tag::Credential);
    cred.add(Item::enumeration(Tag::CredentialType, spec::CredentialType::UsernameAndPassword));
    cred.add(std::move(cred_value));
    return cred;
}

Item key_wrapping_specification(
    spec::WrappingMethod method,
    std::string_view encryption_key_id,
    std::optional<CryptographicParameters> encryption_params,
    std::optional<spec::EncodingOption> encoding_option,
    Version version) {
    Item spec_item = Item::structure(Tag::KeyWrappingSpecification);
    spec_item.add(Item::enumeration(Tag::WrappingMethod, method));

    Item enc_info = Item::structure(Tag::EncryptionKeyInformation);
    enc_info.add(unique_identifier(encryption_key_id, version));
    if (encryption_params.has_value()) {
        enc_info.add(encryption_params->to_item());
    }
    spec_item.add(std::move(enc_info));

    if (encoding_option.has_value()) {
        spec_item.add(Item::enumeration(Tag::EncodingOption, *encoding_option));
    }
    return spec_item;
}

namespace {

/// What a function of C writes of an object.
template <typename Write>
Secret written(const Item& object, Write write) {
    const detail::ItemPtr native = detail::to_c_item(object);
    detail::Buffer buffer;
    kmip_error* err = nullptr;
    const kmip_status st = write(native.get(), &buffer.value, &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
    return Secret(std::span<const std::uint8_t>(buffer.value.data, buffer.value.len));
}

} // namespace

Secret key_bytes(const Item& object, Version version) {
    return written(object, [version](const kmip_item* item, kmip_buffer* out, kmip_error** error) {
        return kmip_object_key_bytes(item, static_cast<std::uint32_t>(version), out, error);
    });
}

Secret to_der(const Item& object) { return written(object, kmip_item_to_der); }

Secret to_pem(const Item& object) { return written(object, kmip_item_to_pem); }

std::optional<spec::ObjectType> object_type_of(const Item& object) {
    if (object.empty()) {
        return std::nullopt;
    }
    return detail::get_optional_enum<spec::ObjectType>(
        kmip_item_object_type(detail::to_c_item(object).get()));
}

std::optional<spec::LinkType> link_type_of(const Item& link_item) {
    if (link_item.empty()) {
        return std::nullopt;
    }
    return detail::get_optional_enum<spec::LinkType>(
        kmip_item_link_type(detail::to_c_item(link_item).get()));
}

std::optional<std::string> linked_object_of(const Item& link_item) {
    if (link_item.empty()) {
        return std::nullopt;
    }
    char* id = kmip_item_copy_linked_object(detail::to_c_item(link_item).get());
    if (id == nullptr) {
        return std::nullopt;
    }
    return detail::take_text(id);
}

std::optional<Id> linked_id_of(const Item& link_item) {
    kmip_id id{};
    if (link_item.empty() || !kmip_item_copy_linked_id(detail::to_c_item(link_item).get(), &id)) {
        return std::nullopt;
    }
    const detail::Owned<char, kmip_string_free> text(const_cast<char*>(id.text));
    return detail::get_id(id);
}

} // namespace Structures

namespace vendors::cosmian {

Item CertificateAttributes::to_item() const {
    detail::Arena arena;
    kmip_cosmian_certificate_attributes c = {};
    c.size = sizeof(c);
    c.subject_cn = arena.optional_text(subject_cn);
    c.subject_o = arena.optional_text(subject_o);
    c.subject_ou = arena.optional_text(subject_ou);
    c.subject_email = arena.optional_text(subject_email);
    c.subject_c = arena.optional_text(subject_c);
    c.subject_st = arena.optional_text(subject_st);
    c.subject_l = arena.optional_text(subject_l);
    c.subject_uid = arena.optional_text(subject_uid);
    c.subject_serial_number = arena.optional_text(subject_serial_number);
    c.subject_title = arena.optional_text(subject_title);
    c.subject_dc = arena.optional_text(subject_dc);
    c.subject_dn_qualifier = arena.optional_text(subject_dn_qualifier);
    c.issuer_cn = arena.optional_text(issuer_cn);
    c.issuer_o = arena.optional_text(issuer_o);
    c.issuer_ou = arena.optional_text(issuer_ou);
    c.issuer_email = arena.optional_text(issuer_email);
    c.issuer_c = arena.optional_text(issuer_c);
    c.issuer_st = arena.optional_text(issuer_st);
    c.issuer_l = arena.optional_text(issuer_l);
    c.issuer_uid = arena.optional_text(issuer_uid);
    c.issuer_serial_number = arena.optional_text(issuer_serial_number);
    c.issuer_title = arena.optional_text(issuer_title);
    c.issuer_dc = arena.optional_text(issuer_dc);
    c.issuer_dn_qualifier = arena.optional_text(issuer_dn_qualifier);

    return detail::owned_item(
        kmip_item_cosmian_certificate_attributes(&c),
        "the Certificate Attributes");
}

} // namespace vendors::cosmian

} // namespace kmipkit
