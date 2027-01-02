/*
 * Small steps most checks share: making keys on the server, reading
 * attributes, building parameters. The counterpart of ../c/kit.h.
 *
 * In a table of cases, an enumeration with the value zero (`{}`) is one that
 * is left out; given() turns it into an absent field.
 */

#pragma once

#include "harness.hpp"

namespace kmipkit::verify::kit {

/// Encrypt and Decrypt.
inline constexpr auto cipher_usage =
    CryptographicUsageMask::Encrypt | CryptographicUsageMask::Decrypt;
/// MAC Generate and MAC Verify.
inline constexpr auto mac_usage =
    CryptographicUsageMask::MACGenerate | CryptographicUsageMask::MACVerify;
/// Wrap Key and Unwrap Key, and Encrypt and Decrypt (the server wraps by encrypting).
inline constexpr auto wrap_usage =
    CryptographicUsageMask::WrapKey | CryptographicUsageMask::UnwrapKey | cipher_usage;

/// `value`, or nothing if it is zero.
template <typename Value>
[[nodiscard]] std::optional<Value> given(Value value) {
    return value == Value{} ? std::nullopt : std::optional<Value>(value);
}

// ---- Bytes and texts ----

/// Bytes that are different for every `seed`, to use as keys and data.
[[nodiscard]] Bytes bytes(int seed, std::size_t length);
/// The bytes of a text.
[[nodiscard]] Bytes text_bytes(std::string_view text);
/// Lower-case hexadecimal, shortened in the middle when long.
[[nodiscard]] std::string hex(std::span<const std::uint8_t> bytes);
/// Whether both have the same bytes.
[[nodiscard]] bool same(std::span<const std::uint8_t> a, std::span<const std::uint8_t> b);
[[nodiscard]] inline bool same(const Secret& a, std::span<const std::uint8_t> b) {
    return same(a.span(), b);
}
/// The same, for bytes that may be absent: absent ones are not the same as any.
template <typename Data>
[[nodiscard]] bool same(const std::optional<Data>& a, std::span<const std::uint8_t> b) {
    return a && same(*a, b);
}
/// The texts with `separator` between them.
[[nodiscard]] std::string join(
    const std::vector<std::string>& texts, std::string_view separator = ", ");
/// A list of texts as Rust prints one for debugging: ["a", "b"].
[[nodiscard]] std::string quoted(const std::vector<std::string>& texts);

// ---- Reading items ----

/// The item `tag` directly inside `parent`; an empty one if there is none.
[[nodiscard]] const Item& child(const Item& parent, Tag tag);
/// The first item with this tag; an empty one if there is none.
[[nodiscard]] const Item& items_get(const std::vector<Item>& items, Tag tag);
/// Whether two items are the same. A Name is if its text is: KMIP 3.0 made a Text String of what
/// is in 2.x a structure.
[[nodiscard]] bool item_equal(const Item& a, const Item& b);
/// Whether one of the items is equal to `item`.
[[nodiscard]] bool items_contain(const std::vector<Item>& items, const Item& item);
/// The value of the Enumeration `tag` directly inside `parent`; zero if there is none.
template <typename Enum>
[[nodiscard]] Enum child_enumeration(const Item& parent, Tag tag) {
    return static_cast<Enum>(child(parent, tag).as_enumeration().value_or(0u));
}
/// The bytes of the Byte String or Big Integer `tag` directly inside `parent`, if there is one.
[[nodiscard]] std::optional<Bytes> child_bytes(const Item& parent, Tag tag);
/// The text of the item `tag` directly inside `parent`, if there is one.
[[nodiscard]] std::optional<std::string> child_text(const Item& parent, Tag tag);
/// An item in one line, for messages; "nothing" for an empty one.
[[nodiscard]] std::string item_line(const Item& item);
/// The same for several items: "[a; b]".
[[nodiscard]] std::string items_line(const std::vector<Item>& items);

// ---- Building items ----

/// The tag of the attribute that holds a link of this type: 2.x has one Link with its type
/// inside; 3.0, an attribute for each type.
[[nodiscard]] Tag link_tag(Session& s, LinkType type);
/// The structure Link of KMIP 2.x, whatever the version. The attribute that links in the version
/// of the session is Structures::link().
[[nodiscard]] Item make_link(Session& s, LinkType type, const std::string& linked);
/// A key block whose key material is the bytes `material`; zero leaves the algorithm or the
/// length out.
[[nodiscard]] Item key_block(
    KeyFormatType format,
    std::span<const std::uint8_t> material,
    CryptographicAlgorithm algorithm,
    std::int32_t bits);
/// A key block with a transparent key structure: `material` is the Key Material item.
[[nodiscard]] Item transparent_block(
    KeyFormatType format, Item material, CryptographicAlgorithm algorithm, std::int32_t bits);
/// A Symmetric Key with `material` in the Raw format.
[[nodiscard]] Item symmetric_key(
    std::span<const std::uint8_t> material, CryptographicAlgorithm algorithm, std::int32_t bits);
/// A Secret Data that is a password in a key block of `format`, with neither algorithm nor length.
[[nodiscard]] Item password_object(KeyFormatType format, std::span<const std::uint8_t> secret);
/// Cryptographic parameters for a block cipher mode. GCM has its Tag Length, which KMIP 2.1 (4.16)
/// says SHALL be provided.
[[nodiscard]] Item mode(
    CryptographicAlgorithm algorithm, BlockCipherMode mode, PaddingMethod padding = {});
/// Cryptographic parameters naming an algorithm, a padding and a hash. The paddings with a mask,
/// OAEP and PSS, name its hash too, the same one: KMIP 2.1 (4.16) says SHA-1 for one that is left
/// out, whatever the other is.
[[nodiscard]] CryptographicParameters padded_parameters(
    CryptographicAlgorithm algorithm, PaddingMethod padding, HashingAlgorithm hash = {});
/// The same, as an item.
[[nodiscard]] Item padded(
    CryptographicAlgorithm algorithm, PaddingMethod padding, HashingAlgorithm hash = {});
/// The attributes for registering a key.
[[nodiscard]] Attributes key_attributes(
    CryptographicAlgorithm algorithm, std::int32_t bits, CryptographicUsageMask usage);

// ---- Steps ----
// Each fails the check if the server or the library did not do it.

/// Create: an AES key, named, in the Pre-Active state.
std::string create_aes(Session& s, std::int32_t bits, CryptographicUsageMask usage);
/// Activate.
void activate(Session& s, const std::string& id);
/// Create and Activate: an AES key ready to use.
std::string active_aes(Session& s, std::int32_t bits, CryptographicUsageMask usage);
/// Register: stores `object` with `attributes` and a name.
std::string register_object(Session& s, const Item& object, Attributes attributes = {});
/// The Cryptographic Length of a key of this many bytes: that of a 3DES key does not count the
/// parity bit every byte has.
[[nodiscard]] std::int32_t key_bits(CryptographicAlgorithm algorithm, std::size_t bytes);
/// Register and Activate: a symmetric key the check knows the bytes of.
std::string register_symmetric(
    Session& s,
    CryptographicAlgorithm algorithm,
    std::span<const std::uint8_t> material,
    CryptographicUsageMask usage,
    const std::optional<CryptographicParameters>& parameters = {});

/// The identifiers of a key pair.
struct Pair {
    std::string private_id;
    std::string public_id;
};

/// What Create Key Pair asks for: zero leaves the length or the curve out.
struct PairRequest {
    CryptographicAlgorithm algorithm;
    std::int32_t bits{0};
    RecommendedCurve curve{};
    CryptographicUsageMask private_usage{};
    CryptographicUsageMask public_usage{};
    /// The algorithm goes as its number, unchecked: one of a later KMIP version in a message of
    /// this one.
    bool by_value{false};
};

/// Create Key Pair, leaving both keys Pre-Active.
Pair create_key_pair(Session& s, const PairRequest& asked);
/// Create Key Pair and Activate both keys.
Pair key_pair(Session& s, const PairRequest& asked);

/// Get Attributes: the attributes with these tags (all, if none is given).
std::vector<Item> attributes(Session& s, const std::string& id, const std::vector<Tag>& tags = {});
/// Get Attributes: the one attribute with this tag; an empty item if the object does not have it.
Item attribute(Session& s, const std::string& id, Tag tag);
/// Get Attributes: the State of an object.
State state(Session& s, const std::string& id);
/// Whether it failed because the server says that it does not have the object, and not that this
/// client may not see it.
[[nodiscard]] bool is_gone(const Fail& f);
/// What AES-GCM gave is as it was asked for: a tag of 16 bytes, and an IV.
void is_sealed(std::span<const std::uint8_t> iv, std::span<const std::uint8_t> tag);
/// Tracks those of `found`, what Locate gives by a Name that only this check uses, that have it. A
/// server may give others too, which are not of the check: they are told, and never destroyed.
std::vector<Id> track_named(
    Session& s, const std::vector<Id>& found, const std::string& name);
/// Fails unless the object is in `expected` state.
void expect_state(Session& s, const std::string& id, State expected);
/// Revoke with this reason.
void revoke(Session& s, const std::string& id, RevocationReasonCode reason);
/// Get: the object.
Item get(Session& s, const std::string& id);
/// Get: the bytes of a Symmetric Key.
Bytes get_bytes(Session& s, const std::string& id);
/// Get: the bytes of an object, which must be of this type.
Bytes get_bytes_of(Session& s, const std::string& id, ObjectType type);
/// Get in a format (zero: the server's choice): the key block.
Item get_block(Session& s, const std::string& id, KeyFormatType format = {});
/// The SubjectPublicKeyInfo of a public key, by whatever name this server gives it: a check that
/// tries something else does not fail for a format.
///
/// It is the format X.509 of KMIP, whose PKCS#8 is of private keys only. A server that refuses it is
/// asked as Cosmian KMS calls it, and then for the key as it gives it when nobody says a format.
Bytes public_key_info(Session& s, const std::string& id);

/// The key (or secret) of an object as bytes, if it has them and is not wrapped.
[[nodiscard]] std::optional<Bytes> key_bytes(Session& s, const Item& object);
/// The key block of an object; an empty item if it is one that has none.
[[nodiscard]] const Item& key_block_of(const Item& object);
/// The Key Material of a key block; an empty item if it is wrapped or has none.
[[nodiscard]] const Item& key_material(const Item& block);
/// The byte-string key material of a key block; fails the check if it has none.
Bytes block_bytes(const Item& block);
/// What an object is, without its secrets, for messages.
[[nodiscard]] std::string describe(const Item& object);

/// What Export answered, read by export_object().
struct Exported {
    ObjectType object_type{};
    std::optional<std::string> unique_identifier;
    Item object;
    std::vector<Item> attributes;
};

/// Sends a request and gives the payload of the response, after tolerating what Cosmian KMS
/// 5.30.0 sends in a way the library rejects (see kit.cpp).
[[nodiscard]] Item tolerable(const Item& item, Version version);
template <typename Request>
Item send_tolerant(Session& s, const std::string& step, const Request& request) {
    return tolerable(s.go_raw(step, request), s.version());
}
/// Export, read tolerantly: the check "Export as the library reads it" records what happens
/// without that.
Exported export_object(Session& s, const ExportRequest& request);
/// Get Attributes for every attribute, read tolerantly.
std::vector<Item> all_attributes(Session& s, const std::string& id);

} // namespace kmipkit::verify::kit
