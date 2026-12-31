#pragma once

#include <chrono>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

#include "kmipkit/enums.hpp"
#include "kmipkit/generated/constants.hpp"
#include "kmipkit/secret.hpp"

namespace kmipkit {

struct Naming;
struct ProtocolVersion;

/// What `Item::decode` reads of bytes the program does not trust. 0 is the default of each. From 2.0.0 on.
struct DecodeLimits {
    /// The most bytes, in the three encodings. 0: 16 MiB.
    std::size_t max_message_size{0};
    /// The deepest nesting. 0: 64 levels. At most 128: more is taken as 128.
    std::size_t max_depth{0};
    /// The most items, counting each structure and each field. 0: 262,144, or one for each 64
    /// bytes of `max_message_size` if that is more.
    std::size_t max_message_items{0};
};

/// A KMIP TTLV item (structure, scalar, text string, byte string, date/time, etc.).
///
/// `Item` is a pure C++ value type: native C handles never escape past a single call.
/// Its text and bytes are overwritten with zeros when it is destroyed or assigned to;
/// `wipe()` does it before.
class Item {
public:
    using Value = std::variant<
        std::monostate,
        std::int32_t,
        std::int64_t,
        std::uint32_t,
        bool,
        std::string,
        std::vector<std::uint8_t>,
        std::vector<Item>>;

    Item() = default;
    Item(const Item&);
    Item& operator=(const Item&);
    Item(Item&&) noexcept;
    Item& operator=(Item&&) noexcept;
    ~Item() noexcept;

    // ---- Constructors ----

    [[nodiscard]] static Item structure(Tag tag, std::vector<Item> children = {});
    [[nodiscard]] static Item integer(Tag tag, std::int32_t value);
    [[nodiscard]] static Item long_integer(Tag tag, std::int64_t value);
    [[nodiscard]] static Item big_integer(Tag tag, std::span<const std::uint8_t> bytes);
    [[nodiscard]] static Item enumeration(Tag tag, std::uint32_t value);

    template <typename Enum>
        requires std::is_enum_v<Enum>
    [[nodiscard]] static Item enumeration(Tag tag, Enum value) {
        return enumeration(tag, static_cast<std::uint32_t>(value));
    }

    [[nodiscard]] static Item mask(Tag tag, std::uint32_t value);

    template <typename Mask>
        requires std::is_enum_v<Mask>
    [[nodiscard]] static Item mask(Tag tag, Mask value) {
        return mask(tag, static_cast<std::uint32_t>(value));
    }

    [[nodiscard]] static Item boolean(Tag tag, bool value);
    [[nodiscard]] static Item text(Tag tag, std::string value);
    [[nodiscard]] static Item bytes(Tag tag, std::span<const std::uint8_t> value);
    [[nodiscard]] static Item bytes(Tag tag, std::vector<std::uint8_t> value);
    [[nodiscard]] static Item bytes(Tag tag, const Secret& value);
    [[nodiscard]] static Item date_time(Tag tag, std::int64_t unix_seconds);
    [[nodiscard]] static Item date_time(Tag tag, std::chrono::system_clock::time_point tp);
    [[nodiscard]] static Item date_time_extended(Tag tag, std::int64_t unix_microseconds);
    [[nodiscard]] static Item interval(Tag tag, std::uint32_t seconds);
    /// The identifier of an object, in the type KMIP 3.0 gives it. For any version, see
    /// `Structures::unique_identifier`.
    [[nodiscard]] static Item identifier(Tag tag, std::string value);
    /// A Reference (KMIP 3.0).
    [[nodiscard]] static Item reference(Tag tag, std::string value);
    /// A Name Reference (KMIP 3.0): the *Name* of an object.
    [[nodiscard]] static Item name_reference(Tag tag, std::string name);

    /// Appends a child item to a structure item and returns `*this`.
    Item& add(Item child);

    // ---- Inspection ----

    [[nodiscard]] bool empty() const noexcept { return empty_; }
    [[nodiscard]] Tag tag() const noexcept { return tag_; }
    [[nodiscard]] ItemType type() const noexcept { return type_; }

    /// The items of a structure; of any other item, none.
    [[nodiscard]] const std::vector<Item>& children() const noexcept;
    /// The items of a structure, to change them. Throws `LibraryError` if this is not one.
    [[nodiscard]] std::vector<Item>& children();
    [[nodiscard]] std::size_t count() const noexcept;
    [[nodiscard]] const Item& at(std::size_t index) const;
    /// The same, to change it in place.
    [[nodiscard]] Item& at(std::size_t index);

    /// Returns the first direct child with the given tag, or `nullptr` if absent.
    [[nodiscard]] const Item* child(Tag tag) const noexcept;
    /// Searches this item and all descendants depth-first for the first item with `tag`.
    [[nodiscard]] const Item* find(Tag tag) const noexcept;
    /// The same, to change it in place: adding to a structure that holds it may move it.
    [[nodiscard]] Item* find(Tag tag) noexcept;
    /// Returns all direct children matching `tag`.
    [[nodiscard]] std::vector<const Item*> children_with(Tag tag) const;

    [[nodiscard]] std::optional<std::int32_t> as_integer() const noexcept;
    [[nodiscard]] std::optional<std::int64_t> as_long_integer() const noexcept;
    [[nodiscard]] std::optional<std::uint32_t> as_enumeration() const noexcept;
    [[nodiscard]] std::optional<std::uint32_t> as_mask() const noexcept;
    [[nodiscard]] std::optional<bool> as_boolean() const noexcept;
    /// The text of a Text String, Identifier, Reference or Name Reference.
    [[nodiscard]] std::optional<std::string_view> as_text() const noexcept;
    [[nodiscard]] std::optional<std::span<const std::uint8_t>> as_bytes() const noexcept;
    [[nodiscard]] std::optional<std::int64_t> as_date_time() const noexcept;
    [[nodiscard]] std::optional<std::uint32_t> as_interval() const noexcept;
    /// The version a *Protocol Version* item says; of any other item, none.
    [[nodiscard]] std::optional<ProtocolVersion> as_protocol_version() const;

    /// Human-readable description of the item tree (safe for logs; masks key material and, from
    /// 1.6.0 on, the texts and numbers that KMIP does not say what they are: the value of a
    /// vendor's attribute, and what is under a tag that is not KMIP's). It is cut at 1 MiB, and
    /// its last line then says how many items are not shown whole.
    [[nodiscard]] std::string describe() const;

    /// `describe()` with the items and values of the products in `naming.vendors` by their
    /// names instead of their numbers; nothing else of it is looked at. Throws `LibraryError`
    /// of kind `InvalidArgument` if the library knows no product called as one of them. From
    /// 1.4.0 on.
    [[nodiscard]] std::string describe(const Naming& naming) const;

    /// Encodes this item into TTLV, JSON, or XML bytes.
    [[nodiscard]] std::vector<std::uint8_t> encode(
        Encoding encoding, const Naming* naming = nullptr) const;

    /// Decodes TTLV, JSON, or XML bytes into an `Item`: TTLV of any size, JSON and XML up to
    /// 16 MiB.
    [[nodiscard]] static Item decode(Encoding encoding, std::span<const std::uint8_t> bytes) {
        return decode_named(encoding, bytes, nullptr);
    }

    /// The same, with the names of `naming` too. Not with `{}`, which are the limits below.
    template <std::same_as<Naming> Names>
    [[nodiscard]] static Item decode(
        Encoding encoding, std::span<const std::uint8_t> bytes, const Names* naming) {
        return decode_named(encoding, bytes, naming);
    }

    /// Decodes JSON or XML text into an `Item`.
    [[nodiscard]] static Item decode(
        Encoding encoding, std::string_view text, const Naming* naming = nullptr);

    /// Decodes within limits, for bytes the program does not trust: TTLV too has at most those of
    /// `limits`. What is beyond one throws `LibraryError` of kind `InvalidArgument`, as anything
    /// else that cannot be read. From 2.0.0 on.
    [[nodiscard]] static Item decode(
        Encoding encoding,
        std::span<const std::uint8_t> bytes,
        const DecodeLimits& limits,
        const Naming* naming = nullptr);

    /// Overwrites sensitive byte/text contents recursively with zeros.
    void wipe() noexcept;

    /// The same tag, type and value.
    bool operator==(const Item& other) const;

private:
    static Item make(Tag tag, ItemType type, Value value);
    static Item decode_named(
        Encoding encoding, std::span<const std::uint8_t> bytes, const Naming* naming);
    void wipe_own() noexcept;

    bool empty_{true};
    Tag tag_{static_cast<Tag>(0u)};
    ItemType type_{ItemType::Structure};
    Value value_{};
};

/// The value of a vendor attribute. These convert to it: a text, an integer (an Integer; a Long
/// Integer if it has 64 bits), a `bool`, a `system_clock::time_point` (a Date Time, to the second),
/// bytes, or, for any other type, an item with the tag `Tag::AttributeValue`.
struct VendorAttributeValue {
    VendorAttributeValue(const char* text) : VendorAttributeValue(std::string_view(text)) {}
    VendorAttributeValue(std::string_view text)
        : item(Item::text(Tag::AttributeValue, std::string(text))) {}
    VendorAttributeValue(const std::string& text)
        : item(Item::text(Tag::AttributeValue, text)) {}
    template <typename Number>
        requires(std::signed_integral<Number> && !std::same_as<Number, char>)
    VendorAttributeValue(Number number) {
        if constexpr (sizeof(Number) <= sizeof(std::int32_t)) {
            item = Item::integer(Tag::AttributeValue, number);
        } else {
            item = Item::long_integer(Tag::AttributeValue, number);
        }
    }
    /// A template so that nothing else becomes a `bool`: not a pointer, not an unsigned number.
    template <std::same_as<bool> Flag>
    VendorAttributeValue(Flag flag) : item(Item::boolean(Tag::AttributeValue, flag)) {}
    VendorAttributeValue(std::chrono::system_clock::time_point when)
        : item(Item::date_time(Tag::AttributeValue, when)) {}
    VendorAttributeValue(std::span<const std::uint8_t> bytes)
        : item(Item::bytes(Tag::AttributeValue, bytes)) {}
    VendorAttributeValue(const std::vector<std::uint8_t>& bytes)
        : item(Item::bytes(Tag::AttributeValue, bytes)) {}
    VendorAttributeValue(Item value) : item(std::move(value)) {}

    Item item;
};

} // namespace kmipkit

// What is declared above. After Item, which its types own.
#include "kmipkit/types.hpp"
