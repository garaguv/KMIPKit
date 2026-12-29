#include "kmipkit/item.hpp"
#include "kmipkit/errors.hpp"
#include "kmipkit/version.hpp"
#include "detail/arena.hpp"
#include "detail/convert.hpp"

#include <chrono>
#include <cstdio>
#include <utility>

#include "kmipkit.h"

namespace kmipkit {

namespace {

const std::vector<Item> kEmptyChildren{};

} // namespace

Item::Item(const Item&) = default;

Item::Item(Item&& other) noexcept
    : empty_(other.empty_), tag_(other.tag_), type_(other.type_), value_(std::move(other.value_)) {
    other.wipe_own();
}

Item& Item::operator=(Item&& other) noexcept {
    // First, as it may be a child of this item.
    Item taken(std::move(other));
    // A short text is in the item itself, and would stay under a value of another type.
    wipe_own();
    empty_ = taken.empty_;
    tag_ = taken.tag_;
    type_ = taken.type_;
    value_ = std::move(taken.value_);
    return *this;
}

Item& Item::operator=(const Item& other) {
    return *this = Item(other);
}

Item::~Item() noexcept {
    wipe_own();
}

bool Item::operator==(const Item& other) const = default;

Item Item::make(Tag tag, ItemType type, Value value) {
    Item it;
    it.empty_ = false;
    it.tag_ = tag;
    it.type_ = type;
    it.value_ = std::move(value);
    if (auto* text = std::get_if<std::string>(&value)) {
        secure_erase(*text); // A short string is copied, not moved.
    }
    return it;
}

Item Item::structure(Tag tag, std::vector<Item> children) {
    return make(tag, ItemType::Structure, std::move(children));
}

Item Item::integer(Tag tag, std::int32_t value) {
    return make(tag, ItemType::Integer, value);
}

Item Item::long_integer(Tag tag, std::int64_t value) {
    return make(tag, ItemType::LongInteger, value);
}

Item Item::big_integer(Tag tag, std::span<const std::uint8_t> bytes) {
    return make(
        tag, ItemType::BigInteger, std::vector<std::uint8_t>(bytes.begin(), bytes.end()));
}

Item Item::enumeration(Tag tag, std::uint32_t value) {
    return make(tag, ItemType::Enumeration, value);
}

Item Item::mask(Tag tag, std::uint32_t value) {
    return make(tag, ItemType::Integer, static_cast<std::int32_t>(value));
}

Item Item::boolean(Tag tag, bool value) {
    return make(tag, ItemType::Boolean, value);
}

Item Item::text(Tag tag, std::string value) {
    Item it = make(tag, ItemType::TextString, std::move(value));
    secure_erase(value);
    return it;
}

Item Item::bytes(Tag tag, std::span<const std::uint8_t> value) {
    return bytes(tag, std::vector<std::uint8_t>(value.begin(), value.end()));
}

Item Item::bytes(Tag tag, std::vector<std::uint8_t> value) {
    return make(tag, ItemType::ByteString, std::move(value));
}

Item Item::bytes(Tag tag, const Secret& value) {
    return bytes(tag, value.span());
}

Item Item::date_time(Tag tag, std::int64_t unix_seconds) {
    return make(tag, ItemType::DateTime, unix_seconds);
}

Item Item::date_time(Tag tag, std::chrono::system_clock::time_point tp) {
    return date_time(
        tag, std::chrono::floor<std::chrono::seconds>(tp).time_since_epoch().count());
}

Item Item::date_time_extended(Tag tag, std::int64_t unix_microseconds) {
    return make(tag, ItemType::DateTimeExtended, unix_microseconds);
}

Item Item::interval(Tag tag, std::uint32_t seconds) {
    return make(tag, ItemType::Interval, seconds);
}

Item Item::identifier(Tag tag, std::string value) {
    return make(tag, ItemType::Identifier, std::move(value));
}

Item Item::reference(Tag tag, std::string value) {
    return make(tag, ItemType::Reference, std::move(value));
}

Item Item::name_reference(Tag tag, std::string name) {
    return make(tag, ItemType::NameReference, std::move(name));
}

Item& Item::add(Item child) {
    if (empty_ || type_ != ItemType::Structure) {
        throw InvalidArgumentError("cannot add a child to a non-structure Item");
    }
    std::get<std::vector<Item>>(value_).push_back(std::move(child));
    return *this;
}

const std::vector<Item>& Item::children() const noexcept {
    if (const auto* list = std::get_if<std::vector<Item>>(&value_)) {
        return *list;
    }
    return kEmptyChildren;
}

std::vector<Item>& Item::children() {
    auto* list = std::get_if<std::vector<Item>>(&value_);
    if (list == nullptr) {
        throw InvalidArgumentError("the Item is not a structure");
    }
    return *list;
}

std::size_t Item::count() const noexcept {
    return children().size();
}

const Item& Item::at(std::size_t index) const {
    return children().at(index);
}

Item& Item::at(std::size_t index) {
    return const_cast<Item&>(std::as_const(*this).at(index));
}

const Item* Item::child(Tag tag) const noexcept {
    for (const auto& c : children()) {
        if (c.tag_ == tag) {
            return &c;
        }
    }
    return nullptr;
}

const Item* Item::find(Tag tag) const noexcept {
    if (!empty_ && tag_ == tag) {
        return this;
    }
    for (const auto& c : children()) {
        if (const Item* found = c.find(tag)) {
            return found;
        }
    }
    return nullptr;
}

Item* Item::find(Tag tag) noexcept {
    return const_cast<Item*>(std::as_const(*this).find(tag));
}

std::vector<const Item*> Item::children_with(Tag tag) const {
    std::vector<const Item*> out;
    for (const auto& c : children()) {
        if (c.tag_ == tag) {
            out.push_back(&c);
        }
    }
    return out;
}

std::optional<std::int32_t> Item::as_integer() const noexcept {
    if (type_ == ItemType::Integer) {
        if (const auto* v = std::get_if<std::int32_t>(&value_)) {
            return *v;
        }
    }
    return std::nullopt;
}

std::optional<std::int64_t> Item::as_long_integer() const noexcept {
    if (type_ == ItemType::LongInteger) {
        if (const auto* v = std::get_if<std::int64_t>(&value_)) {
            return *v;
        }
    }
    return std::nullopt;
}

std::optional<std::uint32_t> Item::as_enumeration() const noexcept {
    if (type_ == ItemType::Enumeration) {
        if (const auto* v = std::get_if<std::uint32_t>(&value_)) {
            return *v;
        }
    }
    return std::nullopt;
}

std::optional<std::uint32_t> Item::as_mask() const noexcept {
    if (type_ == ItemType::Integer) {
        if (const auto* v = std::get_if<std::int32_t>(&value_)) {
            return static_cast<std::uint32_t>(*v);
        }
    }
    return std::nullopt;
}

std::optional<bool> Item::as_boolean() const noexcept {
    if (type_ == ItemType::Boolean) {
        if (const auto* v = std::get_if<bool>(&value_)) {
            return *v;
        }
    }
    return std::nullopt;
}

std::optional<std::string_view> Item::as_text() const noexcept {
    if (const auto* v = std::get_if<std::string>(&value_)) {
        return std::string_view(*v);
    }
    return std::nullopt;
}

std::optional<std::span<const std::uint8_t>> Item::as_bytes() const noexcept {
    if (type_ == ItemType::ByteString || type_ == ItemType::BigInteger) {
        if (const auto* v = std::get_if<std::vector<std::uint8_t>>(&value_)) {
            return std::span<const std::uint8_t>(*v);
        }
    }
    return std::nullopt;
}

std::optional<std::int64_t> Item::as_date_time() const noexcept {
    if (type_ == ItemType::DateTime || type_ == ItemType::DateTimeExtended) {
        if (const auto* v = std::get_if<std::int64_t>(&value_)) {
            return *v;
        }
    }
    return std::nullopt;
}

std::optional<std::uint32_t> Item::as_interval() const noexcept {
    if (type_ == ItemType::Interval) {
        if (const auto* v = std::get_if<std::uint32_t>(&value_)) {
            return *v;
        }
    }
    return std::nullopt;
}

std::optional<ProtocolVersion> Item::as_protocol_version() const {
    if (empty_) {
        return std::nullopt;
    }
    const detail::ItemPtr native = detail::to_c_item(*this);
    std::uint32_t version = 0;
    if (!kmip_item_get_protocol_version(native.get(), &version)) {
        return std::nullopt;
    }
    return ProtocolVersion{
        static_cast<std::int32_t>(version >> 8u), static_cast<std::int32_t>(version & 0xFFu)};
}

std::string Item::describe() const {
    if (empty_) {
        return {};
    }
    const detail::ItemPtr native = detail::to_c_item(*this);
    return detail::take_text(kmip_item_describe(native.get()));
}

std::string Item::describe(const Naming& naming) const {
    if (empty_) {
        return {};
    }
    detail::Arena arena;
    const kmip_naming* names = arena.naming(naming);
    const detail::ItemPtr native = detail::to_c_item(*this);
    char* described = kmip_item_describe_naming(native.get(), names);
    if (described == nullptr) {
        detail::throw_argument("Naming::vendors: the library knows no product called so");
    }
    return detail::take_text(described);
}

std::vector<std::uint8_t> Item::encode(Encoding encoding, const Naming* naming) const {
    if (empty_) {
        throw InvalidArgumentError("cannot encode an empty Item");
    }
    detail::Arena arena;
    const kmip_item* native = arena.item(*this);
    detail::Buffer buf;
    kmip_error* err = nullptr;
    const kmip_status st = naming != nullptr
        ? kmip_item_encode_naming(
              native, static_cast<std::uint32_t>(encoding), arena.naming(*naming), &buf.value, &err)
        : kmip_item_encode(native, static_cast<std::uint32_t>(encoding), &buf.value, &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
    return buf.copy();
}

Item Item::decode(Encoding encoding, std::span<const std::uint8_t> bytes, const Naming* naming) {
    detail::Arena arena;
    kmip_item* out_item = nullptr;
    kmip_error* err = nullptr;
    const kmip_status st = naming != nullptr
        ? kmip_item_decode_naming(
              static_cast<std::uint32_t>(encoding),
              detail::address(bytes),
              bytes.size(),
              arena.naming(*naming),
              &out_item,
              &err)
        : kmip_item_decode(
              static_cast<std::uint32_t>(encoding),
              detail::address(bytes),
              bytes.size(),
              &out_item,
              &err);
    const detail::ItemPtr owned(out_item);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
    return detail::get_item(out_item);
}

Item Item::decode_with(
    Encoding encoding,
    std::span<const std::uint8_t> bytes,
    std::size_t max_message_size,
    std::size_t max_depth,
    const Naming* naming) {
    return decode_within(encoding, bytes, max_message_size, max_depth, 0, naming);
}

Item Item::decode_within(
    Encoding encoding,
    std::span<const std::uint8_t> bytes,
    std::size_t max_message_size,
    std::size_t max_depth,
    std::size_t max_message_items,
    const Naming* naming) {
    detail::Arena arena;
    kmip_item* out_item = nullptr;
    kmip_error* err = nullptr;
    const kmip_status st = kmip_item_decode_within(
        static_cast<std::uint32_t>(encoding),
        detail::address(bytes),
        bytes.size(),
        naming != nullptr ? arena.naming(*naming) : nullptr,
        max_message_size,
        max_depth,
        max_message_items,
        &out_item,
        &err);
    const detail::ItemPtr owned(out_item);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
    return detail::get_item(out_item);
}

Item Item::decode(Encoding encoding, std::string_view text, const Naming* naming) {
    return decode(
        encoding,
        std::span<const std::uint8_t>(
            reinterpret_cast<const std::uint8_t*>(text.data()), text.size()),
        naming);
}

void Item::wipe() noexcept {
    wipe_own();
    if (auto* list = std::get_if<std::vector<Item>>(&value_)) {
        for (auto& child : *list) {
            child.wipe();
        }
    }
}

void Item::wipe_own() noexcept {
    if (auto* bytes = std::get_if<std::vector<std::uint8_t>>(&value_)) {
        secure_erase(*bytes);
    } else if (auto* text = std::get_if<std::string>(&value_)) {
        secure_erase(*text);
    }
}

void ResponseInfo::wipe() noexcept {
    raw_ttlv.wipe();
    raw_json.wipe();
    raw_xml.wipe();
    for (auto& ext : extensions) {
        ext.wipe();
    }
    for (auto& attr : unread_attributes) {
        attr.wipe();
    }
    for (auto& extension : message_extensions) {
        extension.wipe();
    }
}

namespace detail {

namespace {

std::string item_text(const kmip_item* item) {
    const kmip_bytes b = kmip_item_get_text(item);
    return b.data != nullptr ? std::string(reinterpret_cast<const char*>(b.data), b.len)
                             : std::string{};
}

/// How an error names an item.
std::string label(const Item& item) {
    const std::string name = tag_name(item.tag());
    if (!name.empty()) {
        return name;
    }
    char hexadecimal[16];
    std::snprintf(hexadecimal, sizeof(hexadecimal), "0x%06X",
                  static_cast<unsigned>(spec::to_raw(item.tag())));
    return hexadecimal;
}

} // namespace

Item get_item(const kmip_item* item) {
    if (item == nullptr) {
        return {};
    }
    const Tag tag = spec::tag_from_raw(kmip_item_tag(item));
    const auto type = static_cast<ItemType>(kmip_item_type(item));
    switch (type) {
    case ItemType::Structure: {
        const std::size_t n = kmip_item_count(item);
        std::vector<Item> kids;
        kids.reserve(n);
        for (std::size_t i = 0; i < n; ++i) {
            kids.push_back(get_item(kmip_item_at(item, i)));
        }
        return Item::structure(tag, std::move(kids));
    }
    case ItemType::Integer: {
        std::int32_t v = 0;
        kmip_item_get_integer(item, &v);
        return Item::integer(tag, v);
    }
    case ItemType::LongInteger: {
        std::int64_t v = 0;
        kmip_item_get_long_integer(item, &v);
        return Item::long_integer(tag, v);
    }
    case ItemType::BigInteger: {
        const kmip_bytes b = kmip_item_get_bytes(item);
        return Item::big_integer(tag, std::span<const std::uint8_t>(b.data, b.len));
    }
    case ItemType::Enumeration: {
        std::uint32_t v = 0;
        kmip_item_get_enumeration(item, &v);
        return Item::enumeration(tag, v);
    }
    case ItemType::Boolean: {
        bool v = false;
        kmip_item_get_boolean(item, &v);
        return Item::boolean(tag, v);
    }
    case ItemType::TextString: return Item::text(tag, item_text(item));
    case ItemType::Identifier: return Item::identifier(tag, item_text(item));
    case ItemType::Reference: return Item::reference(tag, item_text(item));
    case ItemType::NameReference: return Item::name_reference(tag, item_text(item));
    case ItemType::ByteString: {
        const kmip_bytes b = kmip_item_get_bytes(item);
        return Item::bytes(tag, get_bytes(b));
    }
    case ItemType::DateTime: {
        std::int64_t v = 0;
        kmip_item_get_date_time(item, &v);
        return Item::date_time(tag, v);
    }
    case ItemType::DateTimeExtended: {
        std::int64_t v = 0;
        kmip_item_get_date_time(item, &v);
        return Item::date_time_extended(tag, v);
    }
    case ItemType::Interval: {
        std::uint32_t v = 0;
        kmip_item_get_interval(item, &v);
        return Item::interval(tag, v);
    }
    }
    return {};
}

std::optional<Item> get_optional_item(const kmip_item* item) {
    if (item == nullptr) {
        return std::nullopt;
    }
    return get_item(item);
}

std::vector<Item> get_items(kmip_item_list list) {
    std::vector<Item> out;
    if (list.items == nullptr || list.count == 0) {
        return out;
    }
    out.reserve(list.count);
    for (std::size_t i = 0; i < list.count; ++i) {
        out.push_back(get_item(list.items[i]));
    }
    return out;
}

ItemPtr to_c_item(const Item& item) {
    if (item.empty()) {
        throw_argument("an Item with nothing in it cannot be used");
    }
    const std::uint32_t tag = spec::to_raw(item.tag());
    Arena arena;
    const auto value = item.as_bytes().value_or(std::span<const std::uint8_t>{});
    const kmip_bytes bytes{address(value), value.size()};
    const auto text = [&](auto* make) {
        const std::string_view given = item.as_text().value_or(std::string_view{});
        // C text would end at a NUL, which an item that was read can have.
        return given.find('\0') == std::string_view::npos
                   ? make(tag, arena.c_str(given))
                   : kmip_item_text_of(tag, static_cast<std::uint32_t>(item.type()),
                         given.data(), given.size());
    };
    kmip_item* made = nullptr;
    switch (item.type()) {
    case ItemType::Structure: made = kmip_item_structure(tag); break;
    case ItemType::Integer:
        made = kmip_item_integer(tag, item.as_integer().value_or(0));
        break;
    case ItemType::LongInteger:
        made = kmip_item_long_integer(tag, item.as_long_integer().value_or(0));
        break;
    case ItemType::BigInteger:
        made = kmip_item_big_integer(tag, bytes.data, bytes.len);
        break;
    case ItemType::Enumeration:
        made = kmip_item_enumeration(tag, item.as_enumeration().value_or(0u));
        break;
    case ItemType::Boolean:
        made = kmip_item_boolean(tag, item.as_boolean().value_or(false));
        break;
    case ItemType::TextString: made = text(kmip_item_text); break;
    case ItemType::ByteString: made = kmip_item_bytes(tag, bytes.data, bytes.len); break;
    case ItemType::DateTime:
        made = kmip_item_date_time(tag, item.as_date_time().value_or(0));
        break;
    case ItemType::DateTimeExtended:
        made = kmip_item_date_time_extended(tag, item.as_date_time().value_or(0));
        break;
    case ItemType::Interval:
        made = kmip_item_interval(tag, item.as_interval().value_or(0u));
        break;
    case ItemType::Identifier: made = text(kmip_item_identifier); break;
    case ItemType::Reference: made = text(kmip_item_reference); break;
    case ItemType::NameReference: made = text(kmip_item_name_reference); break;
    }
    if (made == nullptr) {
        throw_argument("the item " + label(item) +
                       " cannot be made: its tag is not one, or its text is not UTF-8");
    }
    ItemPtr out(made);
    for (const auto& child : item.children()) {
        // kmip_item_add takes the child whatever happens.
        if (!kmip_item_add(made, to_c_item(child).release())) {
            throw_argument("the item " + label(child) + " cannot be put in " + label(item));
        }
    }
    return out;
}

Item owned_item(kmip_item* made, const char* what) {
    const ItemPtr item(made);
    if (!item) {
        throw_argument(std::string(what) + " is not a valid item");
    }
    return get_item(item.get());
}

ResponseInfo get_response_info(
    kmip_bytes raw_ttlv,
    kmip_bytes raw_json,
    kmip_bytes raw_xml,
    kmip_item_list extensions,
    kmip_item_list unread_attributes,
    kmip_item_list message_extensions) {
    ResponseInfo info{};
    info.raw_ttlv = get_secret(raw_ttlv);
    info.raw_json = get_secret(raw_json);
    info.raw_xml = get_secret(raw_xml);
    info.extensions = get_items(extensions);
    info.unread_attributes = get_items(unread_attributes);
    for (const Item& extension : get_items(message_extensions)) {
        info.message_extensions.push_back(types::MessageExtension::from_item(extension));
    }
    return info;
}

const kmip_item* Arena::item(const Item& value) {
    // A field that was not given: the library says which one is missing.
    return value.empty() ? nullptr : adopt(to_c_item(value));
}

const kmip_item* Arena::optional_item(const std::optional<Item>& value) {
    return value.has_value() ? adopt(to_c_item(*value)) : nullptr;
}

kmip_item_list Arena::items(const std::vector<Item>& values) {
    kmip_item_list out{};
    if (values.empty()) {
        return out;
    }
    auto** arr = alloc_array<const kmip_item*>(values.size());
    for (std::size_t i = 0; i < values.size(); ++i) {
        arr[i] = adopt(to_c_item(values[i]));
    }
    out.items = arr;
    out.count = values.size();
    return out;
}

} // namespace detail

} // namespace kmipkit
