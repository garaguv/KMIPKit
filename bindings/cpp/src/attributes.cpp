#include "kmipkit/attributes.hpp"
#include "kmipkit/structures.hpp"
#include "detail/arena.hpp"
#include "detail/convert.hpp"

#include "kmipkit.h"

namespace kmipkit {

Attributes& Attributes::cryptographic_algorithm(spec::CryptographicAlgorithm algorithm) {
    return add_enumeration(Tag::CryptographicAlgorithm, spec::to_raw(algorithm));
}

Attributes& Attributes::cryptographic_length(std::int32_t bits) {
    return add_integer(Tag::CryptographicLength, bits);
}

Attributes& Attributes::usage(spec::CryptographicUsageMask mask) {
    return say(Item::mask(Tag::CryptographicUsageMask, spec::to_raw(mask)));
}

Attributes& Attributes::active() {
    const detail::Owned<kmip_attributes, kmip_attributes_free> list(kmip_attributes_new());
    kmip_attributes_add_active(list.get());
    return say(detail::get_attributes(list.get()).at(0));
}

Attributes& Attributes::protection(std::int32_t years, spec::ProtectionLevel level) {
    const detail::Owned<kmip_attributes, kmip_attributes_free> list(kmip_attributes_new());
    kmip_error* error = nullptr;
    const kmip_status status = kmip_attributes_add_protection(
        list.get(), years, spec::to_raw(level), &error);
    if (status != KMIP_STATUS_OK) {
        detail::throw_error(status, error);
    }
    Attributes made = detail::get_attributes(list.get());
    for (Item& item : made.items_) {
        say(std::move(item));
    }
    return *this;
}

Attributes& Attributes::object_type(spec::ObjectType type) {
    return add_enumeration(Tag::ObjectType, spec::to_raw(type));
}

Attributes& Attributes::name(std::string_view value, spec::NameType type) {
    Item n = Item::structure(Tag::Name);
    n.add(Item::text(Tag::NameValue, std::string(value)));
    n.add(Item::enumeration(Tag::NameType, type));
    return add_item(std::move(n));
}

Attributes& Attributes::object_group(std::string_view group) {
    return add_text(Tag::ObjectGroup, group);
}

Attributes& Attributes::sensitive(bool value) {
    return add_boolean(Tag::Sensitive, value);
}

Attributes& Attributes::always_sensitive(bool value) {
    return add_boolean(Tag::AlwaysSensitive, value);
}

Attributes& Attributes::extractable(bool value) {
    return add_boolean(Tag::Extractable, value);
}

Attributes& Attributes::never_extractable(bool value) {
    return add_boolean(Tag::NeverExtractable, value);
}

Attributes& Attributes::activation_date(std::int64_t unix_seconds) {
    return add_date_time(Tag::ActivationDate, unix_seconds);
}

Attributes& Attributes::activation_date(std::chrono::system_clock::time_point tp) {
    return add_date_time(Tag::ActivationDate, tp);
}

Attributes& Attributes::deactivation_date(std::int64_t unix_seconds) {
    return add_date_time(Tag::DeactivationDate, unix_seconds);
}

Attributes& Attributes::process_start_date(std::int64_t unix_seconds) {
    return add_date_time(Tag::ProcessStartDate, unix_seconds);
}

Attributes& Attributes::protect_stop_date(std::int64_t unix_seconds) {
    return add_date_time(Tag::ProtectStopDate, unix_seconds);
}

Attributes& Attributes::lease_time(std::uint32_t seconds) {
    return add_interval(Tag::LeaseTime, seconds);
}

Attributes& Attributes::state(spec::State value) {
    return add_enumeration(Tag::State, spec::to_raw(value));
}

Attributes& Attributes::unique_identifier(std::string_view id, Version version) {
    return add_item(Structures::unique_identifier(id, version));
}

Attributes& Attributes::cryptographic_domain_parameters(
    spec::RecommendedCurve curve, std::int32_t q_length) {
    return add_item(Structures::cryptographic_domain_parameters(curve, q_length));
}

Attributes& Attributes::cryptographic_parameters(Item params) {
    return add_item(std::move(params));
}

Attributes& Attributes::link(
    spec::LinkType type, std::string_view linked_object_identifier, Version version) {
    return add_item(Structures::link(type, linked_object_identifier, version));
}

Attributes& Attributes::vendor_attribute(VendorAttributeName name, VendorAttributeValue value) {
    return add_item(Structures::vendor_attribute(name, std::move(value)));
}

const Item* Attributes::vendor_attribute(VendorAttributeName name) const noexcept {
    for (const Item& item : items_) {
        if (item.tag() != Tag::Attribute) {
            continue;
        }
        const Item* vendor = item.child(Tag::VendorIdentification);
        const Item* attribute = item.child(Tag::AttributeName);
        const Item* value = item.child(Tag::AttributeValue);
        if (vendor != nullptr && attribute != nullptr && value != nullptr &&
            vendor->as_text() == name.vendor_identification &&
            attribute->as_text() == name.attribute_name) {
            return value;
        }
    }
    return nullptr;
}

Attributes& Attributes::add_integer(Tag tag, std::int32_t value) {
    return add_item(Item::integer(tag, value));
}

Attributes& Attributes::add_long_integer(Tag tag, std::int64_t value) {
    return add_item(Item::long_integer(tag, value));
}

Attributes& Attributes::add_enumeration(Tag tag, std::uint32_t value) {
    return add_item(Item::enumeration(tag, value));
}

Attributes& Attributes::add_mask(Tag tag, std::uint32_t value) {
    return add_item(Item::mask(tag, value));
}

Attributes& Attributes::add_boolean(Tag tag, bool value) {
    return add_item(Item::boolean(tag, value));
}

Attributes& Attributes::add_text(Tag tag, std::string_view value) {
    return add_item(Item::text(tag, std::string(value)));
}

Attributes& Attributes::add_bytes(Tag tag, std::span<const std::uint8_t> value) {
    return add_item(Item::bytes(tag, value));
}

Attributes& Attributes::add_date_time(Tag tag, std::int64_t unix_seconds) {
    return add_item(Item::date_time(tag, unix_seconds));
}

Attributes& Attributes::add_date_time(Tag tag, std::chrono::system_clock::time_point tp) {
    return add_item(Item::date_time(tag, tp));
}

Attributes& Attributes::add_interval(Tag tag, std::uint32_t seconds) {
    return add_item(Item::interval(tag, seconds));
}

Attributes& Attributes::add_item(Item item) {
    return put(std::move(item), false);
}

Attributes& Attributes::add_raw(Item raw_attribute) {
    return put(std::move(raw_attribute), true);
}

Attributes& Attributes::say(Item item) {
    const Tag tag = item.tag();
    if (tag == Tag::CryptographicUsageMask || tag == Tag::ActivationDate ||
        tag == Tag::ProtectionPeriod || tag == Tag::ProtectionLevel || tag == Tag::QuantumSafe) {
        for (std::size_t i = 0; i < items_.size(); ++i) {
            if (items_[i].tag() == tag) {
                items_[i] = std::move(item);
                raw_flags_.resize(items_.size());
                raw_flags_[i] = false;
                return *this;
            }
        }
    }
    return put(std::move(item), false);
}

Attributes& Attributes::say(Attributes other) {
    for (std::size_t i = 0; i < other.size(); ++i) {
        if (other.is_raw(i)) {
            put(std::move(other.items_[i]), true);
        } else {
            say(std::move(other.items_[i]));
        }
    }
    return *this;
}

Attributes& Attributes::without_usage() {
    raw_flags_.resize(items_.size());
    for (std::size_t i = items_.size(); i-- > 0;) {
        if (items_[i].tag() == Tag::CryptographicUsageMask) {
            items_.erase(items_.begin() + static_cast<std::ptrdiff_t>(i));
            raw_flags_.erase(raw_flags_.begin() + static_cast<std::ptrdiff_t>(i));
        }
    }
    return *this;
}

Attributes& Attributes::append(Attributes other) {
    for (std::size_t i = 0; i < other.size(); ++i) {
        put(std::move(other.items_[i]), other.is_raw(i));
    }
    return *this;
}

Attributes& Attributes::put(Item item, bool raw) {
    // The flag first, after those of the items there are: the item is there only with its own,
    // whatever there is no memory for.
    raw_flags_.resize(items_.size());
    raw_flags_.push_back(raw);
    items_.push_back(std::move(item));
    return *this;
}

std::vector<const Item*> Attributes::all(Tag tag) const {
    std::vector<const Item*> out;
    for (const auto& it : items_) {
        if (it.tag() == tag) {
            out.push_back(&it);
        }
    }
    return out;
}

const Item* Attributes::get(Tag tag) const noexcept {
    for (const auto& it : items_) {
        if (it.tag() == tag) {
            return &it;
        }
    }
    return nullptr;
}

std::optional<std::string> Attributes::name() const {
    if (const Item* n = get(Tag::Name); n != nullptr) {
        if (const Item* val = n->child(Tag::NameValue); val != nullptr) {
            if (auto sv = val->as_text()) {
                return std::string(*sv);
            }
        }
        if (auto sv = n->as_text()) {
            return std::string(*sv);
        }
    }
    return std::nullopt;
}

std::optional<spec::CryptographicAlgorithm> Attributes::cryptographic_algorithm() const noexcept {
    if (const Item* it = get(Tag::CryptographicAlgorithm); it != nullptr) {
        if (auto v = it->as_enumeration()) {
            return static_cast<spec::CryptographicAlgorithm>(*v);
        }
    }
    return std::nullopt;
}

std::optional<std::int32_t> Attributes::cryptographic_length() const noexcept {
    if (const Item* it = get(Tag::CryptographicLength); it != nullptr) {
        return it->as_integer();
    }
    return std::nullopt;
}

std::optional<spec::CryptographicUsageMask> Attributes::usage() const noexcept {
    if (const Item* it = get(Tag::CryptographicUsageMask); it != nullptr) {
        if (auto v = it->as_mask()) {
            return static_cast<spec::CryptographicUsageMask>(*v);
        }
    }
    return std::nullopt;
}

std::optional<spec::State> Attributes::state() const noexcept {
    if (const Item* it = get(Tag::State); it != nullptr) {
        if (auto v = it->as_enumeration()) {
            return static_cast<spec::State>(*v);
        }
    }
    return std::nullopt;
}

std::optional<spec::ObjectType> Attributes::object_type() const noexcept {
    if (const Item* it = get(Tag::ObjectType); it != nullptr) {
        if (auto v = it->as_enumeration()) {
            return static_cast<spec::ObjectType>(*v);
        }
    }
    return std::nullopt;
}

std::optional<std::string> Attributes::unique_identifier() const {
    if (const Item* it = get(Tag::UniqueIdentifier); it != nullptr) {
        if (auto sv = it->as_text()) {
            return std::string(*sv);
        }
    }
    return std::nullopt;
}

void Attributes::wipe() noexcept {
    for (auto& it : items_) {
        it.wipe();
    }
}

namespace detail {

Attributes get_attributes(const kmip_attributes* attrs) {
    Attributes out{};
    if (attrs == nullptr) {
        return out;
    }
    const std::size_t n = kmip_attributes_count(attrs);
    for (std::size_t i = 0; i < n; ++i) {
        if (const kmip_item* it = kmip_attributes_at(attrs, i); it != nullptr) {
            out.add_item(get_item(it));
        }
    }
    return out;
}

std::optional<Attributes> get_optional_attributes(const kmip_attributes* attrs) {
    if (attrs == nullptr) {
        return std::nullopt;
    }
    return get_attributes(attrs);
}

const kmip_attributes* Arena::attributes(const Attributes& value) {
    std::unique_ptr<kmip_attributes, FreeAttributes> made(kmip_attributes_new());
    kmip_attributes* c = made.get();
    owned_attributes_.push_back(std::move(made));
    for (std::size_t i = 0; i < value.size(); ++i) {
        // Both take the item they are given, whatever happens.
        kmip_item* it = to_c_item(value.at(i)).release();
        if (!(value.is_raw(i) ? kmip_attributes_add_raw(c, it)
                              : kmip_attributes_add_item(c, it))) {
            throw_argument("the attribute at " + std::to_string(i) + " cannot be added");
        }
    }
    return c;
}

const kmip_attributes* Arena::optional_attributes(const std::optional<Attributes>& value) {
    if (!value.has_value()) {
        return nullptr;
    }
    return attributes(*value);
}

} // namespace detail

} // namespace kmipkit
