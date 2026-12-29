#include "kmipkit/version.hpp"
#include "kmipkit/errors.hpp"
#include "kmipkit/secret.hpp"
#include "detail/arena.hpp"
#include "detail/convert.hpp"

#include <array>
#include <atomic>
#include <cstdint>
#include <string>

#include "kmipkit.h"

namespace kmipkit {

void secure_zero(void* ptr, std::size_t len) noexcept {
    if (ptr == nullptr || len == 0) {
        return;
    }
    volatile auto* p = static_cast<volatile std::uint8_t*>(ptr);
    for (std::size_t i = 0; i < len; ++i) {
        p[i] = 0;
    }
    std::atomic_signal_fence(std::memory_order_seq_cst);
}

bool Secret::constant_time_equals(std::span<const std::uint8_t> other) const noexcept {
    if (data_.size() != other.size()) {
        return false;
    }
    std::uint8_t diff = 0;
    for (std::size_t i = 0; i < data_.size(); ++i) {
        diff |= static_cast<std::uint8_t>(data_[i] ^ other[i]);
    }
    return diff == 0;
}

std::string library_version() {
    return detail::get_text(kmip_library_version());
}

std::string openssl_version() {
    return detail::get_text(kmip_openssl_version());
}

FipsState fips_state() {
    FipsState state{};
    std::array<char*, 2> texts{};
    state.in_use =
        kmip_copy_fips_state(&state.fips_by_default, &state.provider_loaded, &texts[0], &texts[1]);
    const detail::Owned<char, kmip_string_free> name(texts[0]);
    const detail::Owned<char, kmip_string_free> version(texts[1]);
    if (name) {
        state.provider_name = name.get();
    }
    if (version) {
        state.provider_version = version.get();
    }
    state.openssl_version = openssl_version();
    return state;
}

std::uint32_t abi_version() noexcept {
    return kmip_abi_version();
}

void detail::check_abi(std::uint32_t found) {
    if (found != kExpectedAbiVersion) {
        throw LibraryError(
            ErrorKind::Internal,
            "kmipkit_c ABI version mismatch: expected " + std::to_string(kExpectedAbiVersion) +
                ", loaded " + std::to_string(found),
            "install a release of kmipkit_c with ABI " + std::to_string(kExpectedAbiVersion) +
                ", or build the program again with the library it runs with");
    }
}

void check_abi() {
    static std::atomic<bool> checked{false};
    if (!checked.load(std::memory_order_acquire)) {
        detail::check_abi(kmip_abi_version());
        checked.store(true, std::memory_order_release);
    }
}

bool has_async() noexcept {
#ifdef KMIP_NO_ASYNC
    return false;
#else
    return true;
#endif
}

bool has_probe() noexcept {
#ifdef KMIP_NO_PROBE
    return false;
#else
    return true;
#endif
}

std::string tag_name(Tag tag) {
    const char* name = kmip_tag_name(spec::to_raw(tag));
    return name != nullptr ? std::string(name) : std::string{};
}

std::string tag_wire_name(Tag tag) {
    const char* name = kmip_tag_wire_name(spec::to_raw(tag));
    return name != nullptr ? std::string(name) : std::string{};
}

std::vector<Tag> all_tags() {
    std::vector<Tag> tags(kmip_tag_count());
    for (std::size_t at = 0; at < tags.size(); at++) {
        tags[at] = spec::tag_from_raw(kmip_tag_at(at));
    }
    return tags;
}

bool tag_in_version(Tag tag, Version version) noexcept {
    return kmip_tag_in_version(spec::to_raw(tag), static_cast<std::uint32_t>(version));
}

std::string value_name(Tag tag, std::uint32_t value) {
    const char* name = kmip_value_name(spec::to_raw(tag), value);
    return name != nullptr ? std::string(name) : std::string{};
}

std::string value_wire_name(Tag tag, std::uint32_t value) {
    const char* name = kmip_value_wire_name(spec::to_raw(tag), value);
    return name != nullptr ? std::string(name) : std::string{};
}

std::vector<std::uint32_t> values_of(Tag tag) {
    std::vector<std::uint32_t> values(kmip_value_count(spec::to_raw(tag)));
    for (std::size_t at = 0; at < values.size(); at++) {
        kmip_value_at(spec::to_raw(tag), at, &values[at]);
    }
    return values;
}

std::optional<Tag> tag_from_name(std::string_view name) {
    detail::Arena arena;
    const std::uint32_t tag = kmip_tag_from_name(arena.c_str(name));
    return tag != 0u ? std::optional<Tag>(spec::tag_from_raw(tag)) : std::nullopt;
}

std::optional<std::uint32_t> value_from_name(Tag tag, std::string_view name) {
    detail::Arena arena;
    std::uint32_t value = 0;
    const bool found = kmip_value_from_name(spec::to_raw(tag), arena.c_str(name), &value);
    return found ? std::optional<std::uint32_t>(value) : std::nullopt;
}

bool value_in_version(Tag tag, std::uint32_t value, Version version) noexcept {
    return kmip_value_in_version(spec::to_raw(tag), value, static_cast<std::uint32_t>(version));
}

std::string mask_describe(Tag tag, std::uint32_t bits) {
    return detail::take_text(kmip_mask_describe(spec::to_raw(tag), bits));
}

std::optional<Tag> link_tag(spec::LinkType type, Version version) {
    const std::uint32_t tag =
        kmip_link_tag(spec::to_raw(type), static_cast<std::uint32_t>(version));
    return tag != 0u ? std::optional<Tag>(spec::tag_from_raw(tag)) : std::nullopt;
}

std::string version_name(Version version) {
    const char* name = kmip_version_name(static_cast<std::uint32_t>(version));
    return name != nullptr ? std::string(name) : std::string{};
}

std::string vendor_product(std::string_view vendor) {
    detail::Arena arena;
    const char* name = kmip_vendor_product(arena.c_str(vendor));
    return name != nullptr ? std::string(name) : std::string{};
}

namespace {

template <typename Load>
std::string loaded_vendor(std::string_view given, Load load) {
    check_abi();
    detail::Arena arena;
    const char* product = nullptr;
    kmip_error* err = nullptr;
    detail::check(load(arena.c_str(given), &product, &err), &err);
    return product;
}

} // namespace

std::string load_vendor(std::string_view path) {
    return loaded_vendor(path, kmip_vendor_load_file);
}

std::string load_vendor_text(std::string_view yaml) {
    return loaded_vendor(yaml, kmip_vendor_load_text);
}

void validate_vendor(std::string_view yaml) {
    check_abi();
    detail::Arena arena;
    kmip_error* err = nullptr;
    detail::check(kmip_vendor_validate(arena.c_str(yaml), &err), &err);
}

std::vector<std::string> vendor_products() {
    const std::size_t count = kmip_vendor_product_count();
    std::vector<std::string> out;
    out.reserve(count);
    for (std::size_t i = 0; i < count; ++i) {
        if (const char* name = kmip_vendor_product_at(i); name != nullptr) {
            out.emplace_back(name);
        }
    }
    return out;
}

namespace {

VendorEntry vendor_entry(const kmip_vendor_entry& e) {
    VendorEntry entry{};
    entry.value = e.value;
    entry.name = detail::get_text(e.name);
    entry.wire_name = detail::get_text(e.wire_name);
    if (e.item_type != 0) {
        entry.item_type = static_cast<ItemType>(e.item_type);
    }
    entry.enumeration = detail::get_text(e.enumeration);
    entry.tags = detail::get_u32_list<Tag>(e.tags);
    entry.since = detail::get_text(e.since);
    entry.introduced = e.introduced;
    entry.until = detail::get_text(e.until);
    return entry;
}

template <typename Count, typename At>
std::vector<VendorEntry> vendor_entries(std::string_view vendor, Count count, At at) {
    detail::Arena arena;
    const char* product = arena.c_str(vendor);
    std::vector<VendorEntry> out(count(product));
    for (std::size_t i = 0; i < out.size(); ++i) {
        out[i] = vendor_entry(*at(product, i));
    }
    return out;
}

} // namespace

std::vector<VendorEntry> vendor_tags(std::string_view vendor) {
    return vendor_entries(vendor, kmip_vendor_tag_count, kmip_vendor_tag_at);
}

std::vector<VendorEntry> vendor_values(std::string_view vendor) {
    return vendor_entries(
        vendor, kmip_vendor_value_count, kmip_vendor_value_at);
}

std::uint32_t vendor_tag(std::string_view vendor, std::string_view name) {
    detail::Arena arena;
    return kmip_vendor_tag(arena.c_str(vendor), arena.c_str(name));
}

std::uint32_t vendor_value(std::string_view vendor, Tag tag, std::string_view name) {
    detail::Arena arena;
    return kmip_vendor_value(arena.c_str(vendor), spec::to_raw(tag), arena.c_str(name));
}

std::string_view to_string(ErrorKind kind) noexcept {
    const char* name = kmip_status_name(static_cast<kmip_status>(kind));
    return name != nullptr ? name : "UNKNOWN";
}

std::string_view to_string(ErrorOrigin origin) noexcept {
    switch (origin) {
    case ErrorOrigin::Library: return "library";
    case ErrorOrigin::Server: return "server";
    }
    return "unknown";
}

std::string_view to_string(Encoding encoding) noexcept {
    switch (encoding) {
    case Encoding::Ttlv: return "TTLV";
    case Encoding::Json: return "JSON";
    case Encoding::Xml: return "XML";
    }
    return "unknown";
}

std::string_view to_string(Version version) noexcept {
    switch (version) {
    case Version::V2_0: return "2.0";
    case Version::V2_1: return "2.1";
    case Version::V3_0: return "3.0";
    }
    return "unknown";
}

} // namespace kmipkit
