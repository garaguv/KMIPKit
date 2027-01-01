#pragma once

#include <array>
#include <cstdint>
#include <exception>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "kmipkit/attributes.hpp"
#include "kmipkit/client.hpp"
#include "kmipkit/enums.hpp"
#include "kmipkit/errors.hpp"
#include "kmipkit/item.hpp"
#include "kmipkit/logs.hpp"
#include "kmipkit/profile.hpp"
#include "kmipkit/secret.hpp"
#include "kmipkit/types.hpp"

#include "kmipkit.h"

namespace kmipkit::detail {

struct CNameMapping {
    const char* c_name;
    const char* cpp_name;
};

/// Generated table mapping C ABI identifiers to C++ names, sorted: the longest first, and those of
/// one length by name.
std::span<const CNameMapping> generated_c_names() noexcept;

/// The longest text that is translated: no text of the library's own is as long, and a longer one
/// quotes somebody else's.
inline constexpr std::size_t kLongestTranslated = 4096;

/// Translates C ABI identifiers inside error hints/messages to C++ names. A text of more than
/// `kLongestTranslated` bytes stays as it is.
std::string translate_c_names(std::string_view text);

/// Converts a C status + error into a typed C++ exception and throws it.
/// Always frees `err` (if non-null).
[[noreturn]] void throw_error(kmip_status status, kmip_error* err);

/// Takes where the error is, not the error: an argument may be read before the call that sets it.
inline void check(kmip_status status, kmip_error* const* error) {
    if (status != KMIP_STATUS_OK) {
        throw_error(status, *error);
    }
}

/// Throws the `LibraryError` of a library whose ABI is `found`, if it is not that of this binding.
void check_abi(std::uint32_t found);

/// Builds an `std::exception_ptr` for a C status + borrowed `kmip_error*` (does NOT free `err`).
std::exception_ptr make_error_ptr(kmip_status status, const kmip_error* err);

/// Throws `InvalidArgumentError`: the binding was given something it cannot use.
[[noreturn]] void throw_argument(const std::string& message);

/// Builds an error of the binding itself, of the class of its kind.
std::exception_ptr binding_error(ErrorKind kind, const std::string& message, std::string hint = {});

/// The `CancelledError` of a request whose `std::stop_token` was stopped before it was sent.
std::exception_ptr cancelled_error();

// ---- C -> C++ value conversions ----

inline Id get_id(kmip_id c) {
    if (c.kind == KMIP_ID_TEXT && c.text != nullptr) {
        return Id::of(c.text);
    }
    Id out{};
    out.kind = static_cast<IdKind>(c.kind);
    out.number = c.number;
    if (c.text != nullptr) {
        out.text = c.text;
    }
    return out;
}

inline std::optional<Id> get_optional_id(kmip_id c) {
    if (c.kind == KMIP_ID_TEXT && c.text == nullptr) {
        return std::nullopt;
    }
    return get_id(c);
}

inline std::vector<Id> get_ids(kmip_id_list list) {
    std::vector<Id> out;
    if (list.items == nullptr || list.count == 0) {
        return out;
    }
    out.reserve(list.count);
    for (std::size_t i = 0; i < list.count; ++i) {
        out.push_back(get_id(list.items[i]));
    }
    return out;
}

inline std::vector<std::uint8_t> get_bytes(kmip_bytes b) {
    if (b.data == nullptr || b.len == 0) {
        return {};
    }
    return std::vector<std::uint8_t>(b.data, b.data + b.len);
}

inline std::optional<std::vector<std::uint8_t>> get_optional_bytes(kmip_bytes b) {
    if (b.data == nullptr) {
        return std::nullopt;
    }
    return std::vector<std::uint8_t>(b.data, b.data + b.len);
}

inline std::vector<std::vector<std::uint8_t>> get_bytes_list(kmip_bytes_list list) {
    std::vector<std::vector<std::uint8_t>> out;
    if (list.items == nullptr || list.count == 0) {
        return out;
    }
    out.reserve(list.count);
    for (std::size_t i = 0; i < list.count; ++i) {
        out.push_back(get_bytes(list.items[i]));
    }
    return out;
}

inline Secret get_secret(kmip_bytes b) {
    if (b.data == nullptr || b.len == 0) {
        return {};
    }
    return Secret(std::span<const std::uint8_t>(b.data, b.len));
}

inline std::optional<Secret> get_optional_secret(kmip_bytes b) {
    if (b.data == nullptr) {
        return std::nullopt;
    }
    return Secret(std::span<const std::uint8_t>(b.data, b.len));
}

inline std::vector<Secret> get_secrets(kmip_bytes_list list) {
    std::vector<Secret> out;
    if (list.items == nullptr || list.count == 0) {
        return out;
    }
    out.reserve(list.count);
    for (std::size_t i = 0; i < list.count; ++i) {
        out.push_back(get_secret(list.items[i]));
    }
    return out;
}

inline std::string get_text(const char* s) {
    return s != nullptr ? std::string(s) : std::string{};
}

inline std::optional<std::string> get_optional_text(const char* s) {
    if (s == nullptr) {
        return std::nullopt;
    }
    return std::string(s);
}

inline std::vector<std::string> get_texts(kmip_text_list list) {
    std::vector<std::string> out;
    if (list.items == nullptr || list.count == 0) {
        return out;
    }
    out.reserve(list.count);
    for (std::size_t i = 0; i < list.count; ++i) {
        out.push_back(get_text(list.items[i]));
    }
    return out;
}

inline std::optional<bool> get_optional_bool(const bool* p) {
    return p != nullptr ? std::optional<bool>(*p) : std::nullopt;
}

inline std::optional<std::int32_t> get_optional_i32(const std::int32_t* p) {
    return p != nullptr ? std::optional<std::int32_t>(*p) : std::nullopt;
}

inline std::optional<std::int64_t> get_optional_i64(const std::int64_t* p) {
    return p != nullptr ? std::optional<std::int64_t>(*p) : std::nullopt;
}

inline std::optional<std::uint32_t> get_optional_u32(const std::uint32_t* p) {
    return p != nullptr ? std::optional<std::uint32_t>(*p) : std::nullopt;
}

template <typename Enum>
inline std::optional<Enum> get_optional_enum(std::uint32_t value) {
    if (value == 0u) {
        return std::nullopt;
    }
    return static_cast<Enum>(value);
}

template <typename Mask>
inline std::optional<Mask> get_optional_mask(const std::uint32_t* p) {
    return p != nullptr ? std::optional<Mask>(static_cast<Mask>(*p)) : std::nullopt;
}

template <typename T>
inline std::vector<T> get_u32_list(kmip_u32_list list) {
    std::vector<T> out;
    if (list.items == nullptr || list.count == 0) {
        return out;
    }
    out.reserve(list.count);
    for (std::size_t i = 0; i < list.count; ++i) {
        out.push_back(static_cast<T>(list.items[i]));
    }
    return out;
}

template <typename T>
inline std::optional<std::vector<T>> get_optional_u32_list(kmip_u32_list list) {
    return list.items != nullptr ? std::optional(get_u32_list<T>(list)) : std::nullopt;
}

inline std::optional<OperationData> get_optional_data(kmip_data d) {
    if (d.kind == KMIP_DATA_BYTES && d.data == nullptr) {
        return std::nullopt;
    }
    OperationData out{};
    out.kind = static_cast<DataKind>(d.kind);
    out.number = d.number;
    if (d.kind == KMIP_DATA_BYTES && d.data != nullptr && d.len > 0) {
        out.bytes = Secret(std::span<const std::uint8_t>(d.data, d.len));
    }
    return out;
}

Item get_item(const kmip_item* item);
std::optional<Item> get_optional_item(const kmip_item* item);
std::vector<Item> get_items(kmip_item_list list);
Attributes get_attributes(const kmip_attributes* attrs);
std::optional<Attributes> get_optional_attributes(const kmip_attributes* attrs);
ResponseInfo get_response_info(
    kmip_bytes raw_ttlv,
    kmip_bytes raw_json,
    kmip_bytes raw_xml,
    kmip_item_list extensions,
    kmip_item_list unread_attributes,
    kmip_item_list message_extensions);

template <auto Free>
struct Freer {
    template <typename T>
    void operator()(T* pointer) const noexcept {
        Free(pointer);
    }
};

/// What the library gives to be freed with `Free`.
template <typename T, auto Free>
using Owned = std::unique_ptr<T, Freer<Free>>;
using ItemPtr = Owned<kmip_item, kmip_item_free>;

/// Bytes the library gives, which it erases when they are freed.
struct Buffer {
    Buffer() noexcept { value.size = sizeof(value); }
    Buffer(const Buffer&) = delete;
    Buffer& operator=(const Buffer&) = delete;
    ~Buffer() noexcept { kmip_buffer_free(&value); }

    [[nodiscard]] std::vector<std::uint8_t> copy() const {
        return get_bytes(kmip_bytes{value.data, value.len});
    }

    kmip_buffer value{};
};

/// A text of the library's, then freed; "" for null.
inline std::string take_text(char* text) {
    const Owned<char, kmip_string_free> owned(text);
    return get_text(text);
}

/// The version, cipher suite and group the library gave as texts, which are freed; nothing
/// without a version.
inline std::optional<TlsDetails> tls_details(const std::array<char*, 3>& texts) {
    const Owned<char, kmip_string_free> version(texts[0]);
    const Owned<char, kmip_string_free> suite(texts[1]);
    const Owned<char, kmip_string_free> group(texts[2]);
    const auto text_of = [](const char* text) {
        return text != nullptr ? std::optional<std::string>(text) : std::nullopt;
    };
    if (texts[0] == nullptr) {
        return std::nullopt;
    }
    return TlsDetails{texts[0], text_of(texts[1]), text_of(texts[2])};
}

/// `item` for the library, never null. Throws `InvalidArgumentError` if it, or one inside it,
/// cannot be made.
ItemPtr to_c_item(const Item& item);
/// The item the library made, which is freed. Throws `InvalidArgumentError`, naming it with
/// `what`, if it is null: it could not be made.
Item owned_item(kmip_item* made, const char* what);
Settings get_settings(const kmip_settings& c);
TraceEvent event_from_c(const kmip_event& ev);
Profile profile_from_c(const kmip_profile* p);
DetectedProfile detected_from_c(const kmip_detected* d);
PostQuantumReadiness readiness_from_c(const kmip_readiness* readiness);

/// Fails if one of the two functions of `what` is empty: the answer would have nowhere to go.
inline void require_both(
    const char* what,
    const std::function<void(std::exception_ptr)>& on_err,
    bool has_on_ok) {
    if (!has_on_ok || !on_err) {
        throw InvalidArgumentError(std::string(what) + " needs on_ok and on_err");
    }
}

/// What gives `on_ok` what `parse` makes of a response, or `on_err` why it cannot be read.
template <typename Response, typename Parse>
std::function<void(const void*)> parsed(
    Parse parse,
    std::function<void(Response)> on_ok,
    std::function<void(std::exception_ptr)> on_err) {
    return [parse = std::move(parse), on_ok = std::move(on_ok), on_err = std::move(on_err)](
               const void* raw) {
        std::optional<Response> response;
        try {
            response.emplace(parse(raw));
        } catch (...) {
            on_err(std::current_exception());
            return;
        }
        on_ok(std::move(*response));
    };
}

/// A field whose 0 says something. Throws `InvalidArgumentError`, naming it, if it is not given.
template <typename T>
T said(const std::optional<T>& value, const char* field) {
    if (!value.has_value()) {
        throw InvalidArgumentError(std::string(field) + ": is required");
    }
    return *value;
}

} // namespace kmipkit::detail
