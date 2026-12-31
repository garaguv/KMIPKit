#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <memory>
#include <optional>
#include <string>
#include <system_error>
#include <vector>

#include "kmipkit/attributes.hpp"
#include "kmipkit/item.hpp"
#include "kmipkit/options.hpp"
#include "kmipkit/secret.hpp"
#include "kmipkit/transport.hpp"
#include "kmipkit/types.hpp"
#include "detail/convert.hpp"

#include "kmipkit.h"

namespace kmipkit::detail {

/// Owns temporary C structs, arrays, strings, `kmip_item*`, and `kmip_attributes*`
/// for the duration of one C ABI call, wiping sensitive buffers on destruction.
class Arena {
public:
    Arena() = default;
    Arena(const Arena&) = delete;
    Arena& operator=(const Arena&) = delete;

    ~Arena() noexcept {
        for (auto& buf : raw_buffers_) {
            secure_erase(buf);
        }
        for (auto& s : strings_) {
            secure_erase(s);
        }
    }

    template <typename T>
    T* alloc() {
        auto& buf = raw_buffers_.emplace_back(sizeof(T), std::uint8_t{0});
        // Guarantee alignment by allocating aligned storage for structs if needed.
        // std::vector<uint8_t> uses operator new which returns max_align_t-aligned memory.
        return reinterpret_cast<T*>(buf.data());
    }

    template <typename T>
    T* alloc_array(std::size_t count) {
        if (count == 0) {
            return nullptr;
        }
        auto& buf = raw_buffers_.emplace_back(sizeof(T) * count, std::uint8_t{0});
        return reinterpret_cast<T*>(buf.data());
    }

    const char* c_str(std::string_view sv) {
        if (sv.find('\0') != std::string_view::npos) {
            throw_argument("a text has a NUL character (U+0000), which a C text cannot hold");
        }
        auto& s = strings_.emplace_back(sv.data(), sv.size());
        return s.c_str();
    }

    const char* text(const std::string& s) {
        if (s.empty()) {
            return "";
        }
        return c_str(s);
    }

    const char* optional_text(const std::optional<std::string>& s) {
        if (!s.has_value()) {
            return nullptr;
        }
        return c_str(*s);
    }

    const char* optional_secret_text(const std::optional<Secret>& s) {
        if (!s.has_value()) {
            return nullptr;
        }
        return c_str(std::string_view(
            reinterpret_cast<const char*>(s->data()), s->size()));
    }

    void fill_vendor(kmip_vendor& out, const Vendor& vendor) {
        out.size = sizeof(out);
        out.product = c_str(vendor.product);
        out.versioned = vendor.versioned;
        out.major = vendor.major;
        out.minor = vendor.minor;
        out.patch = vendor.patch;
    }

    kmip_text_list texts(const std::vector<std::string>& values) {
        kmip_text_list out{};
        if (values.empty()) {
            return out;
        }
        auto** arr = alloc_array<const char*>(values.size());
        for (std::size_t i = 0; i < values.size(); ++i) {
            arr[i] = c_str(values[i]);
        }
        out.items = arr;
        out.count = values.size();
        return out;
    }

    kmip_id id(const Id& value) {
        kmip_id out{};
        out.kind = static_cast<std::uint32_t>(value.kind);
        out.number = value.number;
        // An empty text, reference or name is an identifier, for the server to refuse.
        if (value != Id{}) {
            out.text = c_str(value.text);
        }
        return out;
    }

    /// `kmip_wait`, without its `stop`. A zero is what C takes as not given: `up_to` has
    /// `KMIP_NO_WAIT`, and the others have to be above it.
    kmip_wait* wait(std::optional<std::chrono::milliseconds> up_to, const WaitOptions& how);

    /// The identifier of a function that is not a request.
    const kmip_id* id_pointer(const Id& value) {
        kmip_id* out = alloc_array<kmip_id>(1);
        *out = id(value);
        return out;
    }

    kmip_id optional_id(const std::optional<Id>& value) {
        if (!value.has_value()) {
            return kmip_id{};
        }
        kmip_id out = id(*value);
        if (value->empty()) {
            out.text = ""; // Not null, which is "no identifier": the ID Placeholder.
        }
        return out;
    }

    kmip_id_list ids(const std::vector<Id>& values) {
        kmip_id_list out{};
        if (values.empty()) {
            return out;
        }
        auto* arr = alloc_array<kmip_id>(values.size());
        for (std::size_t i = 0; i < values.size(); ++i) {
            arr[i] = id(values[i]);
        }
        out.items = arr;
        out.count = values.size();
        return out;
    }

    /// A copy with an address, also of nothing: null says that there are no bytes at all.
    kmip_bytes present(std::span<const std::uint8_t> v) {
        auto* copy = alloc_array<std::uint8_t>(v.size() + 1u);
        std::copy(v.begin(), v.end(), copy);
        return kmip_bytes{copy, v.size()};
    }

    /// A field that is not optional: empty is not given.
    kmip_bytes bytes(const std::vector<std::uint8_t>& v) {
        return v.empty() ? kmip_bytes{} : present(v);
    }

    kmip_bytes optional_bytes(const std::optional<std::vector<std::uint8_t>>& v) {
        return v.has_value() ? present(*v) : kmip_bytes{};
    }

    kmip_bytes secret(const Secret& s) {
        return bytes(s.bytes());
    }

    kmip_bytes optional_secret(const std::optional<Secret>& s) {
        return s.has_value() ? present(s->span()) : kmip_bytes{};
    }

    kmip_bytes_list bytes_list(const std::vector<std::vector<std::uint8_t>>& list) {
        kmip_bytes_list out{};
        if (list.empty()) {
            return out;
        }
        auto* arr = alloc_array<kmip_bytes>(list.size());
        for (std::size_t i = 0; i < list.size(); ++i) {
            arr[i] = present(list[i]);
        }
        out.items = arr;
        out.count = list.size();
        return out;
    }

    kmip_bytes_list secrets(const std::vector<Secret>& list) {
        kmip_bytes_list out{};
        if (list.empty()) {
            return out;
        }
        auto* arr = alloc_array<kmip_bytes>(list.size());
        for (std::size_t i = 0; i < list.size(); ++i) {
            arr[i] = present(list[i].span());
        }
        out.items = arr;
        out.count = list.size();
        return out;
    }

    kmip_data optional_data(const std::optional<OperationData>& d) {
        kmip_data out{};
        if (!d.has_value()) {
            return out;
        }
        out.kind = static_cast<std::uint32_t>(d->kind);
        out.number = d->number;
        if (d->kind == DataKind::Bytes) {
            kmip_bytes b = present(d->bytes.span());
            out.data = b.data;
            out.len = b.len;
        }
        return out;
    }

    const bool* optional_bool(const std::optional<bool>& v) {
        if (!v.has_value()) {
            return nullptr;
        }
        auto* p = alloc<bool>();
        *p = *v;
        return p;
    }

    const std::int32_t* optional_i32(const std::optional<std::int32_t>& v) {
        if (!v.has_value()) {
            return nullptr;
        }
        auto* p = alloc<std::int32_t>();
        *p = *v;
        return p;
    }

    const std::int64_t* optional_i64(const std::optional<std::int64_t>& v) {
        if (!v.has_value()) {
            return nullptr;
        }
        auto* p = alloc<std::int64_t>();
        *p = *v;
        return p;
    }

    const std::uint32_t* optional_u32(const std::optional<std::uint32_t>& v) {
        if (!v.has_value()) {
            return nullptr;
        }
        auto* p = alloc<std::uint32_t>();
        *p = *v;
        return p;
    }

    template <typename Mask>
    const std::uint32_t* optional_mask(const std::optional<Mask>& v) {
        if (!v.has_value()) {
            return nullptr;
        }
        auto* p = alloc<std::uint32_t>();
        *p = static_cast<std::uint32_t>(*v);
        return p;
    }

    /// A list with an address, also of nothing: null is an absent one.
    template <typename T>
    kmip_u32_list optional_u32_list(const std::optional<std::vector<T>>& list) {
        if (!list.has_value()) {
            return kmip_u32_list{};
        }
        auto* arr = alloc_array<std::uint32_t>(list->size() + 1u);
        for (std::size_t i = 0; i < list->size(); ++i) {
            arr[i] = static_cast<std::uint32_t>((*list)[i]);
        }
        kmip_u32_list out{};
        out.items = arr;
        out.count = list->size();
        return out;
    }

    template <typename T>
    kmip_u32_list u32_list(const std::vector<T>& list) {
        kmip_u32_list out{};
        if (list.empty()) {
            return out;
        }
        auto* arr = alloc_array<std::uint32_t>(list.size());
        for (std::size_t i = 0; i < list.size(); ++i) {
            arr[i] = static_cast<std::uint32_t>(list[i]);
        }
        out.items = arr;
        out.count = list.size();
        return out;
    }

    const kmip_item* item(const Item& value);
    const kmip_item* optional_item(const std::optional<Item>& value);
    kmip_item_list items(const std::vector<Item>& values);
    kmip_item_list message_extensions(const std::vector<types::MessageExtension>& given);
    const kmip_attributes* attributes(const Attributes& value);
    const kmip_attributes* optional_attributes(const std::optional<Attributes>& value);
    const kmip_call* call_options(const CallOptions& call);
    const kmip_settings* settings(const Settings& s);
    const kmip_naming* naming(const Naming& n);
    const kmip_retry* retry(const std::optional<RetryPolicy>& r);
    const kmip_header_fields* header_fields(const std::optional<HeaderFields>& fields);
    /// The *Request Payload* of an operation of a vendor, with these fields.
    const kmip_item* vendor_payload(const std::vector<Item>& payload);
    /// `trace` and `hook` are where the callbacks live as long as the connection.
    kmip_options build_options(
        const ClientOptions& opts, const TraceCallback& trace, const RequestHook& hook);
    /// Fills every field of `c` but its `size`.
    void write(const QueryResponse& answer, kmip_query_response& c);
    void write(const DiscoverVersionsResponse& answer, kmip_discover_versions_response& c);
    void write(const SetEndpointRoleResponse& answer, kmip_set_endpoint_role_response& c);
    kmip_listener_options build_listener_options(const ListenerOptions& opts);

    const kmip_item* adopt(ItemPtr item) {
        return owned_items_.emplace_back(std::move(item)).get();
    }

private:
    std::deque<std::vector<std::uint8_t>> raw_buffers_;
    std::deque<std::string> strings_;
    struct FreeAttributes {
        void operator()(kmip_attributes* list) const noexcept { kmip_attributes_free(list); }
    };

    std::vector<ItemPtr> owned_items_;
    std::vector<std::unique_ptr<kmip_attributes, FreeAttributes>> owned_attributes_;
};

/// Where the bytes are, also of nothing: C takes null for bytes that were not given.
inline const std::uint8_t* address(std::span<const std::uint8_t> bytes) noexcept {
    static constexpr std::uint8_t kNothing = 0;
    return bytes.empty() ? &kNothing : bytes.data();
}

/// RAII guard calling `kmip_response_free` on a C response struct.
class ResponseGuard {
public:
    explicit ResponseGuard(void* response) noexcept : response_(response) {}
    ResponseGuard(const ResponseGuard&) = delete;
    ResponseGuard& operator=(const ResponseGuard&) = delete;
    ~ResponseGuard() noexcept {
        if (response_ != nullptr) {
            kmip_response_free(response_);
        }
    }

private:
    void* response_{nullptr};
};

/// How long a call waits for a connection, for C: there 0 is not given, not to wait is
/// `KMIP_NO_WAIT`, and any other negative is no limit.
std::int64_t pool_wait(const std::optional<std::chrono::milliseconds>& given);

/// What a transport of the program says of itself, in `out`, its C structure.
template <typename CTransport, typename Carrier>
void say_carried(CTransport& out, const Carrier& transport) {
    if (const Encoding encoding = transport.encoding(); encoding != Encoding::Ttlv) {
        out.encoding = static_cast<std::uint32_t>(encoding);
    }
}

/// Tells C what a transport of the program says that TLS agreed on. It runs in a function C calls.
template <typename Carrier>
void say_tls(const Carrier& transport, kmip_tls_details* details) noexcept {
    try {
        if (const std::optional<TlsDetails> tls = transport.tls_details()) {
            Arena arena;
            kmip_tls_details_set(details, arena.text(tls->version),
                arena.optional_text(tls->cipher_suite), arena.optional_text(tls->group));
        }
    } catch (...) {
        // Not said.
    }
}

/// The kind of failure that what a transport threw says.
[[nodiscard]] inline ErrorKind kind_of(const std::exception& failure) {
    if (const auto* error = dynamic_cast<const Error*>(&failure)) {
        return error->kind();
    }
    const auto* system = dynamic_cast<const std::system_error*>(&failure);
    return system != nullptr && system->code() == std::errc::timed_out ? ErrorKind::Timeout
                                                                       : ErrorKind::Connection;
}

/// Why nothing was sent, if that is what `failure` of a transport says; or null.
[[nodiscard]] inline const char* not_sent(const std::exception& failure) {
    const auto* error = dynamic_cast<const Error*>(&failure);
    if (error == nullptr || error->kind() != ErrorKind::Configuration) {
        return nullptr;
    }
    static constexpr std::string_view kPrefix = "KMIPKit: ";
    const std::string& why = error->message();
    return why.c_str() + (why.starts_with(kPrefix) ? kPrefix.size() : 0);
}

} // namespace kmipkit::detail
