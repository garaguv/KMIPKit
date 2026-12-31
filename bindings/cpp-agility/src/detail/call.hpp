#pragma once

#include <exception>
#include <functional>
#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "kmipkit/agility/connection.hpp"
#include "kmipkit/agility/error.hpp"
#include "kmipkit/agility/policy.hpp"

#include "kmipkit_agility.h"

namespace kmipkit::agility::detail {

/// Throws the error of `status`, which frees `error`; `cause` is what a request threw, if it is
/// for that.
[[noreturn]] void throw_error(
    kmip_status status, kmip_agility_error* error, std::exception_ptr cause = {});

/// A copy of what is left in a server.
Left left_of(const kmip_left& left);

/// An error of this package's own.
[[noreturn]] void fail(Status status, const std::string& message);

/// Refuses a library whose ABI, `found`, is not that of the header this was compiled with.
void check_abi(std::uint32_t found);

/// Calls `call` with where the error goes, and throws it if there is one. Whatever the library
/// makes is made through here, so it checks the ABI of the library first.
template <typename Call>
void call_c(Call&& call) {
    check_abi(kmip_agility_abi_version());
    kmip_agility_error* error = nullptr;
    const kmip_status status = call(&error);
    if (status != KMIP_STATUS_OK) {
        throw_error(status, error);
    }
}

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

/// A structure the library fills, whose contents `Free` frees.
template <typename T, auto Free>
struct Filled {
    explicit Filled(const T& empty) noexcept : value(empty) {}
    Filled(const Filled&) = delete;
    Filled& operator=(const Filled&) = delete;
    ~Filled() noexcept { Free(&value); }

    T value;
};

/// `value` for C, which would cut it short at a zero byte: refused.
std::string c_text(std::string_view value);

/// Milliseconds for C; a negative time is refused.
std::uint64_t c_millis(std::chrono::milliseconds value, const char* what);

/// The same of one that may have no limit: any negative one is that.
inline std::int64_t c_limit(std::chrono::milliseconds value) noexcept {
    return value.count() < 0 ? -1 : value.count();
}

/// How an inventory, or the certificates of a server, are read.
inline kmip_agility_inventory_options c_listing(
    std::uint32_t page_size, std::chrono::milliseconds time_limit) noexcept {
    kmip_agility_inventory_options options = KMIP_AGILITY_INVENTORY_OPTIONS_INIT;
    options.page_size = page_size;
    options.time_limit_ms = c_limit(time_limit);
    return options;
}

/// The pointer of an optional text; null for none.
inline const char* c_str(const std::optional<std::string>& text) noexcept {
    return text ? text->c_str() : nullptr;
}

/// An optional text for C.
template <typename Text>
std::optional<std::string> c_text(const std::optional<Text>& value) {
    return value ? std::optional(c_text(std::string_view(*value))) : std::nullopt;
}

/// A text of the library's; "" for null.
inline std::string text(const char* value) { return value != nullptr ? value : ""; }

inline std::optional<std::string> optional_text(const char* value) {
    return value != nullptr ? std::optional<std::string>(value) : std::nullopt;
}

/// A text of the library's, then freed.
std::string owned_text(char* value);

/// The texts of a list of the library's, then freed.
std::vector<std::string> owned_texts(kmip_agility_strings* strings);

std::vector<kmip_agility_trusted_key*> c_keys(const std::vector<TrustedKey>& keys);

/// A `kmip_agility_connection`, with the texts it points to.
class CConnection {
public:
    explicit CConnection(const Connection& connection);
    CConnection(const CConnection&) = delete;
    CConnection& operator=(const CConnection&) = delete;

    const kmip_agility_connection* get() const noexcept { return &value_; }

private:
    std::string host_, certificate_, key_;
    std::optional<std::string> ca_, product_, version_;
    kmip_agility_connection value_ = KMIP_AGILITY_CONNECTION_INIT;
};

/// Whether only a client of the core can do what its options say: it calls a trace or a request hook.
bool needs_a_client(const Connection& connection);

/// The client that a store uses for `connection`, a new one if it is made of its options; none if the
/// library opens the connection itself.
std::optional<Client> client_of(const Connection& connection);

/// Calls `use` with the `kmip_agility_connection` of `connection`, which lives until it returns.
void with_connection(
    const Connection& connection,
    const std::function<void(const kmip_agility_connection*)>& use);

} // namespace kmipkit::agility::detail
