#pragma once

/// The functions of the C library that came after 1.0.0, for the parts of the binding that need
/// them. Included last: windows.h defines macros.

#include <string>

#include "kmipkit.h"
#include "kmipkit/errors.hpp"
#include "detail/convert.hpp"

#ifdef _WIN32
#include <windows.h>
// A field of the PKCS#11 operation, in kmipkit_operations.h.
#undef interface
#else
#include <dlfcn.h>
#endif

namespace kmipkit::detail {

/// A function of the kmipkit_c the program runs with, by name; null if it is not there, or if the
/// library is linked statically.
inline void* find(const char* name) noexcept {
#ifdef _WIN32
    HMODULE library = GetModuleHandleA("kmipkit_c.dll");
    return library != nullptr ? reinterpret_cast<void*>(GetProcAddress(library, name)) : nullptr;
#else
    // In the file it was loaded from: what a plugin brings is not in RTLD_DEFAULT.
    Dl_info info{};
    void* library = dladdr(reinterpret_cast<void*>(&::kmip_abi_version), &info) != 0
        ? dlopen(info.dli_fname, RTLD_LAZY | RTLD_NOLOAD)
        : nullptr;
    void* function = dlsym(library != nullptr ? library : RTLD_DEFAULT, name);
    if (library != nullptr) {
        dlclose(library); // It stays: this program is linked to it.
    }
    return function;
#endif
}

/// Whether the library is older than 1.2.0. One linked statically, which cannot be looked into, is
/// that of the header.
inline bool older_than_1_2() noexcept {
    return find("kmip_abi_version") != nullptr && find("kmip_connection_close") == nullptr;
}

/// The same of 1.4.0.
inline bool older_than_1_4() noexcept {
    return find("kmip_abi_version") != nullptr && find("kmip_error_get_values") == nullptr;
}

/// Fails if the library is older than 1.5.0, which `would` do something else without a word.
inline void needs_1_5(const char* would) {
    if (find("kmip_abi_version") != nullptr && find("kmip_connection_receive") == nullptr) {
        throw LibraryError(ErrorKind::Internal,
            std::string("the kmipkit_c library is older than 1.5.0 and would ") + would +
                ": use kmipkit_c 1.5.0 or later");
    }
}

/// A function of the C library, looked up, not linked: a kmipkit_c older than the release that
/// added it lacks it, and the binding still builds and runs with that library (as
/// `openssl_version` does).
template <typename Function>
Function look_up(const char* name) {
    auto function = reinterpret_cast<Function>(find(name));
    if (function == nullptr) {
        throw LibraryError(ErrorKind::Internal,
            std::string("the kmipkit_c library has no ") + name + ", which this call needs",
            "it is older than this binding, or linked statically: use a newer shared library");
    }
    return function;
}

/// Takes where the error is, not the error: an argument may be read before the call that sets it.
inline void check(kmip_status status, kmip_error* const* error) {
    if (status != KMIP_STATUS_OK) {
        throw_error(status, *error);
    }
}

} // namespace kmipkit::detail

/// The function `name` of the C library, or a `LibraryError` that says it is an older one.
#define KMIPKIT_C(name) ::kmipkit::detail::look_up<decltype(&::name)>(#name)
