#pragma once

/// The functions of the C library that came after 1.0.0, for the parts of the binding that need
/// them. Included last: windows.h defines macros.

#include <string>

#include "kmipkit.h"
#include "kmipkit/errors.hpp"
#include "detail/convert.hpp"

#ifdef _WIN32
#include <windows.h>
#else
#include <dlfcn.h>
#endif

namespace kmipkit::detail {

/// A function of the C library, looked up, not linked: a kmipkit_c older than 1.1.0 lacks them
/// all and one older than 1.3.0 some, and the binding still builds and runs with that library
/// (as `openssl_version` does).
template <typename Function>
Function look_up(const char* name) {
#ifdef _WIN32
    HMODULE library = GetModuleHandleA("kmipkit_c.dll");
    auto function = library != nullptr
        ? reinterpret_cast<Function>(GetProcAddress(library, name))
        : nullptr;
#else
    auto function = reinterpret_cast<Function>(dlsym(RTLD_DEFAULT, name));
#endif
    if (function == nullptr) {
        throw LibraryError(ErrorKind::Internal,
            std::string("the kmipkit_c library has no ") + name,
            "it is older than the release that added it (envelope encryption came with kmipkit_c 1.1.0, "
            "rewrap_files with 1.2.0, reuse_data_key_bytes, clear_data_keys, BlindIndex, JwsKey, KmipKey and Byok with 1.3.0), or "
            "linked statically: use a newer shared library");
    }
    return function;
}

/// The function `name` of the C library, or a `LibraryError` that says it is an older one.
#define KMIPKIT_C(name) ::kmipkit::detail::look_up<decltype(&::name)>(#name)

/// Takes where the error is, not the error: an argument may be read before the call that sets it.
inline void check(kmip_status status, kmip_error* const* error) {
    if (status != KMIP_STATUS_OK) {
        throw_error(status, *error);
    }
}

} // namespace kmipkit::detail
