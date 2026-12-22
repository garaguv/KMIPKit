#pragma once

#include "kmipkit/errors.hpp"

#include <string>

#include "kmipkit.h"

#ifdef _WIN32
#include <windows.h>
#else
#include <dlfcn.h>
#endif

namespace kmipkit::detail {

/// A function of the C library, looked up, not linked: a kmipkit_c older than the release that
/// added it lacks it, and the binding still builds and runs with that library (as
/// `openssl_version` does).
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
            std::string("the kmipkit_c library has no ") + name + ", which this call needs",
            "it is older than this binding, or linked statically: use a newer shared library");
    }
    return function;
}

} // namespace kmipkit::detail

#define KMIPKIT_C(name) ::kmipkit::detail::look_up<decltype(&::name)>(#name)
