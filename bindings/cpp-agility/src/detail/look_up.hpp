#pragma once

#include <cstdint>

#include "detail/call.hpp"
#include "kmipkit_agility.h"

#ifdef _WIN32
#include <windows.h>
#else
#include <dlfcn.h>
#endif

#ifdef __ELF__
// Linked if the library has it, the static one too; null if it does not.
#pragma weak kmip_agility_inventory_export
#pragma weak kmip_agility_step_identifier_kind
#pragma weak kmip_agility_connecting_use
#pragma weak kmip_agility_connecting_fail
#endif

namespace kmipkit::agility::detail {

/// A function of the kmipkit_agility_c the program runs with, by name; null if it is not there, or
/// if the library is linked statically.
inline void* find(const char* name) noexcept {
#ifdef _WIN32
    HMODULE library = GetModuleHandleA("kmipkit_agility_c.dll");
    return library != nullptr ? reinterpret_cast<void*>(GetProcAddress(library, name)) : nullptr;
#else
    // In the file it was loaded from: what a plugin brings is not in RTLD_DEFAULT.
    Dl_info info{};
    void* library = dladdr(reinterpret_cast<void*>(&::kmip_agility_abi_version), &info) != 0
        ? dlopen(info.dli_fname, RTLD_LAZY | RTLD_NOLOAD)
        : nullptr;
    void* function = dlsym(library != nullptr ? library : RTLD_DEFAULT, name);
    if (library != nullptr) {
        dlclose(library);  // It stays: this program is linked to it.
    }
    return function;
#endif
}

using InventoryExport = decltype(&::kmip_agility_inventory_export);

/// `kmip_agility_inventory_export`, not linked as the others are, so that the binding still loads a
/// library older than 1.1.0, which lacks it: null then.
inline InventoryExport inventory_export() noexcept {
#ifdef __ELF__
    if (InventoryExport linked = &::kmip_agility_inventory_export) {
        return linked;
    }
#endif
    return reinterpret_cast<InventoryExport>(find("kmip_agility_inventory_export"));
}

/// Whether the identifier of a step is a reference: in the same way, no if the library is older than
/// 1.3.0, which does not say it.
inline bool is_reference(const kmip_agility_step& step) noexcept {
    using Kind = decltype(&::kmip_agility_step_identifier_kind);
#ifdef __ELF__
    static const Kind kind = &::kmip_agility_step_identifier_kind;
#else
    static const Kind kind = reinterpret_cast<Kind>(find("kmip_agility_step_identifier_kind"));
#endif
    return kind != nullptr && kind(&step) == KMIP_ID_REFERENCE;
}

/// Whether the library is older than 1.1.0. One linked statically, which cannot be looked into, is
/// that of the header.
inline bool older_than_1_2() noexcept {
    return find("kmip_agility_abi_version") != nullptr && inventory_export() == nullptr;
}

/// Whether the library is older than 1.3.0, in the same way.
inline bool older_than_1_3() noexcept {
    return find("kmip_agility_abi_version") != nullptr &&
        find("kmip_agility_status_has_trouble") == nullptr;
}

/// What answers the library that asks for a connection, in the same way: null if it is older than
/// 1.5.0, which does not ask.
struct Connecting {
#ifdef __ELF__
    decltype(&::kmip_agility_connecting_use) use = &::kmip_agility_connecting_use;
    decltype(&::kmip_agility_connecting_fail) fail = &::kmip_agility_connecting_fail;
#else
    decltype(&::kmip_agility_connecting_use) use =
        reinterpret_cast<decltype(use)>(find("kmip_agility_connecting_use"));
    decltype(&::kmip_agility_connecting_fail) fail =
        reinterpret_cast<decltype(fail)>(find("kmip_agility_connecting_fail"));
#endif
};

inline const Connecting& connecting_functions() noexcept {
    static const Connecting functions;
    return functions;
}

/// The kind of an identifier for the library, which one older than 1.3.0 does not look at.
inline std::uint32_t c_kind(bool reference) {
    if (reference && older_than_1_3()) {
        fail(Status::Configuration,
            "the kmipkit_agility_c library is older than a reference as a key, and would take it for "
            "an identifier: use 1.3.0 or later");
    }
    return reference ? KMIP_ID_REFERENCE : KMIP_ID_TEXT;
}

}  // namespace kmipkit::agility::detail
