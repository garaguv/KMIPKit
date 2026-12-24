#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "kmipkit/enums.hpp"
#include "kmipkit/generated/constants.hpp"

namespace kmipkit {

/// Version of the KMIPKit C++ binding.
inline constexpr std::string_view kBindingVersion = "1.3.0";

/// Expected C ABI version of `kmipkit_c` that this binding was built against.
inline constexpr std::uint32_t kExpectedAbiVersion = 1u;

/// Returns the version of the loaded `kmipkit_c` library (`"1.3.0"`), for information: whether
/// this binding can use it is `check_abi()`.
std::string library_version();

/// Returns the OpenSSL the loaded `kmipkit_c` runs with, as OpenSSL names itself
/// (`"OpenSSL 3.5.4 30 Sep 2025"`): the system's or the one built into the library, read at
/// run time. Throws `LibraryError` with a library older than kmipkit_c 1.1.0, or one linked
/// statically, where the function cannot be looked up.
std::string openssl_version();

/// Returns the ABI version reported by the loaded `kmipkit_c` library.
std::uint32_t abi_version() noexcept;

/// Verifies that the loaded `kmipkit_c` library matches `kExpectedAbiVersion`.
/// Throws `LibraryError` if the ABI version differs.
void check_abi();

/// Returns whether this binding was compiled with the asynchronous pool (without `KMIP_NO_ASYNC`).
bool has_async() noexcept;

/// Returns whether this binding was compiled with the probe (without `KMIP_NO_PROBE`).
bool has_probe() noexcept;

/// Returns the specification name of a KMIP tag, or empty string if unknown.
std::string tag_name(Tag tag);

/// Returns whether a KMIP tag exists in the given KMIP protocol version.
bool tag_in_version(Tag tag, Version version) noexcept;

/// Returns the specification name of a value in the enumeration associated with `tag`,
/// or empty string if unknown.
std::string value_name(Tag tag, std::uint32_t value);

/// Returns the bits of a mask by the names of the specification (`"Encrypt | Decrypt"`); a bit it
/// does not define is written as its number. Empty if `tag` does not hold a mask.
std::string mask_describe(Tag tag, std::uint32_t bits);

/// Returns the tag of the attribute a link of `type` is in `version`: `Tag::Link` in KMIP 2.x, one
/// for each type in 3.0 (`Tag::ReplacementObjectLink`...). Empty if 3.0 has none for it.
std::optional<Tag> link_tag(spec::LinkType type, Version version);

/// Returns the display name of a KMIP protocol version (e.g. `"2.1"`).
std::string version_name(Version version);

/// Returns the display name of a vendor product by its table key (e.g. `"cosmian"`).
std::string vendor_product(std::string_view vendor);

/// Returns all built-in vendor table keys known to the library.
std::vector<std::string> vendor_products();

/// Looks up a vendor-specific tag by product key and tag name; returns 0 if unknown.
std::uint32_t vendor_tag(std::string_view vendor, std::string_view name);

/// Looks up a vendor-specific enumeration value by product key, tag and value name;
/// returns 0 if unknown.
std::uint32_t vendor_value(std::string_view vendor, Tag tag, std::string_view name);

} // namespace kmipkit
