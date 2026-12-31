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
inline constexpr std::string_view kBindingVersion = "1.6.1";

/// Expected C ABI version of `kmipkit_c` that this binding was built against.
inline constexpr std::uint32_t kExpectedAbiVersion = 3u;

/// Returns the version of the loaded `kmipkit_c` library (`"1.6.1"`), for information: whether
/// this binding can use it is `check_abi()`.
std::string library_version();

/// Returns the OpenSSL the loaded `kmipkit_c` runs with, as OpenSSL names itself
/// (`"OpenSSL 3.5.4 30 Sep 2025"`): the system's or the one built into the library, read at
/// run time.
std::string openssl_version();

/// Whether OpenSSL's FIPS module is in use by `kmipkit_c`, and which (`fips_state`): facts that
/// OpenSSL gives. It does not say that the program complies with FIPS 140, which no program can
/// know of itself: a certificate is of one version of a module, on the platforms it was tested on
/// (docs/fips.md).
struct FipsState {
    /// Whether what the library asks of OpenSSL goes to the FIPS module: both `fips_by_default`
    /// and `provider_loaded`.
    bool in_use{false};
    /// The OpenSSL that this is about (`openssl_version`). Its version is not that of the module.
    std::string openssl_version{};
    /// Whether the default properties of OpenSSL ask for `fips=yes`.
    bool fips_by_default{false};
    /// Whether a provider with the name `fips` is loaded and active.
    bool provider_loaded{false};
    /// The name that provider gives itself (`"OpenSSL FIPS Provider"`). None if it is not loaded,
    /// or does not say.
    std::optional<std::string> provider_name{};
    /// The version that provider gives itself (`"3.5.9"`), the one to look for in a certificate.
    /// None if it is not loaded, or does not say.
    std::optional<std::string> provider_version{};
};

/// Whether OpenSSL's FIPS module is in use by the loaded `kmipkit_c`, and which: to write it in a
/// log when a program starts, to refuse to start without it, or to show it to an auditor. It is
/// about the OpenSSL of the library, which may be another than the program's, and it is read each
/// time. From 1.5.0 on.
FipsState fips_state();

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

/// The name of a KMIP tag in JSON and XML (`"UniqueIdentifier"`), or empty string if unknown. From 1.6.0 on.
std::string tag_wire_name(Tag tag);

/// All the tags of KMIP 2.0, 2.1 and 3.0, in the order of their numbers; `tag_in_version` says which
/// versions have each. From 1.6.0 on.
std::vector<Tag> all_tags();

/// Returns whether a KMIP tag exists in the given KMIP protocol version.
bool tag_in_version(Tag tag, Version version) noexcept;

/// Returns the specification name of a value in the enumeration associated with `tag`,
/// or empty string if unknown.
std::string value_name(Tag tag, std::uint32_t value);

/// The name in JSON and XML of a value of the enumeration `tag` holds (`"SymmetricKey"`), or of one bit
/// of the mask it holds; empty string if unknown. Those of a *PKCS#11 Function* and a *PKCS#11 Return
/// Code* are read in a message, and the library writes their number. From 1.6.0 on.
std::string value_wire_name(Tag tag, std::uint32_t value);

/// All the values of the enumeration `tag` holds, or all the bits of the mask it holds, in KMIP 2.0, 2.1
/// and 3.0 together, in the order of their numbers (`value_in_version` says which versions have each);
/// none if it holds neither. From 1.6.0 on.
std::vector<std::uint32_t> values_of(Tag tag);

/// The tag with a name, as a program reads it from a configuration: the one of the specification
/// (`"Unique Identifier"`) or the one of JSON and XML (`"UniqueIdentifier"`), written as they are.
/// Empty if the standard has none called so; for those of a vendor, `vendor_tag`. From 1.6.0 on.
std::optional<Tag> tag_from_name(std::string_view name);

/// The value of the enumeration `tag` holds, or the bit of the mask it holds, with a name: the one of
/// the specification (`"SHA-256"`, for `Tag::HashingAlgorithm`) or the one of JSON and XML
/// (`"SHA_256"`), written as they are. Empty if the tag holds neither or the standard has no value
/// called so; for those of a vendor, `vendor_value`. From 1.6.0 on.
std::optional<std::uint32_t> value_from_name(Tag tag, std::string_view name);

/// Returns whether that value of the enumeration `tag` holds, or that bit of the mask it holds,
/// exists in the given KMIP protocol version. False for a value that the standard does not define,
/// which says nothing of one of a vendor. From 1.6.0 on.
bool value_in_version(Tag tag, std::uint32_t value, Version version) noexcept;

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

/// Loads what a vendor's product adds to KMIP from the file at `path`, a `vendor.yaml`
/// (vendors/README.md in the repository), for the rest of the program: for a product the library
/// does not have. Gives the name of the product, which from then on goes wherever the library takes
/// one (`Vendor`, `Naming::vendors`, `vendor_tag`).
///
/// The same table loaded again is the one loaded first. The file is refused (an error of kind
/// `InvalidArgument`, whose message says all that is wrong, each with its line and key) if it is
/// not in the format, if it uses a number or a name KMIP does not leave to vendors, if it says
/// something else than the table the library has of that product, or once the program has loaded
/// 256. Its `attributes` are checked and not kept: a vendor attribute is asked for with its two
/// texts. Safe from any thread. From 1.5.0 on.
std::string load_vendor(std::string_view path);

/// Loads what a vendor's product adds to KMIP from the text of a `vendor.yaml`, as `load_vendor`
/// does from a file. From 1.5.0 on.
std::string load_vendor_text(std::string_view yaml);

/// Checks the text of a `vendor.yaml` without loading it, as the command `kmipkit vendor check` does;
/// throws an error of kind `InvalidArgument`, whose `problems()` are all that is wrong. It is stricter
/// than `load_vendor_text` in one thing: the file has to be in the format of now, and one of KMIPKit
/// 1.5.0, without `format`, is refused. It is not compared with the table the library has of that
/// product. From 1.6.0 on.
void validate_vendor(std::string_view yaml);

/// Returns the names of the products the library has the tables of.
std::vector<std::string> vendor_products();

/// One tag, or one enumeration value, that a vendor's product adds to KMIP (`vendor_tags`,
/// `vendor_values`).
struct VendorEntry {
    /// The number of the tag, or of the value.
    std::uint32_t value{0};
    /// A name for people: `"Certificate Attributes"`.
    std::string name{};
    /// The name the product uses in JSON and XML; empty if it is always written in hexadecimal,
    /// because the product's name is one KMIP gives to something else.
    std::string wire_name{};
    /// The type of a tag's value; none for an enumeration value.
    std::optional<ItemType> item_type{};
    /// The name of the enumeration in the specification; empty for a tag.
    std::string enumeration{};
    /// The standard tags whose values are of that enumeration; empty for a tag, and for an
    /// enumeration of the vendor's own, which has the name of its tag.
    std::vector<Tag> tags{};
    /// The first version of the product known to have it.
    std::string since{};
    /// Whether the product introduced it in `since`; if not, that is the oldest version checked.
    bool introduced{false};
    /// The last version that has it; empty while it is still there.
    std::string until{};
};

/// Every tag a vendor's product adds to KMIP; empty if the product is unknown. From 1.4.0 on.
std::vector<VendorEntry> vendor_tags(std::string_view vendor);

/// Every value a vendor's product adds to the enumerations of KMIP; empty if the product is
/// unknown. From 1.4.0 on.
std::vector<VendorEntry> vendor_values(std::string_view vendor);

/// Looks up a vendor-specific tag by product key and tag name; returns 0 if unknown.
std::uint32_t vendor_tag(std::string_view vendor, std::string_view name);

/// Looks up a vendor-specific enumeration value by product key, tag (of KMIP or of the
/// vendor) and value name; returns 0 if unknown.
std::uint32_t vendor_value(std::string_view vendor, Tag tag, std::string_view name);

} // namespace kmipkit
