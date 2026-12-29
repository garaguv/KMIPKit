// What the generated code of the constants and of the structures does by itself: the names of the
// values, the operators of the masks, and the erasing of the secrets.
#include <algorithm>
#include <cctype>
#include <optional>
#include <string>
#include <vector>

#include <kmipkit/kmipkit.hpp>

#include "test_harness.hpp"
#include "types_fields.hpp"

using namespace kmipkit;
using namespace kmipkit::test;

namespace {

/// The name that the library itself gives a value of the enumeration of `tag`, or nothing.
std::string named(Tag tag, std::uint32_t value) {
    const std::string line = Item::enumeration(tag, value).describe();
    const auto colon = line.find(": ");
    const std::string name = colon == std::string::npos ? "" : line.substr(colon + 2);
    return name.find("0x") == std::string::npos ? name.substr(0, name.find('\n')) : "";
}

/// The letters and the numbers of a name: the library writes it without spaces nor signs, and
/// with other capitals.
std::string letters(std::string name) {
    std::erase_if(name, [](unsigned char one) { return std::isalnum(one) == 0; });
    std::transform(name.begin(), name.end(), name.begin(),
                   [](unsigned char one) { return static_cast<char>(std::tolower(one)); });
    return name;
}

/// Every value up to 512 whose name the library knows has the same here.
template <typename Enum>
void names_of(const char* type, Tag tag) {
    int known = 0;
    for (std::uint32_t value = 0; value <= 512; ++value) {
        const std::string name = named(tag, value);
        if (name.empty()) {
            continue;
        }
        ++known;
        const std::string here = spec::to_string(static_cast<Enum>(value));
        if (letters(here) != letters(name) && here != "3DES") { // DES3 there.
            throw AssertionFailed(std::string(type) + " " + std::to_string(value) + ": " + here +
                                  ", not " + name);
        }
    }
    if (known == 0) {
        throw AssertionFailed(std::string(type) + ": no value has a name");
    }
    KMIP_CHECK_EQ(spec::to_string(static_cast<Enum>(0x7FFFFFF0u)), std::string("0x7FFFFFF0"));
}

void the_names_of_the_constants() {
#define NAMES(type) names_of<spec::type>(#type, Tag::type)
    NAMES(AdjustmentType);
    NAMES(AlternativeNameType);
    NAMES(AsynchronousIndicator);
    NAMES(AttestationType);
    NAMES(BatchErrorContinuationOption);
    NAMES(BlockCipherMode);
    NAMES(CancellationResult);
    NAMES(CertificateRequestType);
    NAMES(CertificateType);
    NAMES(ClientRegistrationMethod);
    NAMES(CredentialType);
    NAMES(CryptographicAlgorithm);
    NAMES(DRBGAlgorithm);
    NAMES(DeactivationReasonCode);
    NAMES(DerivationMethod);
    NAMES(DestroyAction);
    NAMES(DigitalSignatureAlgorithm);
    NAMES(EncodingOption);
    NAMES(EndpointRole);
    NAMES(FIPS186Variation);
    NAMES(HashingAlgorithm);
    NAMES(InteropFunction);
    NAMES(KEMAlgorithm);
    NAMES(KeyCompressionType);
    NAMES(KeyFormatType);
    NAMES(KeyRoleType);
    NAMES(KeyValueLocationType);
    NAMES(KeyWrapType);
    NAMES(LinkType);
    NAMES(MaskGenerator);
    NAMES(NISTKeyType);
    NAMES(NameType);
    NAMES(OTPAlgorithm);
    NAMES(ObjectClass);
    NAMES(ObjectGroupMember);
    NAMES(ObjectType);
    NAMES(Operation);
    NAMES(PaddingMethod);
    NAMES(ProcessingStage);
    NAMES(ProfileName);
    NAMES(ProtectionLevel);
    NAMES(PutFunction);
    NAMES(QueryFunction);
    NAMES(RNGAlgorithm);
    NAMES(RNGMode);
    NAMES(RecommendedCurve);
    NAMES(ResultReason);
    NAMES(ResultStatus);
    NAMES(RevocationReasonCode);
    NAMES(RotateNameType);
    NAMES(SecretDataType);
    NAMES(ShreddingAlgorithm);
    NAMES(SplitKeyMethod);
    NAMES(SplitKeyPolynomial);
    NAMES(State);
    NAMES(TicketType);
    NAMES(UniqueIdentifier);
    NAMES(UnwrapMode);
    NAMES(UsageLimitsUnit);
    NAMES(ValidationAuthorityType);
    NAMES(ValidationType);
    NAMES(ValidityIndicator);
    NAMES(WrappingMethod);
#undef NAMES
    // The library writes these two as numbers.
    KMIP_CHECK_EQ(spec::to_string(spec::PKCS11Function{1}), std::string("C_Initialize"));
    KMIP_CHECK_EQ(spec::to_string(spec::PKCS11ReturnCode{0}), std::string("OK"));
    // These are not enumerations of a tag of their name.
    KMIP_CHECK_EQ(spec::to_string(spec::Data::Decrypt), std::string("Decrypt"));
    KMIP_CHECK_EQ(spec::to_string(spec::Ephemeral::Data), std::string("Data"));
    KMIP_CHECK_EQ(spec::to_string(spec::ItemType::Structure), std::string("Structure"));
    KMIP_CHECK_EQ(spec::to_string(Tag::ActivationDate), std::string("Activation Date"));
}

/// Two bits that the mask has: its operators do what those of its number do.
template <typename Mask>
void operators_of(Mask a, Mask b, const std::string& both) {
    using spec::to_raw;
    KMIP_CHECK_EQ(to_raw(a | b), to_raw(a) | to_raw(b));
    KMIP_CHECK_EQ(to_raw((a | b) & b), to_raw(b));
    KMIP_CHECK_EQ(to_raw((a | b) ^ b), to_raw(a));
    KMIP_CHECK_EQ(to_raw(~a), ~to_raw(a));
    Mask some = a;
    some |= b;
    KMIP_CHECK_EQ(spec::to_string(some), both);
    some &= b;
    KMIP_CHECK(some == b);
    some ^= b;
    KMIP_CHECK_EQ(to_raw(some), 0u);
}

void the_operators_of_the_masks() {
    using U = spec::CryptographicUsageMask;
    operators_of(U::Encrypt, U::Decrypt, "Encrypt | Decrypt");
    using C = spec::ObjectClassMask;
    operators_of(C::User, C::System, "User | System");
    using P = spec::ProtectionStorageMask;
    operators_of(P::Software, P::Hardware, "Software | Hardware");
    using S = spec::StorageStatusMask;
    operators_of(S::OnLineStorage, S::ArchivalStorage, "On-line storage | Archival storage");
}

const std::string kSecret = "s3cr3t s3cr3t s3cr3t s3cr3t";

/// A structure whose fields the generated code of the tests lists.
template <typename Value>
concept Listed = requires(Value& value) { each_field(value, [](auto&&...) {}); };

template <typename Value>
int put(std::optional<Value>& to);
template <typename Value>
int put(std::vector<Value>& to);
template <typename Value>
bool there(const std::optional<Value>& in);
template <typename Value>
bool there(const std::vector<Value>& in);

// Puts a secret in what holds one; the rest stays as it is. Says how many it put.
int put(Secret& to) {
    to = Secret(std::string_view(kSecret));
    return 1;
}
int put(Item& to) {
    to = Item::structure(Tag::Attributes, {Item::text(Tag::Comment, kSecret)});
    return 1;
}
int put(Attributes& to) {
    to.add_text(Tag::Comment, kSecret);
    return 1;
}
template <typename Other>
int put(Other&) {
    return 0;
}
template <Listed Value>
int put(Value& to) {
    int count = 0;
    each_field(to, [&](const auto&, auto& of) { count += put(of); });
    return count;
}
template <typename Value>
int put(std::optional<Value>& to) {
    Value value{};
    const int count = put(value);
    if (count != 0) {
        to = std::move(value);
    }
    return count;
}
template <typename Value>
int put(std::vector<Value>& to) {
    Value value{};
    const int count = put(value);
    if (count != 0) {
        to.push_back(std::move(value));
    }
    return count;
}

// Whether what was put is there still.
bool there(const Secret& in) { return in.to_utf8() == kSecret; }
bool there(const Item& in) {
    const Item* text = in.find(Tag::Comment);
    return text != nullptr && text->as_text() == std::string_view(kSecret);
}
bool there(const Attributes& in) {
    const Item* text = in.get(Tag::Comment);
    return text != nullptr && text->as_text() == std::string_view(kSecret);
}
template <typename Other>
bool there(const Other&) {
    return false;
}
template <Listed Value>
bool there(const Value& in) {
    Value copy = in; // the fields are listed of one that may change
    bool any = false;
    each_field(copy, [&](const auto&, auto& of) { any = any || there(of); });
    return any;
}
template <typename Value>
bool there(const std::optional<Value>& in) {
    return in && there(*in);
}
template <typename Value>
bool there(const std::vector<Value>& in) {
    return !in.empty() && there(in.front());
}

/// Puts a secret in each field of `value` that holds one, erases it, and looks.
template <typename Value>
int erased(const std::string& name, Value value) {
    int count = 0;
    each_field(value, [&](const auto& field, auto& of) {
        const int had = put(of);
        if (had != 0 && !there(of)) {
            throw AssertionFailed(name + "." + std::string(field) + ": the test put nothing in it");
        }
        count += had;
    });
    value.wipe();
    each_field(value, [&](const auto& field, auto& of) {
        if (there(of)) {
            throw AssertionFailed(name + "." + std::string(field) + " is not erased");
        }
    });
    return count;
}

void a_structure_erases_all_its_secrets() {
    int secrets = 0;
    for (const char* name : {
             "Name", "RotateName", "AlternativeName", "ApplicationSpecificInformation",
             "CryptographicDomainParameters", "CryptographicParameters", "Digest",
             "KeyValueLocation", "Link", "RngParameters", "RevocationReason",
             "DeactivationReason", "UsageLimits", "X509CertificateIdentifier",
             "X509CertificateIssuer", "X509CertificateSubject", "VendorAttribute",
             "KeyInformation", "KeyWrappingData", "KeyWrappingSpecification",
             "TransparentSymmetricKey", "TransparentDsaPrivateKey",
             "TransparentDsaPublicKey", "TransparentRsaPrivateKey",
             "TransparentRsaPublicKey", "TransparentDhPrivateKey",
             "TransparentDhPublicKey", "TransparentEcPrivateKey",
             "TransparentEcPublicKey", "SeedPrivateKey", "KeyBlock", "Certificate",
             "CertificateRequest", "OpaqueObject", "PgpKey", "PrivateKey", "PublicKey",
             "SecretData", "SplitKey", "SymmetricKey", "PasswordCredential",
             "DeviceCredential", "OtpCredential", "HashedPasswordCredential", "Nonce",
             "Ticket", "CredentialUsernameAndPassword", "CredentialDevice",
             "CredentialAttestation", "CredentialOneTimePassword",
             "CredentialHashedPassword", "CredentialTicket", "CredentialPassword",
             "CredentialCertificate", "DerivationParameters", "Operations",
             "ObjectTypes", "ObjectGroups", "ObjectDefaults", "DefaultsInformation",
             "Constraint", "Constraints", "Objects", "Right", "Rights",
             "ServerInformation", "ExtensionInformation", "ProfileVersion",
             "ProfileInformation", "ValidationInformation", "CapabilityInformation",
             "CredentialInformation", "AsynchronousCorrelationValues",
             "AsynchronousRequest", "MessageExtension"}) {
        with_type(name, [&](auto value) { secrets += erased(name, std::move(value)); });
    }
    KMIP_CHECK(secrets > 40);
}

} // namespace

int main() {
    return run_suite("values", {
        {"the_names_of_the_constants", the_names_of_the_constants},
        {"the_operators_of_the_masks", the_operators_of_the_masks},
        {"a_structure_erases_all_its_secrets", a_structure_erases_all_its_secrets},
    });
}
