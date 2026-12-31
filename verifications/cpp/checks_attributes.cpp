/*
 * Attributes: for each one the server says it supports, whether a client can
 * set it, read it back and find objects by it, or, for the ones only the
 * server sets, whether the server sets it. The counterpart of
 * ../c/checks_attributes.c: the same checks, in the same order.
 */

#include "checks.hpp"

namespace kmipkit::verify {

namespace {

constexpr area AREA = AREA_ATTRIBUTE;

/// A date far in the future: 1 January 2100.
constexpr std::int64_t LATER = 4'102'444'800;
/// A date in the past: 14 November 2023.
constexpr std::int64_t EARLIER = 1'700'000'000;

constexpr const char* CERTIFICATE_NAME = "kmipkit-interop-attributes";

/// An extension value: the standard defines no Opaque Data Type.
constexpr std::uint32_t OPAQUE_DATA_TYPE = 0x80000001U;

// ---- Reading attributes

/// How to ask for an attribute: by its tag, or, for a vendor attribute, by the vendor and the name.
Item reference_to(const Item& attribute) {
    if (attribute.tag() != Tag::Attribute) {
        return Structures::attribute_reference(attribute.tag());
    }
    return Item::structure(
        Tag::AttributeReference,
        {kit::child(attribute, Tag::VendorIdentification),
         kit::child(attribute, Tag::AttributeName)});
}

/// The request of Get Attributes for one attribute.
GetAttributesRequest request_for(const std::string& id, const Item& reference) {
    return GetAttributesRequest{
        .unique_identifier = Id::of(id), .attribute_references = {reference}};
}

/// Get Attributes: what the server returns for one reference.
std::vector<Item> read_attribute(Session& s, const std::string& id, const Item& reference) {
    return s.go("Get Attributes", request_for(id, reference)).attributes.items();
}

/// Whether the object has the attribute with the value the client gave it.
/// The server may add what it computes (the count of Usage Limits).
bool has(const std::vector<Item>& found, const Item& expected) {
    if (expected.tag() == Tag::ProtectionStorageMask) {
        // KMIP 3.0, 4.50: the attribute records which of the requested
        // values were used, so any of them, and only them.
        const std::int32_t asked = expected.as_integer().value_or(0);
        for (const Item& mask : found) {
            const std::int32_t value =
                mask.tag() == Tag::ProtectionStorageMask ? mask.as_integer().value_or(0) : 0;
            if (value != 0 && (value & asked) == value) {
                return true;
            }
        }
        return false;
    }
    if (expected.tag() != Tag::UsageLimits) {
        return kit::items_contain(found, expected);
    }
    for (const Item& limits : found) {
        if (limits.tag() == Tag::UsageLimits &&
            kit::item_equal(
                kit::child(limits, Tag::UsageLimitsTotal),
                kit::child(expected, Tag::UsageLimitsTotal)) &&
            kit::item_equal(
                kit::child(limits, Tag::UsageLimitsUnit),
                kit::child(expected, Tag::UsageLimitsUnit))) {
            return true;
        }
    }
    return false;
}

void expect_attribute(Session& s, const std::string& id, const Item& expected) {
    const Item reference = reference_to(expected);
    std::vector<Item> found;
    try {
        found = read_attribute(s, id, reference);
    } catch (const Fail& failure) {
        if (failure.was_library_error()) {
            // The library cannot read the response: say whether the value
            // is there, for the report, and keep the failure (the first
            // failure of an attempt is the one that counts).
            try {
                const Item payload =
                    kit::send_tolerant(s, "Get Attributes", request_for(id, reference));
                const Item& attributes = kit::child(payload, Tag::Attributes);
                std::vector<Item> by_hand;
                for (std::size_t i = 0; i < attributes.count(); i++) {
                    by_hand.push_back(attributes.at(i));
                }
                s.note(
                    std::string("read by hand, accepting the server's encoding, the value is ") +
                    (has(by_hand, expected) ? "the one that was set" : "another"));
            } catch (const Fail&) {
                // The failure that counts is the first one.
            }
        }
        throw;
    }
    if (found.empty()) {
        throw Fail::wrong("Get Attributes does not return the attribute");
    }
    ensure(
        has(found, expected), [&] { return "Get Attributes returns " + kit::items_line(found); });
}

/// Create: an AES-256 key with this attribute.
std::string create_with(Session& s, const Item& attribute) {
    auto attributes = Attributes{}
                          .cryptographic_algorithm(CryptographicAlgorithm::AES)
                          .cryptographic_length(256);
    // The server sets the Protection Storage Mask (KMIP 2.1, 4.44): the client
    // says in Protection Storage Masks which it takes, here each one of these.
    CreateRequest request{.object_type = ObjectType::SymmetricKey};
    if (attribute.tag() == Tag::ProtectionStorageMask) {
        request.protection_storage_masks = {
            ProtectionStorageMask::Software, ProtectionStorageMask::Hardware};
    } else {
        attributes.add_item(attribute);
    }
    // A key has one Cryptographic Usage Mask: the one being tried, if that
    // is the attribute.
    if (attribute.tag() != Tag::CryptographicUsageMask) {
        attributes.usage(kit::cipher_usage);
    }
    request.attributes = attributes;
    const std::string id = s.go("Create", request).unique_identifier.text;
    s.track(id);
    return id;
}

/// "None" or "Some(...)": how the Rust verifier prints an attribute that may not be there.
std::string optional_line(const Item& attribute) {
    return attribute.empty() ? "None" : std::format("Some({})", kit::item_line(attribute));
}

// ---- Attributes a client sets

/// When a client may set an attribute.
enum class Settable {
    /// When the object is created and later.
    Always,
    /// Only when the object is created. Its rules say "Modifiable by
    /// client: No", and a server may count an Add Attribute as a change of
    /// the value it set itself ("The server policy MAY further restrict
    /// these attribute characteristics", Spec 2.1, Attributes).
    AtCreation,
};

/// An attribute of the table. `printed` is the attribute as the Rust
/// verifier prints it: the report lists what was sent with it, and the
/// reports of every language are to say the same.
struct ClientAttribute {
    std::string row;
    std::string printed;
    std::function<Item(Session&)> build;
    Settable settable;
};

ClientAttribute fixed(
    const std::string& row, const std::string& printed, const Item& item, Settable settable) {
    return ClientAttribute{row, printed, [item](Session&) { return item; }, settable};
}

/// A structure with a value and a type in KMIP 2.x, like Name; KMIP 3.0 made it a Text String.
Item rotate_name(Session& s, const std::string& value) {
    if (s.version() == Version::V3_0) {
        return Item::text(Tag::RotateName, value);
    }
    return Item::structure(
        Tag::RotateName,
        {Item::text(Tag::RotateNameValue, value),
         Item::enumeration(Tag::RotateNameType, RotateNameType::UninterpretedTextString)});
}

/// Whether the flexible way follows a rule of the server for this attribute.
bool ruled(Session& s, const ClientAttribute& attribute) {
    return attribute.row == "Rotate Name" && s.flexible();
}

/// The value of an attribute for which the server has a rule of its own,
/// in the flexible way; the item as it is the standard way and for the
/// others.
// INTEROP
// Date:     2026-12-08
// Server:   Cosmian KMS 5.30.0 (and its develop branch of that date)
// Change:   the flexible way, a Rotate Name is set with Add Attribute and
//           is the Unique Identifier of its object, instead of a name of
//           the suite's.
// Reason:   the server refuses any other Rotate Name: "rotate_name must
//           equal the key's UID".
// Standard: "The key management system MAY specify rules by which the
//           client creates valid rotate names. Clients are informed of such
//           rules by a mechanism that is not specified by this standard."
//           (Spec 2.1, Rotate Name). The standard way stays the first one
//           tried.
Item by_the_rule_of_the_server(
    Session& s, const ClientAttribute& attribute, const Item& item, const std::string& id) {
    if (!ruled(s, attribute)) {
        return item;
    }
    s.note("the Rotate Name is the Unique Identifier of the object: a rule of the server");
    return rotate_name(s, id);
}

/// Usage Limits of `total` objects, with no count: the server keeps it.
Item usage_limits(std::int64_t total) {
    return Item::structure(
        Tag::UsageLimits,
        {Item::long_integer(Tag::UsageLimitsTotal, total),
         Item::enumeration(Tag::UsageLimitsUnit, UsageLimitsUnit::Object)});
}

std::vector<ClientAttribute> client_attributes() {
    const Settable always = Settable::Always;
    const Settable at_creation = Settable::AtCreation;
    std::vector<ClientAttribute> all;
    all.push_back(fixed(
        "Activation Date", "ActivationDate(4102444800)",
        Item::date_time(Tag::ActivationDate, LATER), always));
    all.push_back(fixed(
        "Alternative Name",
        "AlternativeName(AlternativeName { value: \"kmipkit-interop-alternative\", name_type: "
        "UninterpretedTextString })",
        Item::structure(
            Tag::AlternativeName,
            {Item::text(Tag::AlternativeNameValue, "kmipkit-interop-alternative"),
             Item::enumeration(
                 Tag::AlternativeNameType, AlternativeNameType::UninterpretedTextString)}),
        always));
    all.push_back(fixed(
        "Application Specific Information",
        "ApplicationSpecificInformation(ApplicationSpecificInformation { namespace: "
        "\"kmipkit-interop\", data: Some(\"application data\") })",
        Item::structure(
            Tag::ApplicationSpecificInformation,
            {Item::text(Tag::ApplicationNamespace, "kmipkit-interop"),
             Item::text(Tag::ApplicationData, "application data")}),
        always));
    all.push_back(fixed(
        "Comment", "Comment(\"a comment by kmipkit-interop\")",
        Item::text(Tag::Comment, "a comment by kmipkit-interop"), always));
    all.push_back(fixed(
        "Contact Information", "ContactInformation(\"kmipkit-interop@example.com\")",
        Item::text(Tag::ContactInformation, "kmipkit-interop@example.com"), always));
    all.push_back(fixed(
        "Cryptographic Parameters",
        "CryptographicParameters(CryptographicParameters { block_cipher_mode: Some(Cbc), "
        "padding_method: Some(Pkcs5), hashing_algorithm: None, key_role_type: None, "
        "digital_signature_algorithm: None, cryptographic_algorithm: None, random_iv: None, "
        "iv_length: None, tag_length: None, fixed_field_length: None, invocation_field_length: "
        "None, counter_length: None, initial_counter_value: None, salt_length: None, "
        "mask_generator: None, mask_generator_hashing_algorithm: None, p_source: None, "
        "trailer_field: None, kem_algorithm: None, deterministic: None, context_string: None, "
        "input_key_material: None, internal: None, external_mu: None, random: None })",
        CryptographicParameters{
            .block_cipher_mode = BlockCipherMode::CBC, .padding_method = PaddingMethod::PKCS5}
            .to_item(),
        always));
    all.push_back(fixed(
        "Cryptographic Usage Mask", "CryptographicUsageMask(CryptographicUsageMask(20))",
        Item::mask(
            Tag::CryptographicUsageMask,
            CryptographicUsageMask::Encrypt | CryptographicUsageMask::WrapKey),
        at_creation));
    all.push_back(fixed(
        "Deactivation Date", "DeactivationDate(4102531200)",
        Item::date_time(Tag::DeactivationDate, LATER + 86'400), always));
    all.push_back(fixed(
        "Description", "Description(\"a description by kmipkit-interop\")",
        Item::text(Tag::Description, "a description by kmipkit-interop"), always));
    all.push_back(fixed(
        "Extractable", "Extractable(false)", Item::boolean(Tag::Extractable, false), at_creation));
    all.push_back(
        ClientAttribute{
            "Link",
            "Link(Link { link_type: ParentLink, linked_object: "
            "Id(\"kmipkit-interop-parent\") })",
            [](Session& s) {
                return kit::make_link(s, LinkType::ParentLink, "kmipkit-interop-parent");
            },
            always});
    all.push_back(fixed(
        "Name",
        "Name(Name { value: \"kmipkit-interop-named\", name_type: UninterpretedTextString "
        "})",
        Structures::name("kmipkit-interop-named"), always));
    all.push_back(fixed(
        "NIST Key Type", "NistKeyType(SymmetricDataEncryptionKey)",
        Item::enumeration(Tag::NISTKeyType, NISTKeyType::SymmetricDataEncryptionKey), at_creation));
    all.push_back(fixed(
        "Object Group", "ObjectGroup(\"kmipkit-interop-group\")",
        Item::text(Tag::ObjectGroup, "kmipkit-interop-group"), always));
    all.push_back(fixed(
        "PKCS#12 Friendly Name", "Pkcs12FriendlyName(\"kmipkit-interop-friendly\")",
        Item::text(Tag::PKCS12FriendlyName, "kmipkit-interop-friendly"), always));
    all.push_back(fixed(
        "Process Start Date", "ProcessStartDate(4102448400)",
        Item::date_time(Tag::ProcessStartDate, LATER + 3'600), always));
    all.push_back(fixed(
        "Protect Stop Date", "ProtectStopDate(4102452000)",
        Item::date_time(Tag::ProtectStopDate, LATER + 7'200), always));
    all.push_back(fixed(
        "Protection Level", "ProtectionLevel(High)",
        Item::enumeration(Tag::ProtectionLevel, ProtectionLevel::High), always));
    all.push_back(fixed(
        "Protection Period", "ProtectionPeriod(86400)",
        Item::interval(Tag::ProtectionPeriod, 86'400), always));
    all.push_back(fixed(
        "Protection Storage Mask", "ProtectionStorageMask(ProtectionStorageMask(3))",
        Item::mask(
            Tag::ProtectionStorageMask,
            ProtectionStorageMask::Software | ProtectionStorageMask::Hardware),
        at_creation));
    all.push_back(
        fixed("Quantum Safe", "QuantumSafe(true)", Item::boolean(Tag::QuantumSafe, true), always));
    all.push_back(fixed(
        "Rotate Automatic", "RotateAutomatic(true)", Item::boolean(Tag::RotateAutomatic, true),
        at_creation));
    all.push_back(fixed(
        "Rotate Interval", "RotateInterval(86400)", Item::interval(Tag::RotateInterval, 86'400),
        always));
    all.push_back(
        ClientAttribute{
            "Rotate Name",
            "RotateName(RotateName { value: \"kmipkit-interop-rotated\", name_type: "
            "UninterpretedTextString })",
            [](Session& s) { return rotate_name(s, "kmipkit-interop-rotated"); }, always});
    all.push_back(fixed(
        "Rotate Offset", "RotateOffset(3600)", Item::interval(Tag::RotateOffset, 3'600), always));
    all.push_back(
        fixed("Sensitive", "Sensitive(true)", Item::boolean(Tag::Sensitive, true), always));
    all.push_back(fixed(
        "Usage Limits",
        "UsageLimits(UsageLimits { total: 1000, count: None, unit: Object })",
        usage_limits(1000), at_creation));
    all.push_back(fixed(
        "Vendor Attribute",
        "Vendor(VendorAttribute { vendor_identification: \"kmipkit\", attribute_name: \"interop\", "
        "attribute_value: Some(TextString(\"a vendor value\")) })",
        Item::structure(
            Tag::Attribute,
            {Item::text(Tag::VendorIdentification, "kmipkit"),
             Item::text(Tag::AttributeName, "interop"),
             Item::text(Tag::AttributeValue, "a vendor value")}),
        always));
    return all;
}

/// Every object has a Protection Storage Mask, so that there is none without it: a key is found by
/// the mask it has, and not by the other one.
void locate_by_storage(Session& s, const Item& attribute) {
    const std::string id = create_with(s, attribute);
    const std::vector<Item> found = read_attribute(s, id, reference_to(attribute));
    const Item& its = kit::items_get(found, Tag::ProtectionStorageMask);
    ensure(!its.empty(), "Get Attributes does not return the attribute");
    ensure(has({its}, attribute), [&] { return "it has " + kit::item_line(its); });
    const std::int32_t mine = its.as_integer().value_or(0);
    std::int32_t other = attribute.as_integer().value_or(0) & ~mine;
    if (other == 0) {
        // One that has both is not found by a third.
        other = static_cast<std::int32_t>(ProtectionStorageMask::OnProcessor);
    }
    for (const auto& [mask, finds] : {std::pair(mine, true), std::pair(other, false)}) {
        const LocateResponse located =
            s.go("Locate",
                 LocateRequest{
                     .attributes = Attributes{}.add_item(Item::mask(
                         Tag::ProtectionStorageMask, static_cast<ProtectionStorageMask>(mask)))});
        bool there = false;
        for (const Id& each : located.unique_identifiers) {
            there = there || each.text == id;
        }
        ensure(there == finds, [&, mask = mask, finds = finds] {
            return std::format(
                "Locate by the Protection Storage Mask {} {} the key, which has {}", mask,
                finds ? "does not find" : "finds", mine);
        });
    }
}

void locate_by(Session& s, const ClientAttribute& wanted) {
    Item attribute = wanted.build(s);
    if (attribute.tag() == Tag::ProtectionStorageMask) {
        locate_by_storage(s, attribute);
        return;
    }
    std::string with;
    if (ruled(s, wanted)) {
        with = kit::create_aes(s, 256, kit::cipher_usage);
        attribute = by_the_rule_of_the_server(s, wanted, attribute, with);
        s.go(
            "Add Attribute",
            AddAttributeRequest{.unique_identifier = Id::of(with), .new_attribute = attribute});
    } else {
        with = create_with(s, attribute);
    }
    const std::string without = kit::create_aes(s, 256, kit::cipher_usage);
    const LocateResponse located =
        s.go("Locate", LocateRequest{.attributes = Attributes{}.add_item(attribute)});
    bool finds_with = false;
    bool finds_without = false;
    for (const Id& id : located.unique_identifiers) {
        if (with == id.text) {
            finds_with = true;
        }
        if (without == id.text) {
            finds_without = true;
        }
    }
    ensure(finds_with, [&] {
        return std::format(
            "Locate does not find the object ({} others found)", located.unique_identifiers.size());
    });
    ensure(!finds_without, "Locate also finds the object that does not have the attribute");
}

void set_by_the_client(Session& s) {
    for (const ClientAttribute& attribute : client_attributes()) {
        const bool storage = attribute.row == "Protection Storage Mask";
        const std::string given = storage ? "Protection Storage Masks: Software, Hardware"
                                          : "the attribute " + attribute.printed;
        const std::string then = storage ? "Get Attributes (the attribute); Locate (the attribute); "
                                           "Locate (the other mask, which must not find it)"
                                         : "Create another without it; Locate (the attribute)";
        // [attributes/set-with-create]
        // The server keeps the attribute that the Create gives, and Get Attributes gives it back
        // with the same value.
        // It makes 28 checks: Activation Date | Alternative Name | Application Specific Information
        // | Comment | and more.
        // KMIP: Create (6.1.8); Get Attributes (6.1.20 in 2.0 and 2.1, 6.1.26 in 3.0).
        // It sends, in KMIP 2.1, for Activation Date (in the others change ActivationDate,
        // AlternativeName, AlternativeNameType, AlternativeNameValue, ApplicationData and more):
        //   <Operation type="Enumeration" value="Create"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="SymmetricKey"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <CryptographicLength type="Integer" value="256"/>
        //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //       <ActivationDate type="DateTime" value="2100-01-01T00:00:00+00:00"/>
        //     </Attributes>
        //   </RequestPayload>
        s.check(
            AREA, attribute.row, "set with Create and read back",
            std::format("Create (AES-256, {}); Get Attributes (the attribute)", given),
            [&](Session& x) {
                const Item item = attribute.build(x);
                const std::string id = create_with(x, item);
                expect_attribute(x, id, item);
            });
        if (attribute.settable == Settable::Always) {
            // [attributes/set-on-an-object]
            // An object that exists takes the attribute, or another value of it if it has one, and
            // Get Attributes gives it back.
            // It makes 22 checks: Activation Date | Alternative Name | Application Specific
            // Information | Comment | and more.
            // KMIP: Add Attribute (6.1.2); Modify Attribute (6.1.33 in 2.0, 6.1.34 in 2.1, 6.1.40
            // in 3.0).
            // It sends, in KMIP 2.1, for Activation Date (in the others change ActivationDate,
            // AlternativeName, AlternativeNameType, AlternativeNameValue, ApplicationData and
            // more):
            //   <Operation type="Enumeration" value="AddAttribute"/>
            //   <RequestPayload>
            //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
            //     <NewAttribute>
            //       <ActivationDate type="DateTime" value="2100-01-01T00:00:00+00:00"/>
            //     </NewAttribute>
            //   </RequestPayload>
            s.check(
                AREA, attribute.row, "set on an existing object and read back",
                std::format(
                    "Create (AES-256); Add Attribute ({}), or Modify Attribute if the object has "
                    "it already; Get Attributes (the attribute)",
                    attribute.printed),
                [&](Session& x) {
                    const std::string id = kit::create_aes(x, 256, kit::cipher_usage);
                    const Item item =
                        by_the_rule_of_the_server(x, attribute, attribute.build(x), id);
                    try {
                        x.go(
                            "Add Attribute",
                            AddAttributeRequest{
                                .unique_identifier = Id::of(id), .new_attribute = item});
                    } catch (const Fail& f) {
                        // A server may give every object the attribute when it is created
                        // (Sensitive, false): there is then nothing to add, and Modify Attribute
                        // is the operation.
                        if (f.refusal() != "Attribute Single Valued") {
                            throw;
                        }
                        x.note("the object had the attribute: set with Modify Attribute");
                        x.go(
                            "Modify Attribute",
                            ModifyAttributeRequest{
                                .unique_identifier = Id::of(id), .new_attribute = item});
                    }
                    expect_attribute(x, id, item);
                });
        }
        // [operations/locate/by-attribute]
        // Of two keys, Locate finds the one that has the attribute, and not the other.
        // It makes 28 checks: by Activation Date | by Alternative Name | by Application Specific
        // Information | by Comment | and more.
        // KMIP: Locate (6.1.27 in 2.0, 6.1.28 in 2.1, 6.1.34 in 3.0).
        // It sends, in KMIP 2.1, for by Activation Date (in the others change ActivationDate,
        // AlternativeName, AlternativeNameType, AlternativeNameValue, ApplicationData and more):
        //   <Operation type="Enumeration" value="Locate"/>
        //   <RequestPayload>
        //     <Attributes>
        //       <ActivationDate type="DateTime" value="2100-01-01T00:00:00+00:00"/>
        //     </Attributes>
        //   </RequestPayload>
        s.check(
            AREA_OPERATION, "Locate",
            // Another check looks for a key by its name alone.
            std::format(
                "by {}{}", attribute.row,
                attribute.row == "Name" ? ", beside a key without it" : ""),
            std::format("Create (AES-256, {}); {}", given, then),
            [&](Session& x) { locate_by(x, attribute); });
    }
}

// ---- Attributes the server sets

/// The object on which an attribute the server sets is read.
enum class Fixture {
    /// A key just created.
    NewKey,
    /// A key created and activated.
    ActiveKey,
    /// A key revoked as compromised, with a Compromise Occurrence Date.
    CompromisedKey,
    /// A key revoked and destroyed.
    DestroyedKey,
    /// The key that replaced another in Re-key.
    ReplacementKey,
    /// The private key of an EC P-256 pair the server generated.
    EcPrivateKey,
    /// A registered X.509 certificate.
    Certificate,
    /// A certificate the server issued with Certify.
    IssuedCertificate,
    /// A certificate the server issued with Certify of a public key it
    /// holds, which the certificate links to.
    KeyCertificate,
    /// A registered opaque object.
    OpaqueObject,
    /// A symmetric key registered without its Key Value, which is kept
    /// elsewhere: the only object KMIP says has Key Value Present, and the
    /// one a client gives a Key Value Location (4.28 and 4.27 of KMIP 2.1).
    KeyWithoutValue,
};

std::string fixture_sent(Fixture fixture) {
    switch (fixture) {
    case Fixture::NewKey:
        return "Create (AES-256)";
    case Fixture::ActiveKey:
        return "Create (AES-256); Activate";
    case Fixture::CompromisedKey:
        return "Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date)";
    case Fixture::DestroyedKey:
        return "Create (AES-256); Activate; Revoke; Destroy";
    case Fixture::ReplacementKey:
        return "Create (AES-256); Activate; Re-key";
    case Fixture::EcPrivateKey:
        return "Create Key Pair (EC, P-256)";
    case Fixture::Certificate:
        return "Register (Certificate, X.509, self-signed here)";
    case Fixture::IssuedCertificate:
        return "Certify (a certificate the server issues)";
    case Fixture::KeyCertificate:
        return "Certify (of a public key the server holds)";
    case Fixture::OpaqueObject:
        return "Register (Opaque Object)";
    case Fixture::KeyWithoutValue:
        return "Register (AES-256 key without its Key Value, with a Key Value Location)";
    }
    return "";
}

/// Where the Key Value of `Fixture::KeyWithoutValue` is said to be.
Item key_value_location() {
    return Item::structure(
        Tag::KeyValueLocation,
        {Item::text(Tag::KeyValueLocationValue, "kmipkit-interop-elsewhere"),
         Item::enumeration(
             Tag::KeyValueLocationType, KeyValueLocationType::UninterpretedTextString)});
}

/// Revoke: the key was compromised, at a date the server is told.
void revoke_as_compromised(Session& s, const std::string& id) {
    const Item reason = Item::structure(
        Tag::RevocationReason,
        {Item::enumeration(Tag::RevocationReasonCode, RevocationReasonCode::KeyCompromise),
         Item::text(Tag::RevocationMessage, "kmipkit interoperability test")});
    s.go(
        "Revoke",
        RevokeRequest{
            .unique_identifier = Id::of(id),
            .revocation_reason = reason,
            .compromise_occurrence_date = EARLIER});
}

/// The object of a fixture.
struct Made {
    std::string id;
    /// The public key it must link to, if it is made with one; empty if not.
    std::string public_id{};
};

/// Makes the object of a fixture on the server.
Made fixture_make(Session& s, Fixture fixture) {
    switch (fixture) {
    case Fixture::NewKey:
        return {kit::create_aes(s, 256, kit::cipher_usage)};
    case Fixture::ActiveKey:
        return {kit::active_aes(s, 256, kit::cipher_usage)};
    case Fixture::CompromisedKey: {
        const std::string id = kit::active_aes(s, 256, kit::cipher_usage);
        revoke_as_compromised(s, id);
        return {id};
    }
    case Fixture::DestroyedKey: {
        const std::string id = kit::active_aes(s, 256, kit::cipher_usage);
        kit::revoke(s, id, RevocationReasonCode::CessationOfOperation);
        s.go("Destroy", DestroyRequest{.unique_identifier = Id::of(id)});
        return {id};
    }
    case Fixture::ReplacementKey:
        return {re_key(s, kit::active_aes(s, 256, kit::cipher_usage))};
    case Fixture::EcPrivateKey: {
        const kit::Pair pair = kit::create_key_pair(
            s,
            {.algorithm = CryptographicAlgorithm::EC,
             .bits = 256,
             .curve = RecommendedCurve::P256,
             .private_usage = CryptographicUsageMask::Sign,
             .public_usage = CryptographicUsageMask::Verify});
        return {pair.private_id, pair.public_id};
    }
    case Fixture::Certificate:
        return {kit::register_object(
            s, certificate_object(local(s, local_certificate, local_rsa(), CERTIFICATE_NAME)))};
    case Fixture::IssuedCertificate:
        return {issued(s, CERTIFICATE_NAME)};
    case Fixture::KeyCertificate: {
        // KMIP links the certificate to the public key it certifies (2.1,
        // 6.1.7): only if the server holds that key. A PKCS#10 request has
        // its key in it, which is no object of the server.
        const Certified made = self_signed(s, CERTIFICATE_NAME);
        return {made.certificate, made.public_id};
    }
    case Fixture::OpaqueObject:
        return {kit::register_object(
            s,
            Item::structure(
                Tag::OpaqueObject,
                {Item::enumeration(Tag::OpaqueDataType, OPAQUE_DATA_TYPE),
                 Item::bytes(Tag::OpaqueDataValue, kit::bytes(95, 64))}))};
    case Fixture::KeyWithoutValue:
        // A key block with no Key Value: the format, the algorithm and the
        // length, and nothing else.
        return {kit::register_object(
            s,
            Item::structure(
                Tag::SymmetricKey,
                {Item::structure(
                    Tag::KeyBlock,
                    {Item::enumeration(Tag::KeyFormatType, KeyFormatType::Raw),
                     Item::enumeration(Tag::CryptographicAlgorithm, CryptographicAlgorithm::AES),
                     Item::integer(Tag::CryptographicLength, 256)})}),
            kit::key_attributes(CryptographicAlgorithm::AES, 256, kit::cipher_usage)
                .add_item(key_value_location()))};
    }
    return {};
}

bool is_boolean(const Item& attribute, bool expected) {
    return attribute.as_boolean() == expected;
}

template <typename Value>
bool is_enumeration(const Item& attribute, Value expected) {
    return attribute.as_enumeration() == static_cast<std::uint32_t>(expected);
}

bool is_true(const Item& attribute) {
    return is_boolean(attribute, true);
}

bool is_false(const Item& attribute) {
    return is_boolean(attribute, false);
}

bool is_the_certificate_name(const Item& attribute) {
    return attribute.type() == ItemType::TextString && attribute.as_text() == CERTIFICATE_NAME;
}

bool is_over_500(const Item& attribute) {
    return attribute.as_integer().value_or(0) > 500;
}

bool is_x509(const Item& attribute) {
    return is_enumeration(attribute, CertificateType::X509);
}

bool is_the_date_given(const Item& attribute) {
    return attribute.as_date_time() == EARLIER;
}

bool has_a_digest_value(const Item& attribute) {
    const auto value = kit::child_bytes(attribute, Tag::DigestValue);
    return value && !value->empty();
}

bool is_a_symmetric_key_format(const Item& attribute) {
    return is_enumeration(attribute, KeyFormatType::Raw) ||
        is_enumeration(attribute, KeyFormatType::TransparentSymmetricKey);
}

bool is_at_least_one(const Item& attribute) {
    return attribute.as_integer().value_or(0) >= 1;
}

/// An attribute the server sets; `expected` is null when any value will do.
struct ServerAttribute {
    std::string row;
    Tag tag;
    Fixture fixture;
    bool (*expected)(const Item& attribute);
};

const std::vector<ServerAttribute> SERVER_ATTRIBUTES = {
    {"Activation Date", Tag::ActivationDate, Fixture::ActiveKey, nullptr},
    {"Always Sensitive", Tag::AlwaysSensitive, Fixture::NewKey, is_false},
    {"Certificate Attributes", Tag::CertificateSubjectCN, Fixture::Certificate,
     is_the_certificate_name},
    {"Certificate Attributes", Tag::CertificateIssuerCN, Fixture::Certificate,
     is_the_certificate_name},
    {"Certificate Attributes", Tag::CertificateSubjectCN, Fixture::IssuedCertificate,
     is_the_certificate_name},
    {"Certificate Length", Tag::CertificateLength, Fixture::Certificate, is_over_500},
    {"Certificate Length", Tag::CertificateLength, Fixture::IssuedCertificate, nullptr},
    {"Certificate Type", Tag::CertificateType, Fixture::IssuedCertificate, is_x509},
    {"Digital Signature Algorithm", Tag::DigitalSignatureAlgorithm, Fixture::IssuedCertificate,
     nullptr},
    {"X.509 Certificate Identifier", Tag::X509CertificateIdentifier, Fixture::IssuedCertificate,
     nullptr},
    {"X.509 Certificate Issuer", Tag::X509CertificateIssuer, Fixture::IssuedCertificate, nullptr},
    {"X.509 Certificate Subject", Tag::X509CertificateSubject, Fixture::IssuedCertificate, nullptr},
    {"Link", Tag::Link, Fixture::KeyCertificate, nullptr},
    {"Certificate Type", Tag::CertificateType, Fixture::Certificate, is_x509},
    {"Compromise Date", Tag::CompromiseDate, Fixture::CompromisedKey, nullptr},
    {"Compromise Occurrence Date", Tag::CompromiseOccurrenceDate, Fixture::CompromisedKey,
     is_the_date_given},
    {"Cryptographic Algorithm", Tag::CryptographicAlgorithm, Fixture::NewKey,
     [](const Item& a) { return is_enumeration(a, CryptographicAlgorithm::AES); }},
    {"Cryptographic Domain Parameters", Tag::CryptographicDomainParameters, Fixture::EcPrivateKey,
     [](const Item& a) {
         return kit::child_enumeration<RecommendedCurve>(a, Tag::RecommendedCurve) ==
             RecommendedCurve::P256;
     }},
    {"Cryptographic Length", Tag::CryptographicLength, Fixture::NewKey,
     [](const Item& a) { return a.as_integer() == 256; }},
    {"Deactivation Date", Tag::DeactivationDate, Fixture::DestroyedKey, nullptr},
    {"Destroy Date", Tag::DestroyDate, Fixture::DestroyedKey, nullptr},
    {"Digest", Tag::Digest, Fixture::NewKey, has_a_digest_value},
    {"Digital Signature Algorithm", Tag::DigitalSignatureAlgorithm, Fixture::Certificate, nullptr},
    {"Extractable", Tag::Extractable, Fixture::NewKey, is_true},
    {"Fresh", Tag::Fresh, Fixture::NewKey, is_true},
    {"Initial Date", Tag::InitialDate, Fixture::NewKey, nullptr},
    {"Key Format Type", Tag::KeyFormatType, Fixture::NewKey, is_a_symmetric_key_format},
    {"Key Value Location", Tag::KeyValueLocation, Fixture::KeyWithoutValue,
     [](const Item& a) { return kit::item_equal(a, key_value_location()); }},
    {"Key Value Present", Tag::KeyValuePresent, Fixture::KeyWithoutValue, is_false},
    {"Last Change Date", Tag::LastChangeDate, Fixture::NewKey, nullptr},
    {"Lease Time", Tag::LeaseTime, Fixture::NewKey, nullptr},
    {"Link", Tag::Link, Fixture::EcPrivateKey, nullptr},
    {"Never Extractable", Tag::NeverExtractable, Fixture::NewKey, is_false},
    {"Object Type", Tag::ObjectType, Fixture::NewKey,
     [](const Item& a) { return is_enumeration(a, ObjectType::SymmetricKey); }},
    {"Opaque Data Type", Tag::OpaqueDataType, Fixture::OpaqueObject,
     [](const Item& a) { return is_enumeration(a, OPAQUE_DATA_TYPE); }},
    {"Original Creation Date", Tag::OriginalCreationDate, Fixture::NewKey, nullptr},
    {"Random Number Generator", Tag::RandomNumberGenerator, Fixture::NewKey, nullptr},
    {"Revocation Reason", Tag::RevocationReason, Fixture::CompromisedKey,
     [](const Item& a) {
         return kit::child_enumeration<RevocationReasonCode>(a, Tag::RevocationReasonCode) ==
             RevocationReasonCode::KeyCompromise;
     }},
    {"Rotate Date", Tag::RotateDate, Fixture::ReplacementKey, nullptr},
    {"Rotate Generation", Tag::RotateGeneration, Fixture::ReplacementKey, is_at_least_one},
    {"Rotate Latest", Tag::RotateLatest, Fixture::ReplacementKey, is_true},
    {"Sensitive", Tag::Sensitive, Fixture::NewKey, is_false},
    {"State", Tag::State, Fixture::ActiveKey,
     [](const Item& a) { return is_enumeration(a, State::Active); }},
    {"State", Tag::State, Fixture::DestroyedKey,
     [](const Item& a) { 
         return is_enumeration(a, State::Destroyed) ||
             is_enumeration(a, State::DestroyedCompromised);
     }},
    {"Unique Identifier", Tag::UniqueIdentifier, Fixture::NewKey, nullptr},
    {"X.509 Certificate Identifier", Tag::X509CertificateIdentifier, Fixture::Certificate, nullptr},
    {"X.509 Certificate Issuer", Tag::X509CertificateIssuer, Fixture::Certificate, nullptr},
    {"X.509 Certificate Subject", Tag::X509CertificateSubject, Fixture::Certificate, nullptr}};

void read_from_the_server(Session& s, const ServerAttribute& wanted) {
    // Before making an object a server may refuse to make.
    if (!tag_in_version(wanted.tag, s.version())) {
        throw Fail::not_in_version(
            std::format(
                "{} does not exist in KMIP {}", tag_name(wanted.tag), version_name(s.version())));
    }
    const auto [id, public_id] = fixture_make(s, wanted.fixture);
    const std::vector<Item> found =
        read_attribute(s, id, Structures::attribute_reference(wanted.tag));
    const Item& attribute = kit::items_get(found, wanted.tag);
    if (attribute.empty()) {
        // Lease Time need not have a value ("SHALL always have a value:
        // No"): a server that gives no leases has none, and what it
        // answers to Obtain Lease says so.
        if (wanted.tag == Tag::LeaseTime) {
            s.go("Obtain Lease", ObtainLeaseRequest{.unique_identifier = Id::of(id)});
        }
        throw Fail::wrong("Get Attributes does not return the attribute");
    }
    s.note("the server's value: " + kit::item_line(attribute));
    if (wanted.tag == Tag::Link && !public_id.empty()) {
        ensure(
            kit::items_contain(found, kit::make_link(s, LinkType::PublicKeyLink, public_id)), [&] {
                return "no Public Key Link to the public key: " + kit::items_line(found);
            });
    }
    if (wanted.tag == Tag::UniqueIdentifier) {
        ensure(attribute.as_text() == id, [&] {
            return "the attribute is " + kit::item_line(attribute);
        });
    }
    if (wanted.expected != nullptr) {
        // In KMIP 3.0 Revoke leaves the object Compromised whatever the reason (6.1.51), and State
        // only for a compromise (4.67).
        const bool compromised =
            wanted.tag == Tag::State && is_enumeration(attribute, State::DestroyedCompromised);
        const bool right =
            wanted.expected(attribute) && (!compromised || s.version() >= Version::V3_0);
        ensure(right, [&] {
            return "the attribute is " + kit::item_line(attribute);
        });
    }
}

void set_by_the_server(Session& s) {
    for (const ServerAttribute& wanted : SERVER_ATTRIBUTES) {
        // The name of a standard tag is always known.
        const std::string name = tag_name(wanted.tag);
        const std::string made = fixture_sent(wanted.fixture);
        // [attributes/set-by-the-server]
        // The server sets the attribute by itself after that operation, with the value that KMIP
        // says it has then.
        // It makes 48 checks: Activation Date: set by the server: Activation Date after Create
        // (AES-256); Activate | Always Sensitive: set by the server: Always Sensitive after Create
        // (AES-256) | Certificate Attributes: set by the server: Certificate Subject CN after
        // Register (Certificate, X.509, self-signed here) | Certificate Attributes: set by the
        // server: Certificate Issuer CN after Register (Certificate, X.509, self-signed here) | and
        // more.
        // KMIP: Get Attributes (6.1.20 in 2.0 and 2.1, 6.1.26 in 3.0).
        // It sends, in KMIP 2.1, for Activation Date: set by the server: Activation Date after
        // Create (AES-256); Activate (in the others change AttributeReference):
        //   <Operation type="Enumeration" value="GetAttributes"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <AttributeReference type="Enumeration" value="ActivationDate"/>
        //   </RequestPayload>
        s.check(
            AREA, wanted.row, std::format("set by the server: {} after {}", name, made),
            std::format("{}; Get Attributes ({})", made, name),
            [&](Session& x) { read_from_the_server(x, wanted); });
    }
}

// ---- Special cases

/// The attribute goes as an item the library does not check (add_raw): a
/// Rotate Name written as KMIP 3.0 writes it, a Text String, in a message
/// of a version where it is a structure or does not exist.
void rotate_name_as_text(Session& s) {
    const std::string value = "kmipkit-interop-rotated";
    if (s.version() == Version::V2_0) {
        throw Fail::not_in_version("Rotate Name does not exist in KMIP 2.0");
    }
    const auto attributes = Attributes{}
                                .cryptographic_algorithm(CryptographicAlgorithm::AES)
                                .cryptographic_length(256)
                                .add_raw(Item::text(Tag::RotateName, value))
                                .usage(kit::cipher_usage);
    const std::string id =
        s.go("Create",
             CreateRequest{.object_type = ObjectType::SymmetricKey, .attributes = attributes})
            .unique_identifier.text;
    s.track(id);
    // Read by hand: the library would refuse the answer for the same reason.
    const Item payload = kit::send_tolerant(
        s, "Get Attributes", request_for(id, Structures::attribute_reference(Tag::RotateName)));
    bool found = false;
    for (std::size_t i = 0; i < payload.count(); i++) {
        const Item& name = kit::child(payload.at(i), Tag::RotateName);
        if (name.type() == ItemType::TextString && name.as_text() == value) {
            found = true;
        }
    }
    ensure(found, [&] { return "Get Attributes returns " + kit::item_line(payload); });
}

void archive_date(Session& s) {
    const std::string id = kit::create_aes(s, 256, kit::cipher_usage);
    s.go("Archive", ArchiveRequest{.unique_identifier = Id::of(id)});
    const Item found = kit::attribute(s, id, Tag::ArchiveDate);
    ensure(!found.empty(), "Get Attributes does not return the attribute");
}

void short_identifier_as_read(Session& s) {
    const std::string id = kit::create_aes(s, 256, kit::cipher_usage);
    const Item found = kit::attribute(s, id, Tag::ShortUniqueIdentifier);
    ensure(found.type() == ItemType::ByteString && !found.as_bytes()->empty(), [&] {
        return std::format("Get Attributes returns {}", optional_line(found));
    });
}

/// Bytes as text between quotes, for a note; what is not printable ASCII is written as \xNN.
std::string quoted(std::span<const std::uint8_t> bytes) {
    std::string out = "\"";
    for (const std::uint8_t c : bytes) {
        if (c == '"' || c == '\\') {
            out += '\\';
            out += static_cast<char>(c);
        } else if (c >= 0x20 && c < 0x7F) {
            out += static_cast<char>(c);
        } else {
            out += std::format("\\x{:02x}", c);
        }
    }
    return out + '"';
}

void short_identifier_by_hand(Session& s) {
    const std::string id = kit::create_aes(s, 256, kit::cipher_usage);
    const Item payload = kit::send_tolerant(
        s, "Get Attributes",
        request_for(id, Structures::attribute_reference(Tag::ShortUniqueIdentifier)));
    const Item& attributes = kit::child(payload, Tag::Attributes);
    if (attributes.count() == 0 || attributes.at(0).tag() != Tag::ShortUniqueIdentifier ||
        attributes.at(0).type() != ItemType::ByteString) {
        throw Fail::wrong("Get Attributes returns " + kit::item_line(attributes));
    }
    const auto identifier = attributes.at(0).as_bytes().value();
    s.note(std::format("{} bytes: {}", identifier.size(), quoted(identifier)));
    ensure(!identifier.empty(), "the Short Unique Identifier is empty");
}

/// Get must not return the key value in the clear, where it returns that of an ordinary key.
void refused_in_the_clear(Session& s, const std::string& id) {
    kit::get_bytes(s, kit::create_aes(s, 256, kit::cipher_usage));
    Item object;
    try {
        object = s.go("Get", GetRequest{.unique_identifier = Id::of(id)}).object;
    } catch (const Fail& failure) {
        s.note(std::format("Get is refused with {}", failure.refusal()));
        return;
    }
    throw Fail::wrong("Get returns " + kit::describe(object));
}

/// Create with one Boolean attribute; then either Get must be refused (nothing in
/// `then_read`) or the
/// attribute `then_read` must be true.
void protected_key(Session& s, Tag created_with, bool value, std::optional<Tag> then_read = {}) {
    const std::string id = create_with(s, Item::boolean(created_with, value));
    if (!then_read) {
        refused_in_the_clear(s, id);
        return;
    }
    const Item found = kit::attribute(s, id, *then_read);
    ensure(is_true(found), [&] {
        return std::format("Get Attributes returns {}", optional_line(found));
    });
}

void fresh_after_get(Session& s) {
    const std::string id = kit::create_aes(s, 256, kit::cipher_usage);
    kit::get(s, id);
    const Item found = kit::attribute(s, id, Tag::Fresh);
    ensure(is_false(found), [&] {
        return std::format("Get Attributes returns {}", optional_line(found));
    });
}

void usage_limits_count(Session& s) {
    const std::string id = create_with(s, usage_limits(2));
    kit::activate(s, id);
    const auto encrypt = [&](int nonce) {
        s.go(
            "Encrypt",
            EncryptRequest{
                .unique_identifier = Id::of(id),
                .cryptographic_parameters = gcm(),
                .data = OperationData::of(kit::bytes(96, 16)),
                .iv_counter_nonce = kit::bytes(nonce, 12)});
    };
    encrypt(97);
    encrypt(98);
    std::optional<Fail> third;
    try {
        encrypt(99);
    } catch (const Fail& failure) {
        third = failure;
    }
    const Item found = kit::attribute(s, id, Tag::UsageLimits);
    s.note(std::format("after three uses: {}", optional_line(found)));
    ensure(third.has_value(), "a key limited to two uses encrypted three times");
    s.note(std::format("the third Encrypt is refused with {}", third->refusal()));
    // 2.1 §4.59: the count is of the uses that remain.
    ensure(
        kit::child(found, Tag::UsageLimitsCount).as_long_integer() == 0,
        "the Usage Limits Count is not 0 after the two uses");
}

void activation_date_in_the_past(Session& s) {
    const std::string id = create_with(s, Item::date_time(Tag::ActivationDate, EARLIER));
    kit::expect_state(s, id, State::Active);
}

void special_cases(Session& s) {
    // [attributes/rotate-name]
    // The server takes a Rotate Name written as a text, and gives it back.
    // KMIP: Rotate Name (4.53 in 2.1, 4.59 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Create"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="256"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //       <RotateName type="TextString" value="kmipkit-interop-rotated"/>
    //     </Attributes>
    //   </RequestPayload>
    s.check(
        AREA, "Rotate Name", "written as a Text String, as KMIP 3.0 writes it",
        "Create (AES-256, Rotate Name as a Text String); Get Attributes (Rotate Name), read by "
        "hand",
        rotate_name_as_text);

    // [attributes/archive-date]
    // A key that was archived has the date of it.
    // KMIP: Archive (6.1.4); Archive Date (4.5).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Archive"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
    s.check(
        AREA, "Archive Date", "set by the server: Archive Date after Archive",
        "Create (AES-256); Archive; Get Attributes (Archive Date)", archive_date);

    // [attributes/short-unique-identifier/set-by-the-server-as-the-library]
    // The key has a Short Unique Identifier, as bytes, which the library reads.
    // KMIP: Short Unique Identifier (4.49 in 2.0, 4.56 in 2.1, 4.62 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="GetAttributes"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <AttributeReference type="Enumeration" value="ShortUniqueIdentifier"/>
    //   </RequestPayload>
    s.check(
        AREA, "Short Unique Identifier", "set by the server, as the library reads it",
        "Create (AES-256); Get Attributes (Short Unique Identifier)", short_identifier_as_read);
    // [attributes/short-unique-identifier/set-by-the-server-accepting-a-text]
    // The key has a Short Unique Identifier, and it is not empty, though it comes as text where
    // KMIP has bytes.
    // KMIP: Short Unique Identifier (4.49 in 2.0, 4.56 in 2.1, 4.62 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="GetAttributes"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <AttributeReference type="Enumeration" value="ShortUniqueIdentifier"/>
    //   </RequestPayload>
    s.check(
        AREA, "Short Unique Identifier",
        "set by the server, accepting a Text String where the standard has a Byte String",
        "Create (AES-256); Get Attributes (Short Unique Identifier); the response is read by hand",
        short_identifier_by_hand);

    // [attributes/sensitive]
    // Get refuses a key that was made Sensitive, when it is not asked for wrapped, and gives one
    // that was not.
    // KMIP: Sensitive (4.48 in 2.0, 4.55 in 2.1, 4.61 in 3.0); Get (6.1.19 in 2.0 and 2.1, 6.1.25
    // in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Create"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="256"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //       <Sensitive type="Boolean" value="true"/>
    //     </Attributes>
    //   </RequestPayload>
    s.check(
        AREA, "Sensitive", "a sensitive key is not returned in the clear",
        "Create (AES-256, Sensitive true); Create (AES-256); Get of the second, which must work; "
        "Get of the first, which must fail",
        [&](Session& x) { protected_key(x, Tag::Sensitive, true); });
    // [attributes/always-sensitive]
    // A key that was made Sensitive is Always Sensitive.
    // KMIP: Always Sensitive (4.3).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="GetAttributes"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <AttributeReference type="Enumeration" value="AlwaysSensitive"/>
    //   </RequestPayload>
    s.check(
        AREA, "Always Sensitive", "true for a key created sensitive",
        "Create (AES-256, Sensitive true); Get Attributes (Always Sensitive)",
        [&](Session& x) { protected_key(x, Tag::Sensitive, true, Tag::AlwaysSensitive); });
    // [attributes/extractable]
    // Get refuses a key that was made not Extractable, and gives one that was not.
    // KMIP: Extractable (4.23 in 2.0 and 2.1, 4.26 in 3.0); Get (6.1.19 in 2.0 and 2.1, 6.1.25 in
    // 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Create"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="256"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //       <Extractable type="Boolean" value="false"/>
    //     </Attributes>
    //   </RequestPayload>
    s.check(
        AREA, "Extractable", "a key that is not extractable is not returned",
        "Create (AES-256, Extractable false); Create (AES-256); Get of the second, which must "
        "work; Get of the first, which must fail",
        [&](Session& x) { protected_key(x, Tag::Extractable, false); });
    // [attributes/never-extractable]
    // A key that was made not Extractable is Never Extractable.
    // KMIP: Never Extractable (4.33 in 2.0 and 2.1, 4.37 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="GetAttributes"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <AttributeReference type="Enumeration" value="NeverExtractable"/>
    //   </RequestPayload>
    s.check(
        AREA, "Never Extractable", "true for a key created not extractable",
        "Create (AES-256, Extractable false); Get Attributes (Never Extractable)",
        [&](Session& x) { protected_key(x, Tag::Extractable, false, Tag::NeverExtractable); });

    // [attributes/fresh]
    // Fresh is false once a Get has given the key.
    // KMIP: Fresh (4.24 in 2.0 and 2.1, 4.27 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="GetAttributes"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <AttributeReference type="Enumeration" value="Fresh"/>
    //   </RequestPayload>
    s.check(
        AREA, "Fresh", "false once the key has been returned",
        "Create (AES-256); Get; Get Attributes (Fresh)", fresh_after_get);
    // [attributes/usage-limits]
    // A key for two objects encrypts two and refuses the third, and its count goes down.
    // KMIP: Usage Limits (4.52 in 2.0, 4.59 in 2.1, 4.69 in 3.0); Encrypt (6.1.17 in 2.0 and 2.1,
    // 6.1.23 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Create"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="256"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //       <UsageLimits>
    //         <UsageLimitsTotal type="LongInteger" value="2"/>
    //         <UsageLimitsUnit type="Enumeration" value="Object"/>
    //       </UsageLimits>
    //     </Attributes>
    //   </RequestPayload>
    s.check(
        AREA, "Usage Limits", "the count goes down with use",
        "Create (AES-256, Usage Limits: 2 objects); Activate; Encrypt (AES, GCM, "
        "IV/Counter/Nonce: 12 bytes) three times; Get Attributes (Usage Limits)",
        usage_limits_count);
    // [attributes/activation-date]
    // A key made with an Activation Date that is past is Active at once.
    // KMIP: Activation Date (4.1); State (4.50 in 2.0, 4.57 in 2.1, 4.67 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Create"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="256"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //       <ActivationDate type="DateTime" value="2023-11-14T22:13:20+00:00"/>
    //     </Attributes>
    //   </RequestPayload>
    s.check(
        AREA, "Activation Date", "a date in the past at Create makes the key Active",
        "Create (AES-256, Activation Date in the past); Get Attributes (State)",
        activation_date_in_the_past);
}

// ---- The Digest of the keys the server makes: it is calculated on the Key Material (2.1 section
// ---- 4.21, 3.0 section 4.24), and says that two copies are one key.

struct DigestCase {
    const char* variant;
    CryptographicAlgorithm algorithm;
    std::int32_t bits;
    bool is_private;
};

/// The Key Block of the object in what a Get gives.
const Item& block_of_payload(const Item& payload) {
    static const Item none;
    for (const Item& object : payload.children()) {
        if (const Item& block = kit::child(object, Tag::KeyBlock); !block.empty()) {
            return block;
        }
    }
    return none;
}

void digest_of_the_key(Session& s, const DigestCase& of) {
    std::string id;
    if (of.algorithm == CryptographicAlgorithm::AES) {
        id = kit::create_aes(s, of.bits, kit::cipher_usage);
    } else {
        const kit::Pair pair = kit::create_key_pair(
            s,
            {.algorithm = of.algorithm,
             .bits = of.bits,
             .curve = of.algorithm == CryptographicAlgorithm::EC ? RecommendedCurve::P256
                                                                 : RecommendedCurve{},
             .private_usage = CryptographicUsageMask::Sign,
             .public_usage = CryptographicUsageMask::Verify});
        id = of.is_private ? pair.private_id : pair.public_id;
    }
    int compared = 0;
    for (const Item& digest : kit::attributes(s, id, {Tag::Digest})) {
        const auto value = kit::child_bytes(digest, Tag::DigestValue);
        if (digest.tag() != Tag::Digest || !value) {
            continue;
        }
        const auto says =
            kit::given(kit::child_enumeration<KeyFormatType>(digest, Tag::KeyFormatType));
        const Item payload = s.go_raw(
            "Get", GetRequest{.unique_identifier = Id::of(id), .key_format_type = says});
        const Item& block = block_of_payload(payload);
        const Item& material = kit::key_material(block);
        ensure(!material.empty(), "Get returned no Key Material");
        Bytes bytes;
        if (material.type() == ItemType::ByteString) {
            const auto found = *material.as_bytes();
            bytes.assign(found.begin(), found.end());
        } else {
            // A structure: of its TTLV.
            bytes = material.encode(Encoding::Ttlv);
        }
        const auto hash =
            kit::child_enumeration<HashingAlgorithm>(digest, Tag::HashingAlgorithm);
        const auto right = attempt(s, local_hashed, hash, bytes);
        if (!right) {
            continue;
        }
        ensure(*value == *right, [&] {
            const auto format =
                kit::given(kit::child_enumeration<KeyFormatType>(block, Tag::KeyFormatType));
            return std::format(
                "the Digest is not the {} of the Key Material in {}, and says that it is of {}",
                to_string(hash), format ? to_string(*format) : "no format",
                says ? to_string(*says) : "no format");
        });
        compared++;
    }
    if (compared == 0) {
        throw Fail::not_run("the server gives no Digest that can be compared");
    }
}

void digests(Session& s) {
    const DigestCase cases[] = {
        {"AES-256", CryptographicAlgorithm::AES, 256, false},
        {"RSA-2048, the private key", CryptographicAlgorithm::RSA, 2048, true},
        {"RSA-2048, the public key", CryptographicAlgorithm::RSA, 2048, false},
        {"EC P-256, the private key", CryptographicAlgorithm::EC, 256, true},
        {"EC P-256, the public key", CryptographicAlgorithm::EC, 256, false}};
    for (const DigestCase& of : cases) {
        // [attributes/digest-of-the-key-material]
        // The Digest that the server says of a key is the hash of its Key Material in the format
        // that the Digest names.
        // It makes 5 checks: AES-256 | RSA-2048, the private key | RSA-2048, the public key | EC
        // P-256, the private key | and more.
        // KMIP: Digest (4.21 in 2.0 and 2.1, 4.24 in 3.0).
        // It sends, in KMIP 2.1, for AES-256:
        //   <Operation type="Enumeration" value="GetAttributes"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <AttributeReference type="Enumeration" value="Digest"/>
        //   </RequestPayload>
        s.check(
            AREA, "Digest: of the Key Material", of.variant,
            std::format(
                "{}; Get Attributes (Digest); Get in the format the Digest says; the hash of its "
                "Key Material with OpenSSL",
                of.algorithm == CryptographicAlgorithm::AES ? "Create" : "Create Key Pair"),
            [&](Session& x) { digest_of_the_key(x, of); });
    }
}

} // namespace

} // namespace kmipkit::verify

void checks_attributes(session* raw) {
    using namespace kmipkit::verify;
    Session s(raw);
    set_by_the_client(s);
    set_by_the_server(s);
    special_cases(s);
    digests(s);
}
