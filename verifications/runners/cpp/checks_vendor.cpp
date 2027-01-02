/*
 * What a product adds to KMIP, the one that --vendor names: here what no other
 * check is near to. The rows of its algorithms are where those of KMIP are, in
 * checks_algorithms.cpp, checks_objects.cpp and checks_operations.cpp. The cases
 * in files (docs/vendor-cases.md) are played only by the program in Rust.
 *
 * The counterpart of ../rust/src/checks/vendor.rs: the same checks, in the same
 * order, with the same rows, variants and texts.
 */

#include "checks.hpp"

namespace kmipkit::verify {

namespace {

constexpr auto TAG = vendors::cosmian::Attribute::Tag;

/// Its value: a JSON array of texts.
std::string json(const std::string& tag) { return "[\"" + tag + "\"]"; }

struct Tagged {
    std::string id;
    std::string tag;
};

/// A new key with a tag that no other object has.
Tagged tagged(Session& s) {
    const std::string tag = s.name();
    const std::string id = kit::create_aes(s, 256, kit::cipher_usage);
    s.go(
        "Add Attribute",
        AddAttributeRequest{
            .unique_identifier = Id::of(id),
            .new_attribute = Structures::vendor_attribute(TAG, json(tag))});
    return {id, tag};
}

/// The tag of an object as the server gives it; empty if it has none.
std::string tag_of(Session& s, const std::string& id) {
    const auto answer = s.go(
        "Get Attributes",
        GetAttributesRequest{
            .unique_identifier = Id::of(id),
            .attribute_references = {Structures::attribute_reference(TAG)}});
    const Item* value = answer.attributes.vendor_attribute(TAG);
    return value == nullptr ? std::string{} : std::string(value->as_text().value_or(""));
}

std::vector<Id> with_the_tag(Session& s, const std::string& tag) {
    return locate(s, Attributes{}.vendor_attribute(TAG, json(tag))).unique_identifiers;
}

void tag_set(Session& s) {
    const Tagged key = tagged(s);
    const std::string read = tag_of(s, key.id);
    ensure(read.find(key.tag) != std::string::npos, [&] {
        return std::format("Get Attributes returned {}, without the tag {}", read, key.tag);
    });
    const auto found = with_the_tag(s, key.tag);
    ensure(found.size() == 1 && found[0].text == key.id, [&] {
        return std::format(
            "Locate by the tag found {} objects, and not the key alone", found.size());
    });
}

void tag_deleted(Session& s) {
    const Tagged key = tagged(s);
    s.go(
        "Delete Attribute",
        DeleteAttributeRequest{
            .unique_identifier = Id::of(key.id),
            .attribute_reference = Structures::attribute_reference(TAG)});
    const std::string read = tag_of(s, key.id);
    ensure(read.find(key.tag) == std::string::npos, [&] {
        return std::format("Get Attributes returned {} after Delete Attribute", read);
    });
    ensure(
        with_the_tag(s, key.tag).empty(), "Locate by the tag finds the key after Delete Attribute");
}

void opaque_of_the_vendor(Session& s) {
    constexpr std::uint32_t type = vendors::cosmian::OpaqueDataType::Vendor;
    const auto value = kit::bytes(21, 100);
    const Item object = Item::structure(
        Tag::OpaqueObject,
        {Item::enumeration(Tag::OpaqueDataType, type), Item::bytes(Tag::OpaqueDataValue, value)});
    const Item got = kit::get(s, kit::register_object(s, object, {}));
    ensure(
        !got.empty() && got.tag() == Tag::OpaqueObject &&
            kit::child_enumeration<std::uint32_t>(got, Tag::OpaqueDataType) == type &&
            kit::same(kit::child_bytes(got, Tag::OpaqueDataValue), value),
        [&] { return "Get returned " + kit::describe(got); });
}

void curve_of_the_vendor(
    Session& s, CryptographicAlgorithm algorithm, std::int32_t bits, RecommendedCurve wanted) {
    const kit::Pair pair = kit::key_pair(
        s,
        {.algorithm = algorithm,
         .bits = bits,
         .private_usage = CryptographicUsageMask::Sign,
         .public_usage = CryptographicUsageMask::Verify});
    const Item domain = kit::attribute(s, pair.public_id, Tag::CryptographicDomainParameters);
    const auto curve = domain.empty()
        ? RecommendedCurve{}
        : kit::child_enumeration<RecommendedCurve>(domain, Tag::RecommendedCurve);
    ensure(kit::given(curve).has_value(), "the public key has no Recommended Curve");
    ensure(curve == wanted, [&] {
        return std::format("the Recommended Curve is 0x{:08X}", to_raw(curve));
    });
}

void of_cosmian(Session& s) {
    // [vendor-cosmian/vendor-attribute-tag/set-read-and-located]
    // The tag of Cosmian KMS is an attribute of a vendor: it is written, read by its name, and
    // Locate finds the key by its value.
    // KMIP: Vendor Attribute (4.53 in 2.0, 4.60 in 2.1, 4.70 in 3.0); Locate (6.1.27 in 2.0, 6.1.28
    // in 2.1, 6.1.34 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="AddAttribute"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <NewAttribute>
    //       <Attribute>
    //         <VendorIdentification type="TextString" value="cosmian"/>
    //         <AttributeName type="TextString" value="tag"/>
    //         <AttributeValue type="TextString" value="[&quot;$NAME_0&quot;]"/>
    //       </Attribute>
    //     </NewAttribute>
    //   </RequestPayload>
    s.check(
        AREA_VENDOR_COSMIAN, "Vendor Attribute: tag", "set, read and located by",
        "Create (AES-256); Add Attribute (the Vendor Attribute); Get Attributes, by its "
        "name; Locate, by its value, which must find the key and nothing else",
        tag_set);
    // [vendor-cosmian/vendor-attribute-tag/deleted]
    // The tag of Cosmian KMS is deleted by its name: it is not read any more, and Locate finds
    // nothing by it.
    // KMIP: Vendor Attribute (4.53 in 2.0, 4.60 in 2.1, 4.70 in 3.0); Delete Attribute (6.1.13 in
    // 2.0 and 2.1, 6.1.18 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="DeleteAttribute"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <AttributeReference>
    //       <VendorIdentification type="TextString" value="cosmian"/>
    //       <AttributeName type="TextString" value="tag"/>
    //     </AttributeReference>
    //   </RequestPayload>
    s.check(
        AREA_VENDOR_COSMIAN, "Vendor Attribute: tag", "deleted",
        "Create (AES-256); Add Attribute (the Vendor Attribute); Delete Attribute, by "
        "its name; Get Attributes, by its name, and Locate, by its value, which must "
        "find nothing",
        tag_deleted);
    // [vendor-cosmian/opaque-data-type-vendor]
    // An object with the type of opaque data of Cosmian KMS is given back the same.
    // KMIP: Opaque Object (2.3 in 2.0 and 2.1, 2.2.3 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Register"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="OpaqueObject"/>
    //     <Attributes>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </Attributes>
    //     <OpaqueObject>
    //       <OpaqueDataType type="Enumeration" value="0x80123456"/>
    //       <OpaqueDataValue type="ByteString" value="(100 bytes)"/>
    //     </OpaqueObject>
    //   </RequestPayload>
    s.check(
        AREA_VENDOR_COSMIAN, "Opaque Data Type: Vendor", "100 bytes",
        "Register (Opaque Object, Opaque Data Type 0x80123456); Get", opaque_of_the_vendor);
    struct Curve {
        std::string variant;
        CryptographicAlgorithm algorithm;
        std::int32_t bits;
        RecommendedCurve curve;
    };
    const Curve curves[] = {
        {"Ed25519", CryptographicAlgorithm::Ed25519, 256,
         vendors::cosmian::RecommendedCurve::CurveEd25519},
        {"Ed448", CryptographicAlgorithm::Ed448, 456,
         vendors::cosmian::RecommendedCurve::CurveEd448}};
    for (const Curve& wanted : curves) {
        // [vendor-cosmian/curve]
        // The public key says the curve of the pair, with the value that Cosmian KMS adds to those
        // of KMIP.
        // It makes 2 checks: Ed25519 | Ed448.
        // KMIP: Cryptographic Domain Parameters (4.14 in 2.0 and 2.1, 4.16 in 3.0); Recommended
        // Curve Enumeration (11.44 in 2.0, 11.45 in 2.1, 11.47 in 3.0).
        // It sends, in KMIP 2.1, for Ed25519:
        //   <Operation type="Enumeration" value="GetAttributes"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <AttributeReference type="Enumeration" value="CryptographicDomainParameters"/>
        //   </RequestPayload>
        s.check(
            AREA_VENDOR_COSMIAN, "Recommended Curve: Curve Ed25519 and Curve Ed448",
            wanted.variant,
            "Create Key Pair; Get Attributes (Cryptographic Domain Parameters) of the public key",
            [&](Session& x) {
                curve_of_the_vendor(x, wanted.algorithm, wanted.bits, wanted.curve);
            });
    }
}

} // namespace

} // namespace kmipkit::verify

void checks_vendor(session* raw) {
    using namespace kmipkit::verify;
    Session s(raw);
    of_cosmian(s);
    for (const char* row : {"Those of the product", "Those of --vendor-cases"}) {
        s.not_run(
            AREA_VENDOR_CASES, row, "every case", "the requests of the cases",
            "only the program in Rust");
    }
}
