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
