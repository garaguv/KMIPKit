/*
 * What a product adds to KMIP, the one that --vendor names: here what no other
 * check is near to. The rows of its algorithms are where those of KMIP are, in
 * checks_algorithms.c, checks_objects.c and checks_operations.c. The cases in
 * files (docs/vendor-cases.md) are played only by the program in Rust.
 *
 * The counterpart of verifications/rust/src/checks/vendor.rs: the same checks,
 * in the same order, with the same rows, variants and texts.
 */

#include "checks.h"

static bool opaque_of_the_vendor(session *s, const void *argument)
{
    (void)argument;
    kmip_bytes value = kit_bytes(s, 21, 100);
    kmip_item *object = keep_item(s, kmip_item_structure(KMIP_TAG_OPAQUE_OBJECT));
    kmip_item_add(object, kmip_item_enumeration(KMIP_TAG_OPAQUE_DATA_TYPE,
                                                KMIP_COSMIAN_OPAQUE_DATA_TYPE_VENDOR));
    kmip_item_add(object, kmip_item_bytes(KMIP_TAG_OPAQUE_DATA_VALUE, value.data, value.len));
    const char *id = NULL;
    const kmip_item *got = NULL;
    if (!kit_register(s, object, NULL, &id) || !kit_get(s, id, &got)) {
        return false;
    }
    return ensure(s,
                  kmip_item_tag(got) == KMIP_TAG_OPAQUE_OBJECT &&
                      child_enumeration(got, KMIP_TAG_OPAQUE_DATA_TYPE) ==
                          KMIP_COSMIAN_OPAQUE_DATA_TYPE_VENDOR &&
                      bytes_equal(child_bytes(got, KMIP_TAG_OPAQUE_DATA_VALUE), value),
                  "Get returned %s", kit_describe(s, got));
}

typedef struct vendor_curve {
    const char *variant;
    uint32_t algorithm;
    int32_t bits;
    uint32_t curve;
} vendor_curve;

static bool curve_of_the_vendor(session *s, const void *argument)
{
    const vendor_curve *wanted = argument;
    const char *private_id = NULL, *public_id = NULL;
    if (!kit_key_pair(s, wanted->algorithm, wanted->bits, 0, KMIP_CRYPTOGRAPHIC_USAGE_MASK_SIGN,
                      KMIP_CRYPTOGRAPHIC_USAGE_MASK_VERIFY, &private_id, &public_id)) {
        return false;
    }
    const uint32_t tag = KMIP_TAG_CRYPTOGRAPHIC_DOMAIN_PARAMETERS;
    item_array found;
    if (!kit_attributes(s, public_id, &tag, 1, &found)) {
        return false;
    }
    uint32_t curve = 0;
    for (size_t i = 0; i < found.count && curve == 0; i++) {
        if (kmip_item_tag(found.items[i]) == tag) {
            curve = child_enumeration(found.items[i], KMIP_TAG_RECOMMENDED_CURVE);
        }
    }
    return ensure(s, curve != 0, "the public key has no Recommended Curve") &&
           ensure(s, curve == wanted->curve, "the Recommended Curve is 0x%08X", (unsigned)curve);
}

void checks_vendor(session *s)
{
    check(s, AREA_VENDOR_COSMIAN, "Opaque Data Type: Vendor", "100 bytes",
          "Register (Opaque Object, Opaque Data Type 0x80123456); Get", opaque_of_the_vendor,
          NULL);
    static const vendor_curve CURVES[] = {
        {"Ed25519", KMIP_CRYPTOGRAPHIC_ALGORITHM_ED25519, 256,
         KMIP_COSMIAN_RECOMMENDED_CURVE_CURVE_ED25519},
        {"Ed448", KMIP_CRYPTOGRAPHIC_ALGORITHM_ED448, 456,
         KMIP_COSMIAN_RECOMMENDED_CURVE_CURVE_ED448},
    };
    for (size_t i = 0; i < sizeof CURVES / sizeof CURVES[0]; i++) {
        check(s, AREA_VENDOR_COSMIAN, "Recommended Curve: Curve Ed25519 and Curve Ed448",
              CURVES[i].variant,
              "Create Key Pair; Get Attributes (Cryptographic Domain Parameters) of the public key",
              curve_of_the_vendor, &CURVES[i]);
    }

    static const char *const CASES[] = {"Those of the product", "Those of --vendor-cases"};
    for (size_t i = 0; i < sizeof CASES / sizeof CASES[0]; i++) {
        not_run(s, AREA_VENDOR_CASES, CASES[i], "every case", "the requests of the cases",
                "only the program in Rust");
    }
}
