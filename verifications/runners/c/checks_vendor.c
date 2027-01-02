/*
 * What a product adds to KMIP, the one that --vendor names: here what no other
 * check is near to. The rows of its algorithms are where those of KMIP are, in
 * checks_algorithms.c, checks_objects.c and checks_operations.c. The cases in
 * files (docs/vendor-cases.md) are played only by the program in Rust.
 *
 * The counterpart of verifications/runners/rust/src/checks/vendor.rs: the same checks,
 * in the same order, with the same rows, variants and texts.
 */

#include "checks.h"

/* The tag of Cosmian KMS with this value: a JSON array of texts. */
static kmip_item *tag_attribute(session *s, const char *tag)
{
    return keep_item(s, kmip_item_vendor_attribute(
                            KMIP_COSMIAN_VENDOR_IDENTIFICATION, KMIP_COSMIAN_ATTRIBUTE_TAG,
                            kmip_item_text(KMIP_TAG_ATTRIBUTE_VALUE,
                                           keep_format(s, "[\"%s\"]", tag))));
}

static const kmip_item *tag_reference(session *s)
{
    return keep_item(s, kmip_item_vendor_attribute_reference(KMIP_COSMIAN_VENDOR_IDENTIFICATION,
                                                             KMIP_COSMIAN_ATTRIBUTE_TAG));
}

/* A new key with a tag that no other object has, and the tag. */
static bool tagged(session *s, const char **id, const char **tag)
{
    *tag = new_name(s);
    if (!kit_create_aes(s, 256, KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT |
                                    KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT, id)) {
        return false;
    }
    kmip_add_attribute_request request = KMIP_ADD_ATTRIBUTE_REQUEST_INIT;
    request.unique_identifier.text = *id;
    request.new_attribute = tag_attribute(s, *tag);
    kmip_add_attribute_response added = KMIP_ADD_ATTRIBUTE_RESPONSE_INIT;
    return GO(s, "Add Attribute", kmip_add_attribute, &request, &added);
}

/* The tag of an object as the server gives it; "" if it has none. */
static bool tag_of(session *s, const char *id, const char **read)
{
    const kmip_item *reference = tag_reference(s);
    kmip_get_attributes_request request = KMIP_GET_ATTRIBUTES_REQUEST_INIT;
    request.unique_identifier.text = id;
    request.attribute_references.items = &reference;
    request.attribute_references.count = 1;
    kmip_get_attributes_response answer = KMIP_GET_ATTRIBUTES_RESPONSE_INIT;
    if (!GO(s, "Get Attributes", kmip_get_attributes, &request, &answer)) {
        return false;
    }
    kmip_bytes text = kmip_item_get_text(kmip_attributes_get_vendor_attribute(
        answer.attributes, KMIP_COSMIAN_VENDOR_IDENTIFICATION, KMIP_COSMIAN_ATTRIBUTE_TAG));
    *read = keep_format(s, "%.*s", (int)text.len, text.data != NULL ? (const char *)text.data : "");
    return true;
}

static bool with_the_tag(session *s, const char *tag, kmip_locate_response *found)
{
    kmip_attributes *wanted = keep_attributes(s);
    kmip_attributes_add_item(wanted, kmip_item_clone(tag_attribute(s, tag)));
    return locate(s, wanted, NULL, NULL, found);
}

static bool tag_set(session *s, const void *argument)
{
    (void)argument;
    const char *id = NULL, *tag = NULL, *read = NULL;
    if (!tagged(s, &id, &tag) || !tag_of(s, id, &read) ||
        !ensure(s, strstr(read, tag) != NULL, "Get Attributes returned %s, without the tag %s",
                read, tag)) {
        return false;
    }
    kmip_locate_response found = KMIP_LOCATE_RESPONSE_INIT;
    return with_the_tag(s, tag, &found) &&
           ensure(s,
                  found.unique_identifiers.count == 1 &&
                      strcmp(found.unique_identifiers.items[0].text, id) == 0,
                  "Locate by the tag found %zu objects, and not the key alone",
                  found.unique_identifiers.count);
}

static bool tag_deleted(session *s, const void *argument)
{
    (void)argument;
    const char *id = NULL, *tag = NULL, *read = NULL;
    if (!tagged(s, &id, &tag)) {
        return false;
    }
    kmip_delete_attribute_request request = KMIP_DELETE_ATTRIBUTE_REQUEST_INIT;
    request.unique_identifier.text = id;
    request.attribute_reference = tag_reference(s);
    kmip_delete_attribute_response deleted = KMIP_DELETE_ATTRIBUTE_RESPONSE_INIT;
    if (!GO(s, "Delete Attribute", kmip_delete_attribute, &request, &deleted) ||
        !tag_of(s, id, &read) ||
        !ensure(s, strstr(read, tag) == NULL, "Get Attributes returned %s after Delete Attribute",
                read)) {
        return false;
    }
    kmip_locate_response found = KMIP_LOCATE_RESPONSE_INIT;
    return with_the_tag(s, tag, &found) &&
           ensure(s, found.unique_identifiers.count == 0,
                  "Locate by the tag finds the key after Delete Attribute");
}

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
    /* [vendor-cosmian/vendor-attribute-tag/set-read-and-located]
     * The tag of Cosmian KMS is an attribute of a vendor: it is written, read by its name, and
     * Locate finds the key by its value.
     * KMIP: Vendor Attribute (4.53 in 2.0, 4.60 in 2.1, 4.70 in 3.0); Locate (6.1.27 in 2.0, 6.1.28
     * in 2.1, 6.1.34 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="AddAttribute"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <NewAttribute>
     *       <Attribute>
     *         <VendorIdentification type="TextString" value="cosmian"/>
     *         <AttributeName type="TextString" value="tag"/>
     *         <AttributeValue type="TextString" value="[&quot;$NAME_0&quot;]"/>
     *       </Attribute>
     *     </NewAttribute>
     *   </RequestPayload> */
    check(s, AREA_VENDOR_COSMIAN, "Vendor Attribute: tag", "set, read and located by",
          "Create (AES-256); Add Attribute (the Vendor Attribute); Get Attributes, by its "
          "name; Locate, by its value, which must find the key and nothing else",
          tag_set, NULL);
    /* [vendor-cosmian/vendor-attribute-tag/deleted]
     * The tag of Cosmian KMS is deleted by its name: it is not read any more, and Locate finds
     * nothing by it.
     * KMIP: Vendor Attribute (4.53 in 2.0, 4.60 in 2.1, 4.70 in 3.0); Delete Attribute (6.1.13 in
     * 2.0 and 2.1, 6.1.18 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="DeleteAttribute"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <AttributeReference>
     *       <VendorIdentification type="TextString" value="cosmian"/>
     *       <AttributeName type="TextString" value="tag"/>
     *     </AttributeReference>
     *   </RequestPayload> */
    check(s, AREA_VENDOR_COSMIAN, "Vendor Attribute: tag", "deleted",
          "Create (AES-256); Add Attribute (the Vendor Attribute); Delete Attribute, by its "
          "name; Get Attributes, by its name, and Locate, by its value, which must find "
          "nothing",
          tag_deleted, NULL);
    /* [vendor-cosmian/opaque-data-type-vendor]
     * An object with the type of opaque data of Cosmian KMS is given back the same.
     * KMIP: Opaque Object (2.3 in 2.0 and 2.1, 2.2.3 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Register"/>
     *   <RequestPayload>
     *     <ObjectType type="Enumeration" value="OpaqueObject"/>
     *     <Attributes>
     *       <Name>
     *         <NameValue type="TextString" value="$NAME_0"/>
     *         <NameType type="Enumeration" value="UninterpretedTextString"/>
     *       </Name>
     *     </Attributes>
     *     <OpaqueObject>
     *       <OpaqueDataType type="Enumeration" value="0x80123456"/>
     *       <OpaqueDataValue type="ByteString" value="(100 bytes)"/>
     *     </OpaqueObject>
     *   </RequestPayload> */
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
        /* [vendor-cosmian/curve]
         * The public key says the curve of the pair, with the value that Cosmian KMS adds to those
         * of KMIP.
         * It makes 2 checks: Ed25519 | Ed448.
         * KMIP: Cryptographic Domain Parameters (4.14 in 2.0 and 2.1, 4.16 in 3.0); Recommended
         * Curve Enumeration (11.44 in 2.0, 11.45 in 2.1, 11.47 in 3.0).
         * It sends, in KMIP 2.1, for Ed25519:
         *   <Operation type="Enumeration" value="GetAttributes"/>
         *   <RequestPayload>
         *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
         *     <AttributeReference type="Enumeration" value="CryptographicDomainParameters"/>
         *   </RequestPayload> */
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
