/*
 * Attributes: for each one the server says it supports, whether a client
 * can set it, read it back and find objects by it, or, for the ones only
 * the server sets, whether the server sets it.
 *
 * The counterpart of verifications/runners/rust/src/checks/attributes.rs.
 *
 * An attribute is an item here (a tag, a type and a value or other items
 * inside), where the Rust library has a type for each: the tables below say
 * how to build each item, and two attributes are the same if their items
 * are.
 */

#include <stdlib.h>
#include <string.h>

#include "checks.h"

#define AREA AREA_ATTRIBUTE

/* A date far in the future: 1 January 2100. */
#define LATER INT64_C(4102444800)
/* A date in the past: 14 November 2023. */
#define EARLIER INT64_C(1700000000)

#define CERTIFICATE_NAME "kmipkit-interop-attributes"

/* An extension value: the standard defines no Opaque Data Type. */
#define OPAQUE_DATA_TYPE 0x80000001u

/* ---- Reading attributes ---------------------------------------------------- */

/* How to ask for an attribute: by its tag, or, for a vendor attribute, by
 * the vendor and the name. Kept by the session. */
static const kmip_item *reference_to(session *s, const kmip_item *attribute)
{
    if (kmip_item_tag(attribute) != KMIP_TAG_ATTRIBUTE) {
        return keep_item(s, make_reference(kmip_item_tag(attribute)));
    }
    kmip_item *reference = keep_item(s, kmip_item_structure(KMIP_TAG_ATTRIBUTE_REFERENCE));
    kmip_item_add(reference,
                  kmip_item_clone(kmip_item_child(attribute, KMIP_TAG_VENDOR_IDENTIFICATION)));
    kmip_item_add(reference, kmip_item_clone(kmip_item_child(attribute, KMIP_TAG_ATTRIBUTE_NAME)));
    return reference;
}

/* The request of Get Attributes for one attribute. */
static kmip_get_attributes_request request_for(session *s, const char *id,
                                               const kmip_item *reference)
{
    const kmip_item **references = keep_new(s, sizeof *references);
    references[0] = reference;
    kmip_get_attributes_request request = KMIP_GET_ATTRIBUTES_REQUEST_INIT;
    request.unique_identifier.text = id;
    request.attribute_references.items = references;
    request.attribute_references.count = 1;
    return request;
}

/* Get Attributes: what the server returns for one reference. */
static bool read_attribute(session *s, const char *id, const kmip_item *reference,
                           item_array *found)
{
    kmip_get_attributes_request request = request_for(s, id, reference);
    kmip_get_attributes_response answer = KMIP_GET_ATTRIBUTES_RESPONSE_INIT;
    if (!GO(s, "Get Attributes", kmip_get_attributes, &request, &answer)) {
        return false;
    }
    *found = kit_attribute_array(s, answer.attributes);
    return true;
}

/* Whether the object has the attribute with the value the client gave it.
 * The server may add what it computes (the count of Usage Limits). */
static bool has(item_array found, const kmip_item *expected)
{
    if (kmip_item_tag(expected) == KMIP_TAG_PROTECTION_STORAGE_MASK) {
        /* KMIP 3.0, 4.50: the attribute records which of the requested
         * values were used, so any of them, and only them. */
        int32_t asked = 0;
        if (!kmip_item_get_integer(expected, &asked)) {
            return items_contain(found, expected);
        }
        for (size_t i = 0; i < found.count; i++) {
            int32_t mask = 0;
            if (kmip_item_tag(found.items[i]) == KMIP_TAG_PROTECTION_STORAGE_MASK &&
                kmip_item_get_integer(found.items[i], &mask) && mask != 0 &&
                (mask & asked) == mask) {
                return true;
            }
        }
        return false;
    }
    if (kmip_item_tag(expected) != KMIP_TAG_USAGE_LIMITS) {
        return items_contain(found, expected);
    }
    for (size_t i = 0; i < found.count; i++) {
        const kmip_item *limits = found.items[i];
        if (kmip_item_tag(limits) == KMIP_TAG_USAGE_LIMITS &&
            item_equal(kmip_item_child(limits, KMIP_TAG_USAGE_LIMITS_TOTAL),
                       kmip_item_child(expected, KMIP_TAG_USAGE_LIMITS_TOTAL)) &&
            item_equal(kmip_item_child(limits, KMIP_TAG_USAGE_LIMITS_UNIT),
                       kmip_item_child(expected, KMIP_TAG_USAGE_LIMITS_UNIT))) {
            return true;
        }
    }
    return false;
}

static bool expect_attribute(session *s, const char *id, const kmip_item *expected)
{
    const kmip_item *reference = reference_to(s, expected);
    item_array found;
    if (!read_attribute(s, id, reference, &found)) {
        if (was_library_error(s)) {
            /* The library cannot read the response: say whether the value
             * is there, for the report, and keep the failure (the first
             * failure of an attempt is the one that counts, so reading again
             * does not change it). */
            kmip_get_attributes_request request = request_for(s, id, reference);
            const kmip_item *payload = NULL;
            if (kit_send_tolerant(s, "Get Attributes", KMIP_OPERATION_GET_ATTRIBUTES, &request,
                                  &payload)) {
                const kmip_item *attributes = kmip_item_child(payload, KMIP_TAG_ATTRIBUTES);
                item_array by_hand = {NULL, kmip_item_count(attributes)};
                by_hand.items = keep_new(s, by_hand.count * sizeof *by_hand.items);
                for (size_t i = 0; i < by_hand.count; i++) {
                    by_hand.items[i] = kmip_item_at(attributes, i);
                }
                note(s, "read by hand, accepting the server's encoding, the value is %s",
                     has(by_hand, expected) ? "the one that was set" : "another");
            }
        }
        return false;
    }
    if (found.count == 0) {
        return fail_wrong(s, "Get Attributes does not return the attribute");
    }
    return ensure(s, has(found, expected), "Get Attributes returns %s", items_line(s, found));
}

/* Create: an AES-256 key with this attribute. */
static bool create_with(session *s, const kmip_item *attribute, const char **id)
{
    kmip_attributes *attributes = keep_attributes(s);
    kmip_attributes_add_enumeration(attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                    KMIP_CRYPTOGRAPHIC_ALGORITHM_AES);
    kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256);
    /* The server sets the Protection Storage Mask (KMIP 2.1, 4.44): the client
     * says in Protection Storage Masks which it takes, here each one of these. */
    static const uint32_t MASKS[] = {KMIP_PROTECTION_STORAGE_MASK_SOFTWARE,
                                     KMIP_PROTECTION_STORAGE_MASK_HARDWARE};
    kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
    if (kmip_item_tag(attribute) == KMIP_TAG_PROTECTION_STORAGE_MASK) {
        request.protection_storage_masks.items = MASKS;
        request.protection_storage_masks.count = sizeof MASKS / sizeof MASKS[0];
    } else {
        kmip_attributes_add_item(attributes, kmip_item_clone(attribute));
    }
    /* A key has one Cryptographic Usage Mask: the one being tried, if that
     * is the attribute. */
    if (kmip_item_tag(attribute) != KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK) {
        kmip_attributes_add_mask(attributes, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK, CIPHER_USAGE);
    }
    request.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    request.attributes = attributes;
    kmip_create_response created = KMIP_CREATE_RESPONSE_INIT;
    if (!GO(s, "Create", kmip_create, &request, &created)) {
        return false;
    }
    track(s, created.unique_identifier.text);
    *id = created.unique_identifier.text;
    return true;
}

/* "None" or "Some(...)": how the Rust verifier prints an attribute that may
 * not be there. */
static const char *optional_line(session *s, const kmip_item *attribute)
{
    return attribute == NULL ? "None" : keep_format(s, "Some(%s)", item_line(s, attribute));
}

/* ---- Attributes a client sets ------------------------------------------------ */

/* What kind of value an attribute of the table has. */
typedef enum value_kind {
    VALUE_DATE,        /* `number`: seconds since 1970 */
    VALUE_TEXT,        /* `text` */
    VALUE_BOOLEAN,     /* `number`: 0 or 1 */
    VALUE_ENUMERATION, /* `number` */
    VALUE_INTERVAL,    /* `number`: seconds */
    VALUE_MASK,        /* `number`: the bits */
    VALUE_BUILT        /* a structure: `build` makes it */
} value_kind;

/* When a client may set an attribute. */
typedef enum settable {
    ALWAYS, /* when the object is created and later */
    /* Only when the object is created. Its rules say "Modifiable by client:
     * No", and a server may count an Add Attribute as a change of the value
     * it set itself ("The server policy MAY further restrict these attribute
     * characteristics", Spec 2.1, Attributes). */
    AT_CREATION
} settable;

typedef struct client_attribute {
    const char *row;
    /* The attribute as the Rust verifier prints it: the report lists what
     * was sent with it, and both reports are to say the same. */
    const char *printed;
    uint32_t tag;
    value_kind kind;
    int64_t number;
    const char *text;
    /* Makes the item, which nobody owns yet (VALUE_BUILT). */
    kmip_item *(*build)(session *s);
    settable settable;
} client_attribute;

static kmip_item *build_alternative_name(session *s)
{
    (void)s;
    kmip_item *name = kmip_item_structure(KMIP_TAG_ALTERNATIVE_NAME);
    kmip_item_add(name,
                  kmip_item_text(KMIP_TAG_ALTERNATIVE_NAME_VALUE, "kmipkit-interop-alternative"));
    kmip_item_add(name,
                  kmip_item_enumeration(KMIP_TAG_ALTERNATIVE_NAME_TYPE,
                                        KMIP_ALTERNATIVE_NAME_TYPE_UNINTERPRETED_TEXT_STRING));
    return name;
}

static kmip_item *build_application_information(session *s)
{
    (void)s;
    kmip_item *information = kmip_item_structure(KMIP_TAG_APPLICATION_SPECIFIC_INFORMATION);
    kmip_item_add(information, kmip_item_text(KMIP_TAG_APPLICATION_NAMESPACE, "kmipkit-interop"));
    kmip_item_add(information, kmip_item_text(KMIP_TAG_APPLICATION_DATA, "application data"));
    return information;
}

static kmip_item *build_parameters(session *s)
{
    (void)s;
    crypto_parameters parameters = {0};
    parameters.block_cipher_mode = KMIP_BLOCK_CIPHER_MODE_CBC;
    parameters.padding_method = KMIP_PADDING_METHOD_PKCS5;
    return make_parameters(&parameters);
}

static kmip_item *build_link(session *s)
{
    return make_link(s, KMIP_LINK_TYPE_PARENT_LINK, "kmipkit-interop-parent");
}

static kmip_item *build_name(session *s)
{
    (void)s;
    return make_name("kmipkit-interop-named");
}

static kmip_item *rotate_name(session *s, const char *value)
{
    /* A structure with a value and a type in KMIP 2.x, like Name; KMIP 3.0
     * made it a Text String. */
    if (session_version(s) == KMIP_VERSION_3_0) {
        return kmip_item_text(KMIP_TAG_ROTATE_NAME, value);
    }
    kmip_item *name = kmip_item_structure(KMIP_TAG_ROTATE_NAME);
    kmip_item_add(name, kmip_item_text(KMIP_TAG_ROTATE_NAME_VALUE, value));
    kmip_item_add(name, kmip_item_enumeration(KMIP_TAG_ROTATE_NAME_TYPE,
                                              KMIP_ROTATE_NAME_TYPE_UNINTERPRETED_TEXT_STRING));
    return name;
}

static kmip_item *build_rotate_name(session *s)
{
    return rotate_name(s, "kmipkit-interop-rotated");
}

/* Usage Limits of `total` objects, with no count: the server keeps it. */
static kmip_item *make_usage_limits(int64_t total)
{
    kmip_item *limits = kmip_item_structure(KMIP_TAG_USAGE_LIMITS);
    kmip_item_add(limits, kmip_item_long_integer(KMIP_TAG_USAGE_LIMITS_TOTAL, total));
    kmip_item_add(limits,
                  kmip_item_enumeration(KMIP_TAG_USAGE_LIMITS_UNIT, KMIP_USAGE_LIMITS_UNIT_OBJECT));
    return limits;
}

static kmip_item *build_usage_limits(session *s)
{
    (void)s;
    return make_usage_limits(1000);
}

static kmip_item *build_vendor_attribute(session *s)
{
    (void)s;
    kmip_item *attribute = kmip_item_structure(KMIP_TAG_ATTRIBUTE);
    kmip_item_add(attribute, kmip_item_text(KMIP_TAG_VENDOR_IDENTIFICATION, "kmipkit"));
    kmip_item_add(attribute, kmip_item_text(KMIP_TAG_ATTRIBUTE_NAME, "interop"));
    kmip_item_add(attribute, kmip_item_text(KMIP_TAG_ATTRIBUTE_VALUE, "a vendor value"));
    return attribute;
}

static const client_attribute CLIENT_ATTRIBUTES[] = {
    {.row = "Activation Date",
     .printed = "ActivationDate(4102444800)",
     .tag = KMIP_TAG_ACTIVATION_DATE,
     .kind = VALUE_DATE,
     .number = LATER,
     .settable = ALWAYS},
    {.row = "Alternative Name",
     .printed = "AlternativeName(AlternativeName { value: \"kmipkit-interop-alternative\", "
                "name_type: UninterpretedTextString })",
     .tag = KMIP_TAG_ALTERNATIVE_NAME,
     .kind = VALUE_BUILT,
     .build = build_alternative_name,
     .settable = ALWAYS},
    {.row = "Application Specific Information",
     .printed = "ApplicationSpecificInformation(ApplicationSpecificInformation { namespace: "
                "\"kmipkit-interop\", data: Some(\"application data\") })",
     .tag = KMIP_TAG_APPLICATION_SPECIFIC_INFORMATION,
     .kind = VALUE_BUILT,
     .build = build_application_information,
     .settable = ALWAYS},
    {.row = "Comment",
     .printed = "Comment(\"a comment by kmipkit-interop\")",
     .tag = KMIP_TAG_COMMENT,
     .kind = VALUE_TEXT,
     .text = "a comment by kmipkit-interop",
     .settable = ALWAYS},
    {.row = "Contact Information",
     .printed = "ContactInformation(\"kmipkit-interop@example.com\")",
     .tag = KMIP_TAG_CONTACT_INFORMATION,
     .kind = VALUE_TEXT,
     .text = "kmipkit-interop@example.com",
     .settable = ALWAYS},
    {.row = "Cryptographic Parameters",
     .printed =
         "CryptographicParameters(CryptographicParameters { block_cipher_mode: Some(Cbc), "
         "padding_method: Some(Pkcs5), hashing_algorithm: None, key_role_type: None, "
         "digital_signature_algorithm: None, cryptographic_algorithm: None, random_iv: None, "
         "iv_length: None, tag_length: None, fixed_field_length: None, "
         "invocation_field_length: None, counter_length: None, initial_counter_value: None, "
         "salt_length: None, mask_generator: None, mask_generator_hashing_algorithm: None, "
         "p_source: None, trailer_field: None, kem_algorithm: None, deterministic: None, "
         "context_string: None, input_key_material: None, internal: None, external_mu: None, "
         "random: None })",
     .tag = KMIP_TAG_CRYPTOGRAPHIC_PARAMETERS,
     .kind = VALUE_BUILT,
     .build = build_parameters,
     .settable = ALWAYS},
    {.row = "Cryptographic Usage Mask",
     .printed = "CryptographicUsageMask(CryptographicUsageMask(20))",
     .tag = KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK,
     .kind = VALUE_MASK,
     .number = KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT | KMIP_CRYPTOGRAPHIC_USAGE_MASK_WRAP_KEY,
     .settable = AT_CREATION},
    {.row = "Deactivation Date",
     .printed = "DeactivationDate(4102531200)",
     .tag = KMIP_TAG_DEACTIVATION_DATE,
     .kind = VALUE_DATE,
     .number = LATER + 86400,
     .settable = ALWAYS},
    {.row = "Description",
     .printed = "Description(\"a description by kmipkit-interop\")",
     .tag = KMIP_TAG_DESCRIPTION,
     .kind = VALUE_TEXT,
     .text = "a description by kmipkit-interop",
     .settable = ALWAYS},
    {.row = "Extractable",
     .printed = "Extractable(false)",
     .tag = KMIP_TAG_EXTRACTABLE,
     .kind = VALUE_BOOLEAN,
     .number = 0,
     .settable = AT_CREATION},
    {.row = "Link",
     .printed = "Link(Link { link_type: ParentLink, linked_object: "
                "Id(\"kmipkit-interop-parent\") })",
     .tag = KMIP_TAG_LINK,
     .kind = VALUE_BUILT,
     .build = build_link,
     .settable = ALWAYS},
    {.row = "Name",
     .printed = "Name(Name { value: \"kmipkit-interop-named\", name_type: "
                "UninterpretedTextString })",
     .tag = KMIP_TAG_NAME,
     .kind = VALUE_BUILT,
     .build = build_name,
     .settable = ALWAYS},
    {.row = "NIST Key Type",
     .printed = "NistKeyType(SymmetricDataEncryptionKey)",
     .tag = KMIP_TAG_NIST_KEY_TYPE,
     .kind = VALUE_ENUMERATION,
     .number = KMIP_NIST_KEY_TYPE_SYMMETRIC_DATA_ENCRYPTION_KEY,
     .settable = AT_CREATION},
    {.row = "Object Group",
     .printed = "ObjectGroup(\"kmipkit-interop-group\")",
     .tag = KMIP_TAG_OBJECT_GROUP,
     .kind = VALUE_TEXT,
     .text = "kmipkit-interop-group",
     .settable = ALWAYS},
    {.row = "PKCS#12 Friendly Name",
     .printed = "Pkcs12FriendlyName(\"kmipkit-interop-friendly\")",
     .tag = KMIP_TAG_PKCS_12_FRIENDLY_NAME,
     .kind = VALUE_TEXT,
     .text = "kmipkit-interop-friendly",
     .settable = ALWAYS},
    {.row = "Process Start Date",
     .printed = "ProcessStartDate(4102448400)",
     .tag = KMIP_TAG_PROCESS_START_DATE,
     .kind = VALUE_DATE,
     .number = LATER + 3600,
     .settable = ALWAYS},
    {.row = "Protect Stop Date",
     .printed = "ProtectStopDate(4102452000)",
     .tag = KMIP_TAG_PROTECT_STOP_DATE,
     .kind = VALUE_DATE,
     .number = LATER + 7200,
     .settable = ALWAYS},
    {.row = "Protection Level",
     .printed = "ProtectionLevel(High)",
     .tag = KMIP_TAG_PROTECTION_LEVEL,
     .kind = VALUE_ENUMERATION,
     .number = KMIP_PROTECTION_LEVEL_HIGH,
     .settable = ALWAYS},
    {.row = "Protection Period",
     .printed = "ProtectionPeriod(86400)",
     .tag = KMIP_TAG_PROTECTION_PERIOD,
     .kind = VALUE_INTERVAL,
     .number = 86400,
     .settable = ALWAYS},
    {.row = "Protection Storage Mask",
     .printed = "ProtectionStorageMask(ProtectionStorageMask(3))",
     .tag = KMIP_TAG_PROTECTION_STORAGE_MASK,
     .kind = VALUE_MASK,
     .number = KMIP_PROTECTION_STORAGE_MASK_SOFTWARE | KMIP_PROTECTION_STORAGE_MASK_HARDWARE,
     .settable = AT_CREATION},
    {.row = "Quantum Safe",
     .printed = "QuantumSafe(true)",
     .tag = KMIP_TAG_QUANTUM_SAFE,
     .kind = VALUE_BOOLEAN,
     .number = 1,
     .settable = ALWAYS},
    {.row = "Rotate Automatic",
     .printed = "RotateAutomatic(true)",
     .tag = KMIP_TAG_ROTATE_AUTOMATIC,
     .kind = VALUE_BOOLEAN,
     .number = 1,
     .settable = AT_CREATION},
    {.row = "Rotate Interval",
     .printed = "RotateInterval(86400)",
     .tag = KMIP_TAG_ROTATE_INTERVAL,
     .kind = VALUE_INTERVAL,
     .number = 86400,
     .settable = ALWAYS},
    {.row = "Rotate Name",
     .printed = "RotateName(RotateName { value: \"kmipkit-interop-rotated\", name_type: "
                "UninterpretedTextString })",
     .tag = KMIP_TAG_ROTATE_NAME,
     .kind = VALUE_BUILT,
     .build = build_rotate_name,
     .settable = ALWAYS},
    {.row = "Rotate Offset",
     .printed = "RotateOffset(3600)",
     .tag = KMIP_TAG_ROTATE_OFFSET,
     .kind = VALUE_INTERVAL,
     .number = 3600,
     .settable = ALWAYS},
    {.row = "Sensitive",
     .printed = "Sensitive(true)",
     .tag = KMIP_TAG_SENSITIVE,
     .kind = VALUE_BOOLEAN,
     .number = 1,
     .settable = ALWAYS},
    {.row = "Usage Limits",
     .printed = "UsageLimits(UsageLimits { total: 1000, count: None, unit: Object })",
     .tag = KMIP_TAG_USAGE_LIMITS,
     .kind = VALUE_BUILT,
     .build = build_usage_limits,
     .settable = AT_CREATION},
    {.row = "Vendor Attribute",
     .printed = "Vendor(VendorAttribute { vendor_identification: \"kmipkit\", attribute_name: "
                "\"interop\", attribute_value: Some(TextString(\"a vendor value\")) })",
     .tag = KMIP_TAG_ATTRIBUTE,
     .kind = VALUE_BUILT,
     .build = build_vendor_attribute,
     .settable = ALWAYS},
};

/* The item of an attribute of the table, kept by the session. */
static const kmip_item *attribute_of(session *s, const client_attribute *attribute)
{
    kmip_item *item = NULL;
    switch (attribute->kind) {
    case VALUE_DATE:
        item = kmip_item_date_time(attribute->tag, attribute->number);
        break;
    case VALUE_TEXT:
        item = kmip_item_text(attribute->tag, attribute->text);
        break;
    case VALUE_BOOLEAN:
        item = kmip_item_boolean(attribute->tag, attribute->number != 0);
        break;
    case VALUE_ENUMERATION:
        item = kmip_item_enumeration(attribute->tag, (uint32_t)attribute->number);
        break;
    case VALUE_INTERVAL:
        item = kmip_item_interval(attribute->tag, (uint32_t)attribute->number);
        break;
    case VALUE_MASK:
        item = kmip_item_mask(attribute->tag, (uint32_t)attribute->number);
        break;
    case VALUE_BUILT:
        item = attribute->build(s);
        break;
    }
    return keep_item(s, item);
}

static bool set_with_create(session *s, const void *argument)
{
    const kmip_item *attribute = attribute_of(s, argument);
    const char *id = NULL;
    return create_with(s, attribute, &id) && expect_attribute(s, id, attribute);
}

/* The value of an attribute for which the server has a rule of its own, in
 * the flexible way; NULL the standard way and for the others.
 *
 * INTEROP
 * Date:     2026-12-08
 * Server:   Cosmian KMS 5.30.0 (and its develop branch of that date)
 * Change:   the flexible way, a Rotate Name is set with Add Attribute and
 *           is the Unique Identifier of its object, instead of a name of
 *           the suite's.
 * Reason:   the server refuses any other Rotate Name: "rotate_name must
 *           equal the key's UID".
 * Standard: "The key management system MAY specify rules by which the
 *           client creates valid rotate names. Clients are informed of such
 *           rules by a mechanism that is not specified by this standard."
 *           (Spec 2.1, Rotate Name). The standard way stays the first one
 *           tried. */
static const kmip_item *by_the_rule_of_the_server(session *s, const client_attribute *wanted,
                                                  const char *id)
{
    if (wanted->tag != KMIP_TAG_ROTATE_NAME || !session_flexible(s)) {
        return NULL;
    }
    note(s, "the Rotate Name is the Unique Identifier of the object: a rule of the server");
    return keep_item(s, rotate_name(s, id));
}

static bool add_attribute(session *s, const char *id, const kmip_item *attribute)
{
    kmip_add_attribute_request request = KMIP_ADD_ATTRIBUTE_REQUEST_INIT;
    request.unique_identifier.text = id;
    request.new_attribute = attribute;
    kmip_add_attribute_response added = KMIP_ADD_ATTRIBUTE_RESPONSE_INIT;
    return GO(s, "Add Attribute", kmip_add_attribute, &request, &added);
}

static bool set_on_an_existing_object(session *s, const void *argument)
{
    const kmip_item *attribute = attribute_of(s, argument);
    const char *id = NULL;
    if (!kit_create_aes(s, 256, CIPHER_USAGE, &id)) {
        return false;
    }
    const kmip_item *ruled = by_the_rule_of_the_server(s, argument, id);
    if (ruled != NULL) {
        attribute = ruled;
    }
    kmip_add_attribute_request request = KMIP_ADD_ATTRIBUTE_REQUEST_INIT;
    request.unique_identifier.text = id;
    request.new_attribute = attribute;
    kmip_add_attribute_response added = KMIP_ADD_ATTRIBUTE_RESPONSE_INIT;
    if (!GO(s, "Add Attribute", kmip_add_attribute, &request, &added)) {
        /* A server may give every object the attribute when it is created
         * (Sensitive, false): there is then nothing to add, and Modify
         * Attribute is the operation. */
        if (strcmp(refusal_reason(s), "Attribute Single Valued") != 0) {
            return false;
        }
        forgive(s);
        note(s, "the object had the attribute: set with Modify Attribute");
        kmip_modify_attribute_request modify = KMIP_MODIFY_ATTRIBUTE_REQUEST_INIT;
        modify.unique_identifier.text = id;
        modify.new_attribute = attribute;
        kmip_modify_attribute_response modified = KMIP_MODIFY_ATTRIBUTE_RESPONSE_INIT;
        if (!GO(s, "Modify Attribute", kmip_modify_attribute, &modify, &modified)) {
            return false;
        }
    }
    return expect_attribute(s, id, attribute);
}

/* Every object has a Protection Storage Mask, so that there is none without it:
 * a key is found by the mask it has, and not by the other one. */
static bool locate_by_storage(session *s, const kmip_item *attribute)
{
    const char *id = NULL;
    item_array found;
    if (!create_with(s, attribute, &id) ||
        !read_attribute(s, id, reference_to(s, attribute), &found)) {
        return false;
    }
    const kmip_item *its = items_get(found, KMIP_TAG_PROTECTION_STORAGE_MASK);
    if (!ensure(s, its != NULL, "Get Attributes does not return the attribute") ||
        !ensure(s, has((item_array){&its, 1}, attribute), "it has %s", item_line(s, its))) {
        return false;
    }
    int32_t mine = 0, asked = 0;
    kmip_item_get_integer(its, &mine);
    kmip_item_get_integer(attribute, &asked);
    /* One that has both is not found by a third. */
    int32_t other = asked & ~mine;
    if (other == 0) {
        other = (int32_t)KMIP_PROTECTION_STORAGE_MASK_ON_PROCESSOR;
    }
    const int32_t masks[] = {mine, other};
    for (size_t i = 0; i < 2; i++) {
        kmip_attributes *wanted = keep_attributes(s);
        kmip_attributes_add_mask(wanted, KMIP_TAG_PROTECTION_STORAGE_MASK, (uint32_t)masks[i]);
        kmip_locate_request request = KMIP_LOCATE_REQUEST_INIT;
        request.attributes = wanted;
        kmip_locate_response located = KMIP_LOCATE_RESPONSE_INIT;
        if (!GO(s, "Locate", kmip_locate, &request, &located)) {
            return false;
        }
        bool there = false;
        for (size_t each = 0; each < located.unique_identifiers.count; each++) {
            const char *text = located.unique_identifiers.items[each].text;
            there = there || (text != NULL && strcmp(text, id) == 0);
        }
        if (!ensure(s, there == (i == 0),
                    "Locate by the Protection Storage Mask %d %s the key, which has %d",
                    (int)masks[i], i == 0 ? "does not find" : "finds", (int)mine)) {
            return false;
        }
    }
    return true;
}

static bool locate_by(session *s, const void *argument)
{
    const kmip_item *attribute = attribute_of(s, argument);
    const client_attribute *wanted_attribute = argument;
    const char *with = NULL, *without = NULL;
    if (wanted_attribute->tag == KMIP_TAG_PROTECTION_STORAGE_MASK) {
        return locate_by_storage(s, attribute);
    }
    if (wanted_attribute->tag == KMIP_TAG_ROTATE_NAME && session_flexible(s)) {
        if (!kit_create_aes(s, 256, CIPHER_USAGE, &with)) {
            return false;
        }
        const kmip_item *ruled = by_the_rule_of_the_server(s, wanted_attribute, with);
        if (ruled != NULL) {
            attribute = ruled;
        }
        if (!add_attribute(s, with, attribute)) {
            return false;
        }
    } else if (!create_with(s, attribute, &with)) {
        return false;
    }
    if (!kit_create_aes(s, 256, CIPHER_USAGE, &without)) {
        return false;
    }
    kmip_attributes *wanted = keep_attributes(s);
    kmip_attributes_add_item(wanted, kmip_item_clone(attribute));
    kmip_locate_request request = KMIP_LOCATE_REQUEST_INIT;
    request.attributes = wanted;
    kmip_locate_response located = KMIP_LOCATE_RESPONSE_INIT;
    if (!GO(s, "Locate", kmip_locate, &request, &located)) {
        return false;
    }
    bool finds_with = false, finds_without = false;
    for (size_t i = 0; i < located.unique_identifiers.count; i++) {
        const char *found = located.unique_identifiers.items[i].text;
        if (found != NULL && strcmp(found, with) == 0) {
            finds_with = true;
        }
        if (found != NULL && strcmp(found, without) == 0) {
            finds_without = true;
        }
    }
    if (!ensure(s, finds_with, "Locate does not find the object (%zu others found)",
                located.unique_identifiers.count)) {
        return false;
    }
    return ensure(s, !finds_without,
                  "Locate also finds the object that does not have the attribute");
}

static void set_by_the_client(session *s)
{
    size_t count = sizeof CLIENT_ATTRIBUTES / sizeof CLIENT_ATTRIBUTES[0];
    for (size_t i = 0; i < count; i++) {
        const client_attribute *attribute = &CLIENT_ATTRIBUTES[i];
        bool storage = attribute->tag == KMIP_TAG_PROTECTION_STORAGE_MASK;
        char *given = storage ? format_text("Protection Storage Masks: Software, Hardware")
                              : format_text("the attribute %s", attribute->printed);
        char *sent =
            format_text("Create (AES-256, %s); Get Attributes (the attribute)", given);
        /* [attributes/set-with-create]
         * The server keeps the attribute that the Create gives, and Get Attributes gives it back
         * with the same value.
         * It makes 28 checks: Activation Date | Alternative Name | Application Specific Information
         * | Comment | and more.
         * KMIP: Create (6.1.8); Get Attributes (6.1.20 in 2.0 and 2.1, 6.1.26 in 3.0).
         * It sends, in KMIP 2.1, for Activation Date (in the others change ActivationDate,
         * AlternativeName, AlternativeNameType, AlternativeNameValue, ApplicationData and more):
         *   <Operation type="Enumeration" value="Create"/>
         *   <RequestPayload>
         *     <ObjectType type="Enumeration" value="SymmetricKey"/>
         *     <Attributes>
         *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
         *       <CryptographicLength type="Integer" value="256"/>
         *       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
         *       <ActivationDate type="DateTime" value="2100-01-01T00:00:00+00:00"/>
         *     </Attributes>
         *   </RequestPayload> */
        check(s, AREA, attribute->row, "set with Create and read back", sent, set_with_create,
              attribute);
        free(sent);

        if (attribute->settable == ALWAYS) {
            sent = format_text(
                "Create (AES-256); Add Attribute (%s), or Modify Attribute if the object has it "
                "already; Get Attributes (the attribute)",
                attribute->printed);
            /* [attributes/set-on-an-object]
             * An object that exists takes the attribute, or another value of it if it has one, and
             * Get Attributes gives it back.
             * It makes 22 checks: Activation Date | Alternative Name | Application Specific
             * Information | Comment | and more.
             * KMIP: Add Attribute (6.1.2); Modify Attribute (6.1.33 in 2.0, 6.1.34 in 2.1, 6.1.40
             * in 3.0).
             * It sends, in KMIP 2.1, for Activation Date (in the others change ActivationDate,
             * AlternativeName, AlternativeNameType, AlternativeNameValue, ApplicationData and
             * more):
             *   <Operation type="Enumeration" value="AddAttribute"/>
             *   <RequestPayload>
             *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
             *     <NewAttribute>
             *       <ActivationDate type="DateTime" value="2100-01-01T00:00:00+00:00"/>
             *     </NewAttribute>
             *   </RequestPayload> */
            check(s, AREA, attribute->row, "set on an existing object and read back", sent,
                  set_on_an_existing_object, attribute);
            free(sent);
        }

        /* Another check looks for a key by its name alone. */
        char *variant = format_text("by %s%s", attribute->row,
                                    strcmp(attribute->row, "Name") == 0
                                        ? ", beside a key without it"
                                        : "");
        sent = format_text("Create (AES-256, %s); %s", given,
                           storage ? "Get Attributes (the attribute); Locate (the attribute); "
                                     "Locate (the other mask, which must not find it)"
                                   : "Create another without it; Locate (the attribute)");
        free(given);
        /* [operations/locate/by-attribute]
         * Of two keys, Locate finds the one that has the attribute, and not the other.
         * It makes 28 checks: by Activation Date | by Alternative Name | by Application Specific
         * Information | by Comment | and more.
         * KMIP: Locate (6.1.27 in 2.0, 6.1.28 in 2.1, 6.1.34 in 3.0).
         * It sends, in KMIP 2.1, for by Activation Date (in the others change ActivationDate,
         * AlternativeName, AlternativeNameType, AlternativeNameValue, ApplicationData and more):
         *   <Operation type="Enumeration" value="Locate"/>
         *   <RequestPayload>
         *     <Attributes>
         *       <ActivationDate type="DateTime" value="2100-01-01T00:00:00+00:00"/>
         *     </Attributes>
         *   </RequestPayload> */
        check(s, AREA_OPERATION, "Locate", variant, sent, locate_by, attribute);
        free(sent);
        free(variant);
    }
}

/* ---- Attributes the server sets ---------------------------------------------- */

/* The object on which an attribute the server sets is read. */
typedef enum fixture {
    NEW_KEY,            /* a key just created */
    ACTIVE_KEY,         /* a key created and activated */
    COMPROMISED_KEY,    /* a key revoked as compromised, with a Compromise
                         * Occurrence Date */
    DESTROYED_KEY,      /* a key revoked and destroyed */
    REPLACEMENT_KEY,    /* the key that replaced another in Re-key */
    EC_PRIVATE_KEY,     /* the private key of an EC P-256 pair the server
                         * generated */
    CERTIFICATE,        /* a registered X.509 certificate */
    ISSUED_CERTIFICATE, /* a certificate the server issued with Certify */
    KEY_CERTIFICATE,    /* a certificate the server issued with Certify of a
                         * public key it holds, which the certificate links
                         * to */
    OPAQUE_OBJECT,      /* a registered opaque object */
    KEY_WITHOUT_VALUE   /* a symmetric key registered without its Key Value,
                         * which is kept elsewhere: the only object KMIP says
                         * has Key Value Present, and the one a client gives
                         * a Key Value Location (4.28 and 4.27 of KMIP 2.1) */
} fixture;

/* Where the Key Value of KEY_WITHOUT_VALUE is said to be. */
static kmip_item *make_key_value_location(void)
{
    kmip_item *location = kmip_item_structure(KMIP_TAG_KEY_VALUE_LOCATION);
    kmip_item_add(location,
                  kmip_item_text(KMIP_TAG_KEY_VALUE_LOCATION_VALUE, "kmipkit-interop-elsewhere"));
    kmip_item_add(location,
                  kmip_item_enumeration(KMIP_TAG_KEY_VALUE_LOCATION_TYPE,
                                        KMIP_KEY_VALUE_LOCATION_TYPE_UNINTERPRETED_TEXT_STRING));
    return location;
}

static const char *fixture_sent(fixture f)
{
    switch (f) {
    case NEW_KEY:
        return "Create (AES-256)";
    case ACTIVE_KEY:
        return "Create (AES-256); Activate";
    case COMPROMISED_KEY:
        return "Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date)";
    case DESTROYED_KEY:
        return "Create (AES-256); Activate; Revoke; Destroy";
    case REPLACEMENT_KEY:
        return "Create (AES-256); Activate; Re-key";
    case EC_PRIVATE_KEY:
        return "Create Key Pair (EC, P-256)";
    case CERTIFICATE:
        return "Register (Certificate, X.509, self-signed here)";
    case ISSUED_CERTIFICATE:
        return "Certify (a certificate the server issues)";
    case KEY_CERTIFICATE:
        return "Certify (of a public key the server holds)";
    case OPAQUE_OBJECT:
        return "Register (Opaque Object)";
    case KEY_WITHOUT_VALUE:
        return "Register (AES-256 key without its Key Value, with a Key Value Location)";
    }
    return "";
}

/* Revoke: the key was compromised, at a date the server is told. */
static bool revoke_as_compromised(session *s, const char *id)
{
    kmip_item *reason = keep_item(s, kmip_item_structure(KMIP_TAG_REVOCATION_REASON));
    kmip_item_add(reason, kmip_item_enumeration(KMIP_TAG_REVOCATION_REASON_CODE,
                                                KMIP_REVOCATION_REASON_CODE_KEY_COMPROMISE));
    kmip_item_add(reason,
                  kmip_item_text(KMIP_TAG_REVOCATION_MESSAGE, "kmipkit interoperability test"));
    int64_t compromised_at = EARLIER;
    kmip_revoke_request request = KMIP_REVOKE_REQUEST_INIT;
    request.unique_identifier.text = id;
    request.revocation_reason = reason;
    request.compromise_occurrence_date = &compromised_at;
    kmip_revoke_response revoked = KMIP_REVOKE_RESPONSE_INIT;
    return GO(s, "Revoke", kmip_revoke, &request, &revoked);
}

/* Makes the object of a fixture on the server. `public_id` receives the
 * public key it must link to, if it is made with one. */
static bool fixture_make(session *s, fixture f, const char **id, const char **public_id)
{
    switch (f) {
    case NEW_KEY:
        return kit_create_aes(s, 256, CIPHER_USAGE, id);
    case ACTIVE_KEY:
        return kit_active_aes(s, 256, CIPHER_USAGE, id);
    case COMPROMISED_KEY:
        return kit_active_aes(s, 256, CIPHER_USAGE, id) && revoke_as_compromised(s, *id);
    case DESTROYED_KEY: {
        if (!kit_active_aes(s, 256, CIPHER_USAGE, id) ||
            !kit_revoke(s, *id, KMIP_REVOCATION_REASON_CODE_CESSATION_OF_OPERATION)) {
            return false;
        }
        kmip_destroy_request request = KMIP_DESTROY_REQUEST_INIT;
        request.unique_identifier.text = *id;
        kmip_destroy_response destroyed = KMIP_DESTROY_RESPONSE_INIT;
        return GO(s, "Destroy", kmip_destroy, &request, &destroyed);
    }
    case REPLACEMENT_KEY: {
        const char *old = NULL;
        return kit_active_aes(s, 256, CIPHER_USAGE, &old) && re_key(s, old, NULL, NULL, id);
    }
    case EC_PRIVATE_KEY:
        return kit_create_key_pair(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_EC, 256,
                                   KMIP_RECOMMENDED_CURVE_P_256,
                                   KMIP_CRYPTOGRAPHIC_USAGE_MASK_SIGN,
                                   KMIP_CRYPTOGRAPHIC_USAGE_MASK_VERIFY, id, public_id);
    case CERTIFICATE: {
        kmip_bytes der;
        if (!local_ok(s, local_certificate(s, local_rsa(), CERTIFICATE_NAME, &der))) {
            return false;
        }
        kmip_item *certificate = keep_item(s, kmip_item_structure(KMIP_TAG_CERTIFICATE));
        kmip_item_add(certificate, kmip_item_enumeration(KMIP_TAG_CERTIFICATE_TYPE,
                                                         KMIP_CERTIFICATE_TYPE_X_509));
        kmip_item_add(certificate, kmip_item_bytes(KMIP_TAG_CERTIFICATE_VALUE, der.data, der.len));
        return kit_register(s, certificate, NULL, id);
    }
    case ISSUED_CERTIFICATE: {
        return issued(s, CERTIFICATE_NAME, id);
    }
    case KEY_CERTIFICATE: {
        /* KMIP links the certificate to the public key it certifies (2.1,
         * 6.1.7): only if the server holds that key. A PKCS#10 request has
         * its key in it, which is no object of the server. */
        const char *private_id = NULL;
        return self_signed(s, CERTIFICATE_NAME, id, &private_id, public_id);
    }
    case OPAQUE_OBJECT: {
        kmip_bytes data = kit_bytes(s, 95, 64);
        kmip_item *opaque = keep_item(s, kmip_item_structure(KMIP_TAG_OPAQUE_OBJECT));
        kmip_item_add(opaque, kmip_item_enumeration(KMIP_TAG_OPAQUE_DATA_TYPE, OPAQUE_DATA_TYPE));
        kmip_item_add(opaque, kmip_item_bytes(KMIP_TAG_OPAQUE_DATA_VALUE, data.data, data.len));
        return kit_register(s, opaque, NULL, id);
    }
    case KEY_WITHOUT_VALUE: {
        /* A key block with no Key Value: the format, the algorithm and the
         * length, and nothing else. */
        kmip_item *block = kmip_item_structure(KMIP_TAG_KEY_BLOCK);
        kmip_item_add(block,
                      kmip_item_enumeration(KMIP_TAG_KEY_FORMAT_TYPE, KMIP_KEY_FORMAT_TYPE_RAW));
        kmip_item_add(block, kmip_item_enumeration(KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                                   KMIP_CRYPTOGRAPHIC_ALGORITHM_AES));
        kmip_item_add(block, kmip_item_integer(KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256));
        const kmip_item *key = keep_item(s, make_key(KMIP_TAG_SYMMETRIC_KEY, block));
        kmip_attributes *attributes =
            kit_key_attributes(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_AES, 256, CIPHER_USAGE);
        kmip_attributes_add_item(attributes, make_key_value_location());
        return kit_register(s, key, attributes, id);
    }
    }
    return false;
}

/* Whether the value the server set is the one it must be. Each function is
 * given an attribute that already has the tag asked for. */
typedef bool expectation(const kmip_item *attribute);

static bool is_boolean(const kmip_item *attribute, bool expected)
{
    bool value = false;
    return kmip_item_get_boolean(attribute, &value) && value == expected;
}

static bool is_enumeration(const kmip_item *attribute, uint32_t expected)
{
    uint32_t value = 0;
    return kmip_item_get_enumeration(attribute, &value) && value == expected;
}

static bool is_true(const kmip_item *attribute)
{
    return is_boolean(attribute, true);
}

static bool is_false(const kmip_item *attribute)
{
    return is_boolean(attribute, false);
}

static bool is_the_certificate_name(const kmip_item *attribute)
{
    return kmip_item_type(attribute) == KMIP_ITEM_TYPE_TEXT_STRING &&
           bytes_equal(kmip_item_get_text(attribute), text_bytes(CERTIFICATE_NAME));
}

/* A certificate of an RSA-2048 key is longer than this. */
static bool is_over_500(const kmip_item *attribute)
{
    int32_t length = 0;
    return kmip_item_get_integer(attribute, &length) && length > 500;
}

static bool is_x509(const kmip_item *attribute)
{
    return is_enumeration(attribute, KMIP_CERTIFICATE_TYPE_X_509);
}

static bool is_the_date_given(const kmip_item *attribute)
{
    int64_t date = 0;
    return kmip_item_get_date_time(attribute, &date) && date == EARLIER;
}

static bool is_aes(const kmip_item *attribute)
{
    return is_enumeration(attribute, KMIP_CRYPTOGRAPHIC_ALGORITHM_AES);
}

static bool is_on_p256(const kmip_item *attribute)
{
    return child_enumeration(attribute, KMIP_TAG_RECOMMENDED_CURVE) ==
           KMIP_RECOMMENDED_CURVE_P_256;
}

static bool is_256(const kmip_item *attribute)
{
    int32_t length = 0;
    return kmip_item_get_integer(attribute, &length) && length == 256;
}

static bool has_a_digest_value(const kmip_item *attribute)
{
    return child_bytes(attribute, KMIP_TAG_DIGEST_VALUE).len > 0;
}

static bool is_a_symmetric_key_format(const kmip_item *attribute)
{
    return is_enumeration(attribute, KMIP_KEY_FORMAT_TYPE_RAW) ||
           is_enumeration(attribute, KMIP_KEY_FORMAT_TYPE_TRANSPARENT_SYMMETRIC_KEY);
}

static bool is_the_location_given(const kmip_item *attribute)
{
    kmip_item *given = make_key_value_location();
    bool same = item_equal(attribute, given);
    kmip_item_free(given);
    return same;
}

static bool is_symmetric_key(const kmip_item *attribute)
{
    return is_enumeration(attribute, KMIP_OBJECT_TYPE_SYMMETRIC_KEY);
}

static bool is_the_opaque_data_type(const kmip_item *attribute)
{
    return is_enumeration(attribute, OPAQUE_DATA_TYPE);
}

static bool is_key_compromise(const kmip_item *attribute)
{
    return child_enumeration(attribute, KMIP_TAG_REVOCATION_REASON_CODE) ==
           KMIP_REVOCATION_REASON_CODE_KEY_COMPROMISE;
}

static bool is_at_least_one(const kmip_item *attribute)
{
    int32_t generation = 0;
    return kmip_item_get_integer(attribute, &generation) && generation >= 1;
}

static bool is_active(const kmip_item *attribute)
{
    return is_enumeration(attribute, KMIP_STATE_ACTIVE);
}

static bool is_destroyed(const kmip_item *attribute)
{
    return is_enumeration(attribute, KMIP_STATE_DESTROYED) ||
           is_enumeration(attribute, KMIP_STATE_DESTROYED_COMPROMISED);
}

typedef struct server_attribute {
    const char *row;
    uint32_t tag;
    fixture fixture;
    /* NULL when any value will do. */
    expectation *expected;
} server_attribute;

static const server_attribute SERVER_ATTRIBUTES[] = {
    {"Activation Date", KMIP_TAG_ACTIVATION_DATE, ACTIVE_KEY, NULL},
    {"Always Sensitive", KMIP_TAG_ALWAYS_SENSITIVE, NEW_KEY, is_false},
    {"Certificate Attributes", KMIP_TAG_CERTIFICATE_SUBJECT_CN, CERTIFICATE,
     is_the_certificate_name},
    {"Certificate Attributes", KMIP_TAG_CERTIFICATE_ISSUER_CN, CERTIFICATE,
     is_the_certificate_name},
    {"Certificate Attributes", KMIP_TAG_CERTIFICATE_SUBJECT_CN, ISSUED_CERTIFICATE,
     is_the_certificate_name},
    {"Certificate Length", KMIP_TAG_CERTIFICATE_LENGTH, CERTIFICATE, is_over_500},
    {"Certificate Length", KMIP_TAG_CERTIFICATE_LENGTH, ISSUED_CERTIFICATE, NULL},
    {"Certificate Type", KMIP_TAG_CERTIFICATE_TYPE, ISSUED_CERTIFICATE, is_x509},
    {"Digital Signature Algorithm", KMIP_TAG_DIGITAL_SIGNATURE_ALGORITHM, ISSUED_CERTIFICATE,
     NULL},
    {"X.509 Certificate Identifier", KMIP_TAG_X_509_CERTIFICATE_IDENTIFIER, ISSUED_CERTIFICATE,
     NULL},
    {"X.509 Certificate Issuer", KMIP_TAG_X_509_CERTIFICATE_ISSUER, ISSUED_CERTIFICATE, NULL},
    {"X.509 Certificate Subject", KMIP_TAG_X_509_CERTIFICATE_SUBJECT, ISSUED_CERTIFICATE, NULL},
    {"Link", KMIP_TAG_LINK, KEY_CERTIFICATE, NULL},
    {"Certificate Type", KMIP_TAG_CERTIFICATE_TYPE, CERTIFICATE, is_x509},
    {"Compromise Date", KMIP_TAG_COMPROMISE_DATE, COMPROMISED_KEY, NULL},
    {"Compromise Occurrence Date", KMIP_TAG_COMPROMISE_OCCURRENCE_DATE, COMPROMISED_KEY,
     is_the_date_given},
    {"Cryptographic Algorithm", KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM, NEW_KEY, is_aes},
    {"Cryptographic Domain Parameters", KMIP_TAG_CRYPTOGRAPHIC_DOMAIN_PARAMETERS, EC_PRIVATE_KEY,
     is_on_p256},
    {"Cryptographic Length", KMIP_TAG_CRYPTOGRAPHIC_LENGTH, NEW_KEY, is_256},
    {"Deactivation Date", KMIP_TAG_DEACTIVATION_DATE, DESTROYED_KEY, NULL},
    {"Destroy Date", KMIP_TAG_DESTROY_DATE, DESTROYED_KEY, NULL},
    {"Digest", KMIP_TAG_DIGEST, NEW_KEY, has_a_digest_value},
    {"Digital Signature Algorithm", KMIP_TAG_DIGITAL_SIGNATURE_ALGORITHM, CERTIFICATE, NULL},
    {"Extractable", KMIP_TAG_EXTRACTABLE, NEW_KEY, is_true},
    {"Fresh", KMIP_TAG_FRESH, NEW_KEY, is_true},
    {"Initial Date", KMIP_TAG_INITIAL_DATE, NEW_KEY, NULL},
    {"Key Format Type", KMIP_TAG_KEY_FORMAT_TYPE, NEW_KEY, is_a_symmetric_key_format},
    {"Key Value Location", KMIP_TAG_KEY_VALUE_LOCATION, KEY_WITHOUT_VALUE,
     is_the_location_given},
    {"Key Value Present", KMIP_TAG_KEY_VALUE_PRESENT, KEY_WITHOUT_VALUE, is_false},
    {"Last Change Date", KMIP_TAG_LAST_CHANGE_DATE, NEW_KEY, NULL},
    {"Lease Time", KMIP_TAG_LEASE_TIME, NEW_KEY, NULL},
    {"Link", KMIP_TAG_LINK, EC_PRIVATE_KEY, NULL},
    {"Never Extractable", KMIP_TAG_NEVER_EXTRACTABLE, NEW_KEY, is_false},
    {"Object Type", KMIP_TAG_OBJECT_TYPE, NEW_KEY, is_symmetric_key},
    {"Opaque Data Type", KMIP_TAG_OPAQUE_DATA_TYPE, OPAQUE_OBJECT, is_the_opaque_data_type},
    {"Original Creation Date", KMIP_TAG_ORIGINAL_CREATION_DATE, NEW_KEY, NULL},
    {"Random Number Generator", KMIP_TAG_RANDOM_NUMBER_GENERATOR, NEW_KEY, NULL},
    {"Revocation Reason", KMIP_TAG_REVOCATION_REASON, COMPROMISED_KEY, is_key_compromise},
    {"Rotate Date", KMIP_TAG_ROTATE_DATE, REPLACEMENT_KEY, NULL},
    {"Rotate Generation", KMIP_TAG_ROTATE_GENERATION, REPLACEMENT_KEY, is_at_least_one},
    {"Rotate Latest", KMIP_TAG_ROTATE_LATEST, REPLACEMENT_KEY, is_true},
    {"Sensitive", KMIP_TAG_SENSITIVE, NEW_KEY, is_false},
    {"State", KMIP_TAG_STATE, ACTIVE_KEY, is_active},
    {"State", KMIP_TAG_STATE, DESTROYED_KEY, is_destroyed},
    {"Unique Identifier", KMIP_TAG_UNIQUE_IDENTIFIER, NEW_KEY, NULL},
    {"X.509 Certificate Identifier", KMIP_TAG_X_509_CERTIFICATE_IDENTIFIER, CERTIFICATE, NULL},
    {"X.509 Certificate Issuer", KMIP_TAG_X_509_CERTIFICATE_ISSUER, CERTIFICATE, NULL},
    {"X.509 Certificate Subject", KMIP_TAG_X_509_CERTIFICATE_SUBJECT, CERTIFICATE, NULL},
};

static bool set_by_the_server_body(session *s, const void *argument)
{
    const server_attribute *wanted = argument;
    /* Before making an object a server may refuse to make. */
    if (!kmip_tag_in_version(wanted->tag, session_version(s))) {
        return fail_not_in_version(s, keep_format(s, "%s does not exist in KMIP %s",
                                                  kmip_tag_name(wanted->tag),
                                                  version_label(session_version(s))));
    }
    const char *id = NULL, *public_id = NULL;
    if (!fixture_make(s, wanted->fixture, &id, &public_id)) {
        return false;
    }
    item_array found;
    if (!read_attribute(s, id, keep_item(s, make_reference(wanted->tag)), &found)) {
        return false;
    }
    const kmip_item *attribute = items_get(found, wanted->tag);
    if (attribute == NULL) {
        /* Lease Time need not have a value ("SHALL always have a value:
         * No"): a server that gives no leases has none, and what it answers
         * to Obtain Lease says so. */
        if (wanted->tag == KMIP_TAG_LEASE_TIME) {
            kmip_obtain_lease_request request = KMIP_OBTAIN_LEASE_REQUEST_INIT;
            request.unique_identifier.text = id;
            kmip_obtain_lease_response answer = KMIP_OBTAIN_LEASE_RESPONSE_INIT;
            if (!GO(s, "Obtain Lease", kmip_obtain_lease, &request, &answer)) {
                return false;
            }
        }
        return fail_wrong(s, "Get Attributes does not return the attribute");
    }
    note(s, "the server's value: %s", item_line(s, attribute));
    if (wanted->tag == KMIP_TAG_LINK && public_id != NULL &&
        !ensure(s,
                items_contain(found, keep_item(s, make_link(s, KMIP_LINK_TYPE_PUBLIC_KEY_LINK,
                                                            public_id))),
                "no Public Key Link to the public key: %s", items_line(s, found))) {
        return false;
    }
    if (wanted->tag == KMIP_TAG_UNIQUE_IDENTIFIER) {
        const char *text = item_text(s, attribute);
        if (!ensure(s, text != NULL && strcmp(text, id) == 0, "the attribute is %s",
                    item_line(s, attribute))) {
            return false;
        }
    }
    if (wanted->expected == NULL) {
        return true;
    }
    /* In KMIP 3.0 Revoke leaves the object Compromised whatever the reason
     * (6.1.51), and State only for a compromise (4.67). */
    bool compromised = wanted->tag == KMIP_TAG_STATE &&
                       is_enumeration(attribute, KMIP_STATE_DESTROYED_COMPROMISED);
    return ensure(s,
                  wanted->expected(attribute) &&
                      (!compromised || session_version(s) >= KMIP_VERSION_3_0),
                  "the attribute is %s", item_line(s, attribute));
}

static void set_by_the_server(session *s)
{
    size_t count = sizeof SERVER_ATTRIBUTES / sizeof SERVER_ATTRIBUTES[0];
    for (size_t i = 0; i < count; i++) {
        const server_attribute *attribute = &SERVER_ATTRIBUTES[i];
        /* The name of a standard tag is always known. */
        const char *name = kmip_tag_name(attribute->tag);
        const char *made = fixture_sent(attribute->fixture);
        char *variant = format_text("set by the server: %s after %s", name, made);
        char *sent = format_text("%s; Get Attributes (%s)", made, name);
        /* [attributes/set-by-the-server]
         * The server sets the attribute by itself after that operation, with the value that KMIP
         * says it has then.
         * It makes 48 checks: Activation Date: set by the server: Activation Date after Create
         * (AES-256); Activate | Always Sensitive: set by the server: Always Sensitive after Create
         * (AES-256) | Certificate Attributes: set by the server: Certificate Subject CN after
         * Register (Certificate, X.509, self-signed here) | Certificate Attributes: set by the
         * server: Certificate Issuer CN after Register (Certificate, X.509, self-signed here) | and
         * more.
         * KMIP: Get Attributes (6.1.20 in 2.0 and 2.1, 6.1.26 in 3.0).
         * It sends, in KMIP 2.1, for Activation Date: set by the server: Activation Date after
         * Create (AES-256); Activate (in the others change AttributeReference):
         *   <Operation type="Enumeration" value="GetAttributes"/>
         *   <RequestPayload>
         *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
         *     <AttributeReference type="Enumeration" value="ActivationDate"/>
         *   </RequestPayload> */
        check(s, AREA, attribute->row, variant, sent, set_by_the_server_body, attribute);
        free(sent);
        free(variant);
    }
}

/* ---- Special cases ------------------------------------------------------------- */

/* The attribute goes as an item the library does not check
 * (kmip_attributes_add_raw): a Rotate Name written as KMIP 3.0 writes it, a
 * Text String, in a message of a version where it is a structure or does
 * not exist. */
static bool rotate_name_as_text(session *s, const void *argument)
{
    (void)argument;
    const char *value = "kmipkit-interop-rotated";
    if (session_version(s) == KMIP_VERSION_2_0) {
        return fail_not_in_version(s, "Rotate Name does not exist in KMIP 2.0");
    }
    kmip_attributes *attributes = keep_attributes(s);
    kmip_attributes_add_enumeration(attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                    KMIP_CRYPTOGRAPHIC_ALGORITHM_AES);
    kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256);
    kmip_attributes_add_raw(attributes, kmip_item_text(KMIP_TAG_ROTATE_NAME, value));
    kmip_attributes_add_mask(attributes, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK, CIPHER_USAGE);
    kmip_create_request create = KMIP_CREATE_REQUEST_INIT;
    create.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    create.attributes = attributes;
    kmip_create_response created = KMIP_CREATE_RESPONSE_INIT;
    if (!GO(s, "Create", kmip_create, &create, &created)) {
        return false;
    }
    track(s, created.unique_identifier.text);
    const char *id = created.unique_identifier.text;
    /* Read by hand: the library would refuse the answer for the same reason. */
    kmip_get_attributes_request request =
        request_for(s, id, keep_item(s, make_reference(KMIP_TAG_ROTATE_NAME)));
    const kmip_item *payload = NULL;
    if (!kit_send_tolerant(s, "Get Attributes", KMIP_OPERATION_GET_ATTRIBUTES, &request,
                           &payload)) {
        return false;
    }
    bool found = false;
    for (size_t i = 0; i < kmip_item_count(payload); i++) {
        const kmip_item *name = kmip_item_child(kmip_item_at(payload, i), KMIP_TAG_ROTATE_NAME);
        if (kmip_item_type(name) == KMIP_ITEM_TYPE_TEXT_STRING &&
            bytes_equal(kmip_item_get_text(name), text_bytes(value))) {
            found = true;
        }
    }
    return ensure(s, found, "Get Attributes returns %s", item_line(s, payload));
}

static bool archive_date(session *s, const void *argument)
{
    (void)argument;
    const char *id = NULL;
    if (!kit_create_aes(s, 256, CIPHER_USAGE, &id)) {
        return false;
    }
    kmip_archive_request request = KMIP_ARCHIVE_REQUEST_INIT;
    request.unique_identifier.text = id;
    kmip_archive_response archived = KMIP_ARCHIVE_RESPONSE_INIT;
    if (!GO(s, "Archive", kmip_archive, &request, &archived)) {
        return false;
    }
    const kmip_item *found = NULL;
    if (!kit_attribute(s, id, KMIP_TAG_ARCHIVE_DATE, &found)) {
        return false;
    }
    return ensure(s, found != NULL, "Get Attributes does not return the attribute");
}

static bool short_identifier_as_read(session *s, const void *argument)
{
    (void)argument;
    const char *id = NULL;
    const kmip_item *found = NULL;
    if (!kit_create_aes(s, 256, CIPHER_USAGE, &id) ||
        !kit_attribute(s, id, KMIP_TAG_SHORT_UNIQUE_IDENTIFIER, &found)) {
        return false;
    }
    return ensure(s,
                  kmip_item_type(found) == KMIP_ITEM_TYPE_BYTE_STRING &&
                      kmip_item_get_bytes(found).len > 0,
                  "Get Attributes returns %s", optional_line(s, found));
}

/* Bytes as text between quotes, for a note; what is not printable ASCII is
 * written as \xNN. */
static const char *quoted(session *s, kmip_bytes bytes)
{
    text out = {0};
    text_add(&out, "\"");
    for (size_t i = 0; i < bytes.len; i++) {
        uint8_t byte = bytes.data[i];
        if (byte == '"' || byte == '\\') {
            text_addf(&out, "\\%c", byte);
        } else if (byte >= 0x20 && byte < 0x7F) {
            text_addf(&out, "%c", byte);
        } else {
            text_addf(&out, "\\x%02x", (unsigned)byte);
        }
    }
    text_add(&out, "\"");
    return keep_memory(s, out.data);
}

static bool short_identifier_by_hand(session *s, const void *argument)
{
    (void)argument;
    const char *id = NULL;
    if (!kit_create_aes(s, 256, CIPHER_USAGE, &id)) {
        return false;
    }
    kmip_get_attributes_request request =
        request_for(s, id, keep_item(s, make_reference(KMIP_TAG_SHORT_UNIQUE_IDENTIFIER)));
    const kmip_item *payload = NULL;
    if (!kit_send_tolerant(s, "Get Attributes", KMIP_OPERATION_GET_ATTRIBUTES, &request,
                           &payload)) {
        return false;
    }
    const kmip_item *attributes = kmip_item_child(payload, KMIP_TAG_ATTRIBUTES);
    const kmip_item *first = kmip_item_at(attributes, 0);
    if (kmip_item_tag(first) != KMIP_TAG_SHORT_UNIQUE_IDENTIFIER ||
        kmip_item_type(first) != KMIP_ITEM_TYPE_BYTE_STRING) {
        return fail_wrong(s, "Get Attributes returns %s", item_line(s, attributes));
    }
    kmip_bytes identifier = kmip_item_get_bytes(first);
    note(s, "%zu bytes: %s", identifier.len, quoted(s, identifier));
    return ensure(s, identifier.len > 0, "the Short Unique Identifier is empty");
}

/* Get must not return the key value in the clear, where it returns that of an
 * ordinary key. */
static bool refused_in_the_clear(session *s, const char *id)
{
    const char *ordinary = NULL;
    kmip_bytes bytes;
    if (!kit_create_aes(s, 256, CIPHER_USAGE, &ordinary) ||
        !kit_get_bytes(s, ordinary, &bytes)) {
        return false;
    }
    kmip_get_request request = KMIP_GET_REQUEST_INIT;
    request.unique_identifier.text = id;
    kmip_get_response got = KMIP_GET_RESPONSE_INIT;
    if (GO(s, "Get", kmip_get, &request, &got)) {
        return fail_wrong(s, "Get returns %s", kit_describe(s, got.object));
    }
    if (!was_refused(s)) {
        return false;
    }
    note(s, "Get is refused with %s", refusal_reason(s));
    forgive(s);
    return true;
}

/* Create with one Boolean attribute; then either Get must be refused
 * (`then_read` 0) or the attribute `then_read` must be true. */
typedef struct protected_key {
    uint32_t created_with;
    bool value;
    uint32_t then_read;
} protected_key;

static bool protected_key_body(session *s, const void *argument)
{
    const protected_key *key = argument;
    const kmip_item *attribute = keep_item(s, kmip_item_boolean(key->created_with, key->value));
    const char *id = NULL;
    if (!create_with(s, attribute, &id)) {
        return false;
    }
    if (key->then_read == 0) {
        return refused_in_the_clear(s, id);
    }
    const kmip_item *found = NULL;
    if (!kit_attribute(s, id, key->then_read, &found)) {
        return false;
    }
    return ensure(s, is_true(found), "Get Attributes returns %s", optional_line(s, found));
}

static bool fresh_after_get(session *s, const void *argument)
{
    (void)argument;
    const char *id = NULL;
    const kmip_item *object = NULL, *found = NULL;
    if (!kit_create_aes(s, 256, CIPHER_USAGE, &id) || !kit_get(s, id, &object) ||
        !kit_attribute(s, id, KMIP_TAG_FRESH, &found)) {
        return false;
    }
    return ensure(s, is_false(found), "Get Attributes returns %s", optional_line(s, found));
}

/* Encrypt (AES, GCM) with the 12 bytes of `nonce` as the IV. */
static bool encrypt_once(session *s, const char *id, uint8_t nonce)
{
    kmip_bytes data = kit_bytes(s, 96, 16);
    kmip_encrypt_request request = KMIP_ENCRYPT_REQUEST_INIT;
    request.unique_identifier.text = id;
    request.cryptographic_parameters = gcm(s);
    request.data.data = data.data;
    request.data.len = data.len;
    request.iv_counter_nonce = kit_bytes(s, nonce, 12);
    kmip_encrypt_response encrypted = KMIP_ENCRYPT_RESPONSE_INIT;
    return GO(s, "Encrypt", kmip_encrypt, &request, &encrypted);
}

static bool usage_limits_count(session *s, const void *argument)
{
    (void)argument;
    const kmip_item *limits = keep_item(s, make_usage_limits(2));
    const char *id = NULL;
    if (!create_with(s, limits, &id) || !kit_activate(s, id)) {
        return false;
    }
    if (!encrypt_once(s, id, 97) || !encrypt_once(s, id, 98)) {
        return false;
    }
    bool third = encrypt_once(s, id, 99);
    outcome refused = set_aside(s);
    const kmip_item *found = NULL;
    if (!kit_attribute(s, id, KMIP_TAG_USAGE_LIMITS, &found)) {
        drop_aside(refused);
        return false;
    }
    note(s, "after three uses: %s", optional_line(s, found));
    if (third) {
        return fail_wrong(s, "a key limited to two uses encrypted three times");
    }
    fail_again(s, refused);
    if (!was_refused(s)) {
        return false;
    }
    note(s, "the third Encrypt is refused with %s", refusal_reason(s));
    forgive(s);
    /* 2.1 §4.59: the count is of the uses that remain. */
    int64_t count = -1;
    return ensure(s,
                  kmip_item_get_long_integer(
                      kmip_item_child(found, KMIP_TAG_USAGE_LIMITS_COUNT), &count) &&
                      count == 0,
                  "the Usage Limits Count is not 0 after the two uses");
}

static bool activation_date_in_the_past(session *s, const void *argument)
{
    (void)argument;
    const kmip_item *date = keep_item(s, kmip_item_date_time(KMIP_TAG_ACTIVATION_DATE, EARLIER));
    const char *id = NULL;
    return create_with(s, date, &id) && kit_expect_state(s, id, KMIP_STATE_ACTIVE);
}

static void special_cases(session *s)
{
    /* [attributes/rotate-name]
     * The server takes a Rotate Name written as a text, and gives it back.
     * KMIP: Rotate Name (4.53 in 2.1, 4.59 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Create"/>
     *   <RequestPayload>
     *     <ObjectType type="Enumeration" value="SymmetricKey"/>
     *     <Attributes>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <CryptographicLength type="Integer" value="256"/>
     *       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
     *       <RotateName type="TextString" value="kmipkit-interop-rotated"/>
     *     </Attributes>
     *   </RequestPayload> */
    check(s, AREA, "Rotate Name", "written as a Text String, as KMIP 3.0 writes it",
          "Create (AES-256, Rotate Name as a Text String); Get Attributes (Rotate Name), read "
          "by hand",
          rotate_name_as_text, NULL);

    /* [attributes/archive-date]
     * A key that was archived has the date of it.
     * KMIP: Archive (6.1.4); Archive Date (4.5).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Archive"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *   </RequestPayload> */
    check(s, AREA, "Archive Date", "set by the server: Archive Date after Archive",
          "Create (AES-256); Archive; Get Attributes (Archive Date)", archive_date, NULL);

    /* [attributes/short-unique-identifier/set-by-the-server-as-the-library]
     * The key has a Short Unique Identifier, as bytes, which the library reads.
     * KMIP: Short Unique Identifier (4.49 in 2.0, 4.56 in 2.1, 4.62 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="GetAttributes"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <AttributeReference type="Enumeration" value="ShortUniqueIdentifier"/>
     *   </RequestPayload> */
    check(s, AREA, "Short Unique Identifier", "set by the server, as the library reads it",
          "Create (AES-256); Get Attributes (Short Unique Identifier)", short_identifier_as_read,
          NULL);
    /* [attributes/short-unique-identifier/set-by-the-server-accepting-a-text]
     * The key has a Short Unique Identifier, and it is not empty, though it comes as text where
     * KMIP has bytes.
     * KMIP: Short Unique Identifier (4.49 in 2.0, 4.56 in 2.1, 4.62 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="GetAttributes"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <AttributeReference type="Enumeration" value="ShortUniqueIdentifier"/>
     *   </RequestPayload> */
    check(s, AREA, "Short Unique Identifier",
          "set by the server, accepting a Text String where the standard has a Byte String",
          "Create (AES-256); Get Attributes (Short Unique Identifier); the response is read by "
          "hand",
          short_identifier_by_hand, NULL);

    static const protected_key sensitive = {KMIP_TAG_SENSITIVE, true, 0};
    static const protected_key always_sensitive = {KMIP_TAG_SENSITIVE, true,
                                                   KMIP_TAG_ALWAYS_SENSITIVE};
    static const protected_key not_extractable = {KMIP_TAG_EXTRACTABLE, false, 0};
    static const protected_key never_extractable = {KMIP_TAG_EXTRACTABLE, false,
                                                    KMIP_TAG_NEVER_EXTRACTABLE};
    /* [attributes/sensitive]
     * Get refuses a key that was made Sensitive, when it is not asked for wrapped, and gives one
     * that was not.
     * KMIP: Sensitive (4.48 in 2.0, 4.55 in 2.1, 4.61 in 3.0); Get (6.1.19 in 2.0 and 2.1, 6.1.25
     * in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Create"/>
     *   <RequestPayload>
     *     <ObjectType type="Enumeration" value="SymmetricKey"/>
     *     <Attributes>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <CryptographicLength type="Integer" value="256"/>
     *       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
     *       <Sensitive type="Boolean" value="true"/>
     *     </Attributes>
     *   </RequestPayload> */
    check(s, AREA, "Sensitive", "a sensitive key is not returned in the clear",
          "Create (AES-256, Sensitive true); Create (AES-256); Get of the second, which must work; "
          "Get of the first, which must fail",
          protected_key_body, &sensitive);
    /* [attributes/always-sensitive]
     * A key that was made Sensitive is Always Sensitive.
     * KMIP: Always Sensitive (4.3).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="GetAttributes"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <AttributeReference type="Enumeration" value="AlwaysSensitive"/>
     *   </RequestPayload> */
    check(s, AREA, "Always Sensitive", "true for a key created sensitive",
          "Create (AES-256, Sensitive true); Get Attributes (Always Sensitive)",
          protected_key_body, &always_sensitive);
    /* [attributes/extractable]
     * Get refuses a key that was made not Extractable, and gives one that was not.
     * KMIP: Extractable (4.23 in 2.0 and 2.1, 4.26 in 3.0); Get (6.1.19 in 2.0 and 2.1, 6.1.25 in
     * 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Create"/>
     *   <RequestPayload>
     *     <ObjectType type="Enumeration" value="SymmetricKey"/>
     *     <Attributes>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <CryptographicLength type="Integer" value="256"/>
     *       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
     *       <Extractable type="Boolean" value="false"/>
     *     </Attributes>
     *   </RequestPayload> */
    check(s, AREA, "Extractable", "a key that is not extractable is not returned",
          "Create (AES-256, Extractable false); Create (AES-256); Get of the second, which must "
          "work; Get of the first, which must fail",
          protected_key_body, &not_extractable);
    /* [attributes/never-extractable]
     * A key that was made not Extractable is Never Extractable.
     * KMIP: Never Extractable (4.33 in 2.0 and 2.1, 4.37 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="GetAttributes"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <AttributeReference type="Enumeration" value="NeverExtractable"/>
     *   </RequestPayload> */
    check(s, AREA, "Never Extractable", "true for a key created not extractable",
          "Create (AES-256, Extractable false); Get Attributes (Never Extractable)",
          protected_key_body, &never_extractable);

    /* [attributes/fresh]
     * Fresh is false once a Get has given the key.
     * KMIP: Fresh (4.24 in 2.0 and 2.1, 4.27 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="GetAttributes"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <AttributeReference type="Enumeration" value="Fresh"/>
     *   </RequestPayload> */
    check(s, AREA, "Fresh", "false once the key has been returned",
          "Create (AES-256); Get; Get Attributes (Fresh)", fresh_after_get, NULL);
    /* [attributes/usage-limits]
     * A key for two objects encrypts two and refuses the third, and its count goes down.
     * KMIP: Usage Limits (4.52 in 2.0, 4.59 in 2.1, 4.69 in 3.0); Encrypt (6.1.17 in 2.0 and 2.1,
     * 6.1.23 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Create"/>
     *   <RequestPayload>
     *     <ObjectType type="Enumeration" value="SymmetricKey"/>
     *     <Attributes>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <CryptographicLength type="Integer" value="256"/>
     *       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
     *       <UsageLimits>
     *         <UsageLimitsTotal type="LongInteger" value="2"/>
     *         <UsageLimitsUnit type="Enumeration" value="Object"/>
     *       </UsageLimits>
     *     </Attributes>
     *   </RequestPayload> */
    check(s, AREA, "Usage Limits", "the count goes down with use",
          "Create (AES-256, Usage Limits: 2 objects); Activate; Encrypt (AES, GCM, "
          "IV/Counter/Nonce: 12 bytes) three times; Get Attributes (Usage Limits)",
          usage_limits_count, NULL);
    /* [attributes/activation-date]
     * A key made with an Activation Date that is past is Active at once.
     * KMIP: Activation Date (4.1); State (4.50 in 2.0, 4.57 in 2.1, 4.67 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Create"/>
     *   <RequestPayload>
     *     <ObjectType type="Enumeration" value="SymmetricKey"/>
     *     <Attributes>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <CryptographicLength type="Integer" value="256"/>
     *       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
     *       <ActivationDate type="DateTime" value="2023-11-14T22:13:20+00:00"/>
     *     </Attributes>
     *   </RequestPayload> */
    check(s, AREA, "Activation Date", "a date in the past at Create makes the key Active",
          "Create (AES-256, Activation Date in the past); Get Attributes (State)",
          activation_date_in_the_past, NULL);
}

/* ---- The Digest of the keys the server makes: it is calculated on the Key Material
 * ---- (2.1 section 4.21, 3.0 section 4.24), and says that two copies are one key. */

typedef struct digest_case {
    const char *variant;
    uint32_t algorithm;
    int32_t bits;
    bool is_private;
} digest_case;

/* Whether a Digest is that of the Key Material that a Get gives in the format it
 * says; `compared` is counted if it could be told. */
static bool digest_is_right(session *s, const char *id, const kmip_item *digest, int *compared)
{
    const kmip_bytes value = child_bytes(digest, KMIP_TAG_DIGEST_VALUE);
    if (value.data == NULL) {
        return true;
    }
    const uint32_t says = child_enumeration(digest, KMIP_TAG_KEY_FORMAT_TYPE);
    const uint32_t hash = child_enumeration(digest, KMIP_TAG_HASHING_ALGORITHM);
    kmip_get_request request = KMIP_GET_REQUEST_INIT;
    request.unique_identifier.text = id;
    request.key_format_type = says;
    const kmip_item *payload = NULL, *block = NULL;
    if (!kit_send_tolerant(s, "Get", KMIP_OPERATION_GET, &request, &payload)) {
        return false;
    }
    for (size_t i = 0; i < kmip_item_count(payload) && block == NULL; i++) {
        block = kmip_item_child(kmip_item_at(payload, i), KMIP_TAG_KEY_BLOCK);
    }
    const kmip_item *material = block != NULL ? kit_key_material(block) : NULL;
    if (!ensure(s, material != NULL, "Get returned no Key Material")) {
        return false;
    }
    kmip_bytes bytes, right;
    if (kmip_item_type(material) == KMIP_ITEM_TYPE_BYTE_STRING) {
        bytes = child_bytes(kmip_item_child(block, KMIP_TAG_KEY_VALUE), KMIP_TAG_KEY_MATERIAL);
    } else {
        /* A structure: of its TTLV. */
        kmip_buffer ttlv = KMIP_BUFFER_INIT;
        if (!session_settle(s, "Get",
                            kmip_item_encode(material, KMIP_ENCODING_TTLV, NULL, &ttlv,
                                             &s->error),
                            NULL)) {
            return false;
        }
        bytes = keep_buffer(s, ttlv);
    }
    if (!local_hashed(s, hash, bytes, &right)) {
        return true;
    }
    ++*compared;
    const uint32_t format = child_enumeration(block, KMIP_TAG_KEY_FORMAT_TYPE);
    return ensure(s, bytes_equal(value, right),
                  "the Digest is not the %s of the Key Material in %s, and says that it is of %s",
                  enum_name(s, KMIP_TAG_HASHING_ALGORITHM, hash),
                  format != 0 ? enum_name(s, KMIP_TAG_KEY_FORMAT_TYPE, format) : "no format",
                  says != 0 ? enum_name(s, KMIP_TAG_KEY_FORMAT_TYPE, says) : "no format");
}

static bool digest_of_the_key(session *s, const void *argument)
{
    const digest_case *of = argument;
    const char *id = NULL, *private_id = NULL, *public_id = NULL;
    if (of->algorithm == KMIP_CRYPTOGRAPHIC_ALGORITHM_AES) {
        if (!kit_create_aes(s, of->bits, CIPHER_USAGE, &id)) {
            return false;
        }
    } else {
        if (!kit_create_key_pair(s, of->algorithm, of->bits,
                                 of->algorithm == KMIP_CRYPTOGRAPHIC_ALGORITHM_EC
                                     ? KMIP_RECOMMENDED_CURVE_P_256
                                     : 0,
                                 KMIP_CRYPTOGRAPHIC_USAGE_MASK_SIGN,
                                 KMIP_CRYPTOGRAPHIC_USAGE_MASK_VERIFY, &private_id, &public_id)) {
            return false;
        }
        id = of->is_private ? private_id : public_id;
    }
    item_array digests;
    if (!kit_attributes(s, id, &(const uint32_t){KMIP_TAG_DIGEST}, 1, &digests)) {
        return false;
    }
    int compared = 0;
    for (size_t i = 0; i < digests.count; i++) {
        if (kmip_item_tag(digests.items[i]) == KMIP_TAG_DIGEST &&
            !digest_is_right(s, id, digests.items[i], &compared)) {
            return false;
        }
    }
    return compared > 0 || fail_not_run(s, "the server gives no Digest that can be compared");
}

static void digests_of_keys(session *s)
{
    static const digest_case CASES[] = {
        {"AES-256", KMIP_CRYPTOGRAPHIC_ALGORITHM_AES, 256, false},
        {"RSA-2048, the private key", KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA, 2048, true},
        {"RSA-2048, the public key", KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA, 2048, false},
        {"EC P-256, the private key", KMIP_CRYPTOGRAPHIC_ALGORITHM_EC, 256, true},
        {"EC P-256, the public key", KMIP_CRYPTOGRAPHIC_ALGORITHM_EC, 256, false},
    };
    for (size_t i = 0; i < sizeof CASES / sizeof CASES[0]; i++) {
        char *sent = format_text(
            "%s; Get Attributes (Digest); Get in the format the Digest says; the hash of its Key "
            "Material with OpenSSL",
            CASES[i].algorithm == KMIP_CRYPTOGRAPHIC_ALGORITHM_AES ? "Create" : "Create Key Pair");
        /* [attributes/digest-of-the-key-material]
         * The Digest that the server says of a key is the hash of its Key Material in the format
         * that the Digest names.
         * It makes 5 checks: AES-256 | RSA-2048, the private key | RSA-2048, the public key | EC
         * P-256, the private key | and more.
         * KMIP: Digest (4.21 in 2.0 and 2.1, 4.24 in 3.0).
         * It sends, in KMIP 2.1, for AES-256:
         *   <Operation type="Enumeration" value="GetAttributes"/>
         *   <RequestPayload>
         *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
         *     <AttributeReference type="Enumeration" value="Digest"/>
         *   </RequestPayload> */
        check(s, AREA, "Digest: of the Key Material", CASES[i].variant, sent, digest_of_the_key,
              &CASES[i]);
        free(sent);
    }
}

void checks_attributes(session *s)
{
    set_by_the_client(s);
    set_by_the_server(s);
    special_cases(s);
    digests_of_keys(s);
}
