/*
 * Small steps most checks share: see kit.h.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "checks.h"

/* ---- Bytes ------------------------------------------------------------------ */

kmip_bytes kit_bytes(session *s, uint8_t seed, size_t length)
{
    uint8_t *bytes = keep_new(s, length);
    for (size_t i = 0; i < length; i++) {
        bytes[i] = (uint8_t)((uint8_t)i * 31u + seed);
    }
    kmip_bytes result = {bytes, length};
    return result;
}

kmip_bytes bytes_of(const void *data, size_t length)
{
    kmip_bytes result = {data, length};
    return result;
}

kmip_bytes text_bytes(const char *text)
{
    return bytes_of(text, strlen(text));
}

bool bytes_equal(kmip_bytes a, kmip_bytes b)
{
    if (a.data == NULL || b.data == NULL) {
        return a.data == NULL && b.data == NULL;
    }
    return a.len == b.len && (a.len == 0 || memcmp(a.data, b.data, a.len) == 0);
}

const char *kit_hex(session *s, kmip_bytes bytes)
{
    char *all = keep_new(s, bytes.len * 2 + 1);
    for (size_t i = 0; i < bytes.len; i++) {
        snprintf(all + 2 * i, 3, "%02x", (unsigned)bytes.data[i]);
    }
    size_t length = bytes.len * 2;
    if (length > 48) {
        return keep_format(s, "%.16s\xE2\x80\xA6%s (%zu bytes)", all, all + length - 16,
                           bytes.len);
    }
    return all;
}

/* ---- Reading items ------------------------------------------------------------ */

const kmip_item *items_get(item_array items, uint32_t tag)
{
    for (size_t i = 0; i < items.count; i++) {
        if (kmip_item_tag(items.items[i]) == tag) {
            return items.items[i];
        }
    }
    return NULL;
}

bool items_contain(item_array items, const kmip_item *item)
{
    for (size_t i = 0; i < items.count; i++) {
        if (item_equal(items.items[i], item)) {
            return true;
        }
    }
    return false;
}

item_array kit_attribute_array(session *s, const kmip_attributes *attributes)
{
    item_array array = {NULL, kmip_attributes_count(attributes)};
    array.items = keep_new(s, array.count * sizeof *array.items);
    for (size_t i = 0; i < array.count; i++) {
        array.items[i] = kmip_attributes_at(attributes, i);
    }
    return array;
}

/* The text of a Name; none if the item is another thing. KMIP 3.0 made a
 * Text String of what is in 2.x a structure with the text and its type
 * (make_name builds the structure, and the library writes it as the version
 * has it): the same name is read back in either form. */
static kmip_bytes name_text(const kmip_item *item)
{
    if (kmip_item_tag(item) != KMIP_TAG_NAME) {
        return (kmip_bytes){0};
    }
    if (kmip_item_type(item) == KMIP_ITEM_TYPE_TEXT_STRING) {
        return kmip_item_get_text(item);
    }
    if (child_enumeration(item, KMIP_TAG_NAME_TYPE) != KMIP_NAME_TYPE_UNINTERPRETED_TEXT_STRING) {
        return (kmip_bytes){0};
    }
    return kmip_item_get_text(kmip_item_child(item, KMIP_TAG_NAME_VALUE));
}

bool item_equal(const kmip_item *a, const kmip_item *b)
{
    if (a == NULL || b == NULL) {
        return a == b;
    }
    kmip_bytes name = name_text(a), other = name_text(b);
    if (name.data != NULL && other.data != NULL) {
        return name.len == other.len && memcmp(name.data, other.data, name.len) == 0;
    }
    /* Two items are the same if they are written the same. */
    kmip_buffer first = KMIP_BUFFER_INIT, second = KMIP_BUFFER_INIT;
    bool equal = kmip_item_encode(a, KMIP_ENCODING_TTLV, NULL, &first, NULL) == KMIP_STATUS_OK &&
                 kmip_item_encode(b, KMIP_ENCODING_TTLV, NULL, &second, NULL) == KMIP_STATUS_OK &&
                 first.len == second.len && memcmp(first.data, second.data, first.len) == 0;
    kmip_buffer_free(&first);
    kmip_buffer_free(&second);
    return equal;
}

uint32_t child_enumeration(const kmip_item *parent, uint32_t tag)
{
    uint32_t value = 0;
    kmip_item_get_enumeration(kmip_item_child(parent, tag), &value);
    return value;
}

kmip_bytes child_bytes(const kmip_item *parent, uint32_t tag)
{
    return kmip_item_get_bytes(kmip_item_child(parent, tag));
}

const char *item_text(session *s, const kmip_item *item)
{
    char *text = kmip_item_copy_text(item);
    return text != NULL ? keep_string(s, text) : NULL;
}

const char *child_text(session *s, const kmip_item *parent, uint32_t tag)
{
    return item_text(s, kmip_item_child(parent, tag));
}

const char *item_line(session *s, const kmip_item *item)
{
    if (item == NULL) {
        return "nothing";
    }
    char *described = kmip_item_describe(item, NULL);
    if (described == NULL) {
        return "nothing";
    }
    /* One item per line, indented, becomes "Parent { Child: value, ... }"
     * without the braces: the lines joined with commas. */
    text line = {0};
    text_add(&line, "");
    bool start_of_line = true;
    for (const char *c = described; *c != '\0'; c++) {
        if (*c == '\n') {
            start_of_line = true;
        } else if (start_of_line && *c == ' ') {
            /* The indentation says nothing in one line. */
        } else {
            if (start_of_line && line.length > 0) {
                text_add(&line, ", ");
            }
            start_of_line = false;
            text_add_bytes(&line, c, 1);
        }
    }
    kmip_string_free(described);
    return keep_memory(s, line.data);
}

const char *items_line(session *s, item_array items)
{
    text line = {0};
    text_add(&line, "[");
    for (size_t i = 0; i < items.count; i++) {
        text_addf(&line, "%s%s", i > 0 ? "; " : "", item_line(s, items.items[i]));
    }
    text_add(&line, "]");
    return keep_memory(s, line.data);
}

/* ---- Building items ------------------------------------------------------------ */

kmip_item *make_name(const char *name)
{
    kmip_item *item = kmip_item_structure(KMIP_TAG_NAME);
    kmip_item_add(item, kmip_item_text(KMIP_TAG_NAME_VALUE, name));
    kmip_item_add(item, kmip_item_enumeration(KMIP_TAG_NAME_TYPE,
                                              KMIP_NAME_TYPE_UNINTERPRETED_TEXT_STRING));
    return item;
}

kmip_item *make_link(session *s, uint32_t link_type, const char *linked)
{
    kmip_item *item = kmip_item_structure(KMIP_TAG_LINK);
    kmip_item_add(item, kmip_item_enumeration(KMIP_TAG_LINK_TYPE, link_type));
    kmip_item_add(item, kmip_item_unique_identifier(KMIP_TAG_LINKED_OBJECT_IDENTIFIER, linked,
                                                    session_version(s)));
    return item;
}

uint32_t link_tag(session *s, uint32_t link_type)
{
    uint32_t tag = kmip_link_tag(link_type, session_version(s));
    return tag != 0 ? tag : KMIP_TAG_LINK;
}

kmip_item *make_link_attribute(session *s, uint32_t link_type, const char *linked)
{
    uint32_t tag = link_tag(s, link_type);
    if (tag == KMIP_TAG_LINK) {
        return make_link(s, link_type, linked);
    }
    return kmip_item_reference(tag, linked);
}

kmip_item *make_reference(uint32_t attribute_tag)
{
    return kmip_item_enumeration(KMIP_TAG_ATTRIBUTE_REFERENCE, attribute_tag);
}

/* The fields every key block ends with. */
static void finish_block(kmip_item *block, uint32_t algorithm, int32_t bits)
{
    if (algorithm != 0) {
        kmip_item_add(block, kmip_item_enumeration(KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM, algorithm));
    }
    if (bits != 0) {
        kmip_item_add(block, kmip_item_integer(KMIP_TAG_CRYPTOGRAPHIC_LENGTH, bits));
    }
}

kmip_item *make_key_block(uint32_t format, kmip_bytes material, uint32_t algorithm, int32_t bits)
{
    kmip_item *value = kmip_item_structure(KMIP_TAG_KEY_VALUE);
    kmip_item_add(value, kmip_item_bytes(KMIP_TAG_KEY_MATERIAL, material.data, material.len));
    kmip_item *block = kmip_item_structure(KMIP_TAG_KEY_BLOCK);
    kmip_item_add(block, kmip_item_enumeration(KMIP_TAG_KEY_FORMAT_TYPE, format));
    kmip_item_add(block, value);
    finish_block(block, algorithm, bits);
    return block;
}

kmip_item *make_transparent_block(uint32_t format, kmip_item *material, uint32_t algorithm,
                                  int32_t bits)
{
    kmip_item *value = kmip_item_structure(KMIP_TAG_KEY_VALUE);
    kmip_item_add(value, material);
    kmip_item *block = kmip_item_structure(KMIP_TAG_KEY_BLOCK);
    kmip_item_add(block, kmip_item_enumeration(KMIP_TAG_KEY_FORMAT_TYPE, format));
    kmip_item_add(block, value);
    finish_block(block, algorithm, bits);
    return block;
}

kmip_item *make_key(uint32_t tag, kmip_item *block)
{
    kmip_item *object = kmip_item_structure(tag);
    kmip_item_add(object, block);
    return object;
}

kmip_item *kit_symmetric_key(session *s, kmip_bytes material, uint32_t algorithm, int32_t bits)
{
    return keep_item(s, make_key(KMIP_TAG_SYMMETRIC_KEY,
                                 make_key_block(KMIP_KEY_FORMAT_TYPE_RAW, material, algorithm,
                                                bits)));
}

uint32_t kit_object_type(const kmip_item *object)
{
    switch (kmip_item_tag(object)) {
    case KMIP_TAG_CERTIFICATE:
        return KMIP_OBJECT_TYPE_CERTIFICATE;
    case KMIP_TAG_SYMMETRIC_KEY:
        return KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    case KMIP_TAG_PUBLIC_KEY:
        return KMIP_OBJECT_TYPE_PUBLIC_KEY;
    case KMIP_TAG_PRIVATE_KEY:
        return KMIP_OBJECT_TYPE_PRIVATE_KEY;
    case KMIP_TAG_SPLIT_KEY:
        return KMIP_OBJECT_TYPE_SPLIT_KEY;
    case KMIP_TAG_SECRET_DATA:
        return KMIP_OBJECT_TYPE_SECRET_DATA;
    case KMIP_TAG_OPAQUE_OBJECT:
        return KMIP_OBJECT_TYPE_OPAQUE_OBJECT;
    case KMIP_TAG_PGP_KEY:
        return KMIP_OBJECT_TYPE_PGP_KEY;
    case KMIP_TAG_CERTIFICATE_REQUEST:
        return KMIP_OBJECT_TYPE_CERTIFICATE_REQUEST;
    default:
        return 0;
    }
}

static void add_enumeration(kmip_item *parent, uint32_t tag, uint32_t value)
{
    if (value != 0) {
        kmip_item_add(parent, kmip_item_enumeration(tag, value));
    }
}

static void add_integer(kmip_item *parent, uint32_t tag, const int32_t *value)
{
    if (value != NULL) {
        kmip_item_add(parent, kmip_item_integer(tag, *value));
    }
}

kmip_item *make_parameters(const crypto_parameters *p)
{
    /* In the order the specification lists the fields. */
    kmip_item *item = kmip_item_structure(KMIP_TAG_CRYPTOGRAPHIC_PARAMETERS);
    add_enumeration(item, KMIP_TAG_BLOCK_CIPHER_MODE, p->block_cipher_mode);
    add_enumeration(item, KMIP_TAG_PADDING_METHOD, p->padding_method);
    add_enumeration(item, KMIP_TAG_HASHING_ALGORITHM, p->hashing_algorithm);
    add_enumeration(item, KMIP_TAG_KEY_ROLE_TYPE, p->key_role_type);
    add_enumeration(item, KMIP_TAG_DIGITAL_SIGNATURE_ALGORITHM, p->digital_signature_algorithm);
    add_enumeration(item, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM, p->cryptographic_algorithm);
    if (p->random_iv != NULL) {
        kmip_item_add(item, kmip_item_boolean(KMIP_TAG_RANDOM_IV, *p->random_iv));
    }
    add_integer(item, KMIP_TAG_IV_LENGTH, p->iv_length);
    add_integer(item, KMIP_TAG_TAG_LENGTH, p->tag_length);
    add_integer(item, KMIP_TAG_FIXED_FIELD_LENGTH, p->fixed_field_length);
    add_integer(item, KMIP_TAG_INVOCATION_FIELD_LENGTH, p->invocation_field_length);
    add_integer(item, KMIP_TAG_COUNTER_LENGTH, p->counter_length);
    add_integer(item, KMIP_TAG_INITIAL_COUNTER_VALUE, p->initial_counter_value);
    add_integer(item, KMIP_TAG_SALT_LENGTH, p->salt_length);
    add_enumeration(item, KMIP_TAG_MASK_GENERATOR, p->mask_generator);
    add_enumeration(item, KMIP_TAG_MASK_GENERATOR_HASHING_ALGORITHM,
                    p->mask_generator_hashing_algorithm);
    if (p->p_source.data != NULL) {
        kmip_item_add(item, kmip_item_bytes(KMIP_TAG_P_SOURCE, p->p_source.data, p->p_source.len));
    }
    add_integer(item, KMIP_TAG_TRAILER_FIELD, p->trailer_field);
    add_enumeration(item, KMIP_TAG_KEM_ALGORITHM, p->kem_algorithm);
    if (p->context_string.data != NULL) {
        kmip_item_add(item, kmip_item_bytes(KMIP_TAG_CONTEXT_STRING, p->context_string.data,
                                            p->context_string.len));
    }
    return item;
}

kmip_item *kit_parameters(session *s, const crypto_parameters *parameters)
{
    return keep_item(s, make_parameters(parameters));
}

kmip_item *kit_mode(session *s, uint32_t algorithm, uint32_t mode, uint32_t padding)
{
    crypto_parameters parameters = {0};
    parameters.block_cipher_mode = mode;
    static const int32_t tag_length = 16;
    parameters.tag_length = mode == KMIP_BLOCK_CIPHER_MODE_GCM ? &tag_length : NULL;
    parameters.padding_method = padding;
    parameters.cryptographic_algorithm = algorithm;
    return kit_parameters(s, &parameters);
}

kmip_item *kit_padded(session *s, uint32_t algorithm, uint32_t padding, uint32_t hash)
{
    crypto_parameters parameters = {0};
    parameters.padding_method = padding;
    parameters.hashing_algorithm = hash;
    parameters.cryptographic_algorithm = algorithm;
    if (hash != 0 && (padding == KMIP_PADDING_METHOD_OAEP || padding == KMIP_PADDING_METHOD_PSS)) {
        parameters.mask_generator = KMIP_MASK_GENERATOR_MGF1;
        parameters.mask_generator_hashing_algorithm = hash;
    }
    const int32_t salt_length = hash == KMIP_HASHING_ALGORITHM_SHA_512   ? 64
                                : hash == KMIP_HASHING_ALGORITHM_SHA_384 ? 48
                                                                         : 32;
    if (hash != 0 && padding == KMIP_PADDING_METHOD_PSS) {
        parameters.salt_length = &salt_length;
    }
    return kit_parameters(s, &parameters);
}

kmip_attributes *kit_key_attributes(session *s, uint32_t algorithm, int32_t bits, uint32_t usage)
{
    kmip_attributes *attributes = keep_attributes(s);
    kmip_attributes_add_enumeration(attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM, algorithm);
    kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, bits);
    kmip_attributes_add_mask(attributes, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK, usage);
    return attributes;
}

/* ---- Steps ------------------------------------------------------------------ */

bool kit_create_aes(session *s, int32_t bits, uint32_t usage, const char **id)
{
    kmip_attributes *attributes = keep_attributes(s);
    kmip_attributes_add_enumeration(attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                    KMIP_CRYPTOGRAPHIC_ALGORITHM_AES);
    kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, bits);
    kmip_attributes_add_name(attributes, new_name(s), 0);
    kmip_attributes_add_mask(attributes, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK, usage);
    kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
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

bool kit_activate(session *s, const char *id)
{
    kmip_activate_request request = KMIP_ACTIVATE_REQUEST_INIT;
    request.unique_identifier.text = id;
    kmip_activate_response activated = KMIP_ACTIVATE_RESPONSE_INIT;
    return GO(s, "Activate", kmip_activate, &request, &activated);
}

bool kit_active_aes(session *s, int32_t bits, uint32_t usage, const char **id)
{
    return kit_create_aes(s, bits, usage, id) && kit_activate(s, *id);
}

bool kit_register(session *s, const kmip_item *object, kmip_attributes *attributes,
                  const char **id)
{
    if (attributes == NULL) {
        attributes = keep_attributes(s);
    }
    kmip_attributes_add_name(attributes, new_name(s), 0);
    kmip_register_request request = KMIP_REGISTER_REQUEST_INIT;
    request.object_type = kit_object_type(object);
    request.attributes = attributes;
    request.object = object;
    kmip_register_response registered = KMIP_REGISTER_RESPONSE_INIT;
    if (!GO(s, "Register", kmip_register, &request, &registered)) {
        return false;
    }
    track(s, registered.unique_identifier.text);
    *id = registered.unique_identifier.text;
    return true;
}

int32_t kit_key_bits(uint32_t algorithm, size_t bytes)
{
    return (int32_t)(bytes * (algorithm == KMIP_CRYPTOGRAPHIC_ALGORITHM_3DES ? 7 : 8));
}

bool kit_register_symmetric(session *s, uint32_t algorithm, kmip_bytes material, uint32_t usage,
                            const char **id)
{
    return kit_register_symmetric_with(s, algorithm, material, usage, NULL, id);
}

bool kit_register_symmetric_with(session *s, uint32_t algorithm, kmip_bytes material,
                                 uint32_t usage, const crypto_parameters *parameters,
                                 const char **id)
{
    int32_t bits = kit_key_bits(algorithm, material.len);
    const kmip_item *key = kit_symmetric_key(s, material, algorithm, bits);
    kmip_attributes *attributes = kit_key_attributes(s, algorithm, bits, usage);
    if (parameters != NULL) {
        kmip_attributes_add_item(attributes, make_parameters(parameters));
    }
    return kit_register(s, key, attributes, id) && kit_activate(s, *id);
}

/* `by_value`: the algorithm goes as its number, unchecked, which is how an
 * algorithm of a later KMIP version is put in a message of this one (the
 * library does not write its name there). */
static bool create_key_pair(session *s, uint32_t algorithm, bool by_value, int32_t bits,
                            uint32_t curve, uint32_t private_usage, uint32_t public_usage,
                            const char **private_id, const char **public_id)
{
    const char *name = new_name(s);
    kmip_attributes *common = keep_attributes(s);
    if (by_value) {
        kmip_attributes_add_raw(
            common, kmip_item_enumeration(KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM, algorithm));
    } else {
        kmip_attributes_add_enumeration(common, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM, algorithm);
    }
    if (bits != 0) {
        kmip_attributes_add_integer(common, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, bits);
    }
    if (curve != 0) {
        kmip_item *domain = kmip_item_structure(KMIP_TAG_CRYPTOGRAPHIC_DOMAIN_PARAMETERS);
        kmip_item_add(domain, kmip_item_enumeration(KMIP_TAG_RECOMMENDED_CURVE, curve));
        kmip_attributes_add_item(common, domain);
    }
    kmip_attributes *private_attributes = keep_attributes(s);
    kmip_attributes_add_name(private_attributes, keep_format(s, "%s-private", name), 0);
    kmip_attributes_add_mask(private_attributes, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK,
                             private_usage);
    kmip_attributes *public_attributes = keep_attributes(s);
    kmip_attributes_add_name(public_attributes, keep_format(s, "%s-public", name), 0);
    kmip_attributes_add_mask(public_attributes, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK, public_usage);

    kmip_create_key_pair_request request = KMIP_CREATE_KEY_PAIR_REQUEST_INIT;
    request.common_attributes = common;
    request.private_key_attributes = private_attributes;
    request.public_key_attributes = public_attributes;
    kmip_create_key_pair_response pair = KMIP_CREATE_KEY_PAIR_RESPONSE_INIT;
    if (!GO(s, "Create Key Pair", kmip_create_key_pair, &request, &pair)) {
        return false;
    }
    track(s, pair.public_key_unique_identifier.text);
    track(s, pair.private_key_unique_identifier.text);
    *private_id = pair.private_key_unique_identifier.text;
    *public_id = pair.public_key_unique_identifier.text;
    return true;
}

bool kit_create_key_pair(session *s, uint32_t algorithm, int32_t bits, uint32_t curve,
                         uint32_t private_usage, uint32_t public_usage, const char **private_id,
                         const char **public_id)
{
    return create_key_pair(s, algorithm, false, bits, curve, private_usage, public_usage,
                           private_id, public_id);
}

bool kit_create_key_pair_by_value(session *s, uint32_t algorithm, int32_t bits, uint32_t curve,
                                  uint32_t private_usage, uint32_t public_usage,
                                  const char **private_id, const char **public_id)
{
    return create_key_pair(s, algorithm, true, bits, curve, private_usage, public_usage,
                           private_id, public_id);
}

bool kit_key_pair(session *s, uint32_t algorithm, int32_t bits, uint32_t curve,
                  uint32_t private_usage, uint32_t public_usage, const char **private_id,
                  const char **public_id)
{
    return kit_create_key_pair(s, algorithm, bits, curve, private_usage, public_usage,
                               private_id, public_id) &&
           kit_activate(s, *private_id) && kit_activate(s, *public_id);
}

bool kit_key_pair_by_value(session *s, uint32_t algorithm, int32_t bits, uint32_t curve,
                           uint32_t private_usage, uint32_t public_usage,
                           const char **private_id, const char **public_id)
{
    return kit_create_key_pair_by_value(s, algorithm, bits, curve, private_usage, public_usage,
                                        private_id, public_id) &&
           kit_activate(s, *private_id) && kit_activate(s, *public_id);
}

bool kit_attributes(session *s, const char *id, const uint32_t *tags, size_t count,
                    item_array *found)
{
    const kmip_item **references = keep_new(s, count * sizeof *references);
    for (size_t i = 0; i < count; i++) {
        references[i] = keep_item(s, make_reference(tags[i]));
    }
    kmip_get_attributes_request request = KMIP_GET_ATTRIBUTES_REQUEST_INIT;
    request.unique_identifier.text = id;
    if (count > 0) {
        request.attribute_references.items = references;
        request.attribute_references.count = count;
    }
    kmip_get_attributes_response answer = KMIP_GET_ATTRIBUTES_RESPONSE_INIT;
    if (!GO(s, "Get Attributes", kmip_get_attributes, &request, &answer)) {
        return false;
    }
    *found = kit_attribute_array(s, answer.attributes);
    return true;
}

bool kit_attribute(session *s, const char *id, uint32_t tag, const kmip_item **found)
{
    item_array all;
    if (!kit_attributes(s, id, &tag, 1, &all)) {
        return false;
    }
    *found = items_get(all, tag);
    return true;
}

bool was_gone(session *s)
{
    const char *reason = refusal_reason(s);
    return was_refused(s) && (strcmp(reason, "Item Not Found") == 0 ||
                              strcmp(reason, "Object Not Found") == 0 ||
                              strcmp(reason, "Object Destroyed") == 0);
}

bool is_sealed(session *s, kmip_bytes iv, kmip_bytes tag)
{
    return ensure(s, tag.len == 16, "the tag has %zu bytes, and 16 were asked for", tag.len) &&
           ensure(s, iv.len > 0, "the IV/Counter/Nonce is empty");
}

bool track_named(session *s, const kmip_locate_response *found, const char *name,
                 const char *wanted)
{
    bool own = false;
    static const uint32_t tag[] = {KMIP_TAG_NAME};
    outcome failure = set_aside(s);
    for (size_t i = 0; i < found->unique_identifiers.count; i++) {
        const char *id = found->unique_identifiers.items[i].text;
        item_array names = {0};
        bool its = false;
        if (id != NULL && kit_attributes(s, id, tag, 1, &names)) {
            for (size_t each = 0; each < names.count; each++) {
                kmip_bytes text = name_text(names.items[each]);
                its = its || (text.data != NULL && text.len == strlen(name) &&
                              memcmp(text.data, name, text.len) == 0);
            }
        }
        forgive(s);
        if (its) {
            track(s, id);
            own = own || (wanted != NULL && strcmp(id, wanted) == 0);
        } else {
            note(s, "Locate gives %s too, which is not of this check: it is left as it was",
                 id != NULL ? id : "an object");
        }
    }
    fail_again(s, failure);
    return own;
}

bool kit_state(session *s, const char *id, uint32_t *state)
{
    const kmip_item *found = NULL;
    if (!kit_attribute(s, id, KMIP_TAG_STATE, &found)) {
        return false;
    }
    if (!kmip_item_get_enumeration(found, state)) {
        return fail_wrong(s, "Get Attributes(State) returned %s", item_line(s, found));
    }
    return true;
}

bool kit_expect_state(session *s, const char *id, uint32_t expected)
{
    uint32_t found = 0;
    if (!kit_state(s, id, &found)) {
        return false;
    }
    return ensure(s, found == expected, "the State is %s, expected %s",
                  enum_name(s, KMIP_TAG_STATE, found), enum_name(s, KMIP_TAG_STATE, expected));
}

bool kit_revoke(session *s, const char *id, uint32_t revocation_reason_code)
{
    kmip_item *reason = keep_item(s, kmip_item_structure(KMIP_TAG_REVOCATION_REASON));
    kmip_item_add(reason,
                  kmip_item_enumeration(KMIP_TAG_REVOCATION_REASON_CODE, revocation_reason_code));
    kmip_item_add(reason,
                  kmip_item_text(KMIP_TAG_REVOCATION_MESSAGE, "kmipkit interoperability test"));
    kmip_revoke_request request = KMIP_REVOKE_REQUEST_INIT;
    request.unique_identifier.text = id;
    request.revocation_reason = reason;
    kmip_revoke_response revoked = KMIP_REVOKE_RESPONSE_INIT;
    return GO(s, "Revoke", kmip_revoke, &request, &revoked);
}

bool kit_get(session *s, const char *id, const kmip_item **object)
{
    kmip_get_request request = KMIP_GET_REQUEST_INIT;
    request.unique_identifier.text = id;
    kmip_get_response got = KMIP_GET_RESPONSE_INIT;
    if (!GO(s, "Get", kmip_get, &request, &got)) {
        return false;
    }
    *object = got.object;
    return true;
}

const kmip_item *kit_key_block(const kmip_item *object)
{
    switch (kmip_item_tag(object)) {
    case KMIP_TAG_PRIVATE_KEY:
    case KMIP_TAG_PUBLIC_KEY:
    case KMIP_TAG_SYMMETRIC_KEY:
    case KMIP_TAG_PGP_KEY:
    case KMIP_TAG_SECRET_DATA:
    case KMIP_TAG_SPLIT_KEY:
        return kmip_item_child(object, KMIP_TAG_KEY_BLOCK);
    default:
        return NULL;
    }
}

const kmip_item *kit_key_material(const kmip_item *block)
{
    /* The Key Value of a wrapped key is a Byte String, with nothing inside. */
    return kmip_item_child(kmip_item_child(block, KMIP_TAG_KEY_VALUE), KMIP_TAG_KEY_MATERIAL);
}

bool kit_key_bytes(session *s, const kmip_item *object, kmip_bytes *bytes)
{
    kmip_buffer key = KMIP_BUFFER_INIT;
    if (kmip_object_key_bytes(object, session_version(s), &key, NULL) != KMIP_STATUS_OK) {
        return false;
    }
    *bytes = keep_buffer(s, key);
    return true;
}

bool kit_get_bytes(session *s, const char *id, kmip_bytes *bytes)
{
    return kit_get_bytes_of(s, id, KMIP_OBJECT_TYPE_SYMMETRIC_KEY, bytes);
}

bool kit_get_bytes_of(session *s, const char *id, uint32_t object_type, kmip_bytes *bytes)
{
    const kmip_item *object = NULL;
    if (!kit_get(s, id, &object) ||
        !ensure(s, kit_object_type(object) == object_type, "Get returned a %s, not a %s",
                kit_describe(s, object), enum_name(s, KMIP_TAG_OBJECT_TYPE, object_type))) {
        return false;
    }
    const kmip_item *block = kit_key_block(object);
    if (block == NULL) {
        return fail_wrong(s, "Get returned no key block");
    }
    return kit_block_bytes(s, block, bytes);
}

bool kit_get_block(session *s, const char *id, uint32_t format, const kmip_item **block)
{
    kmip_get_request request = KMIP_GET_REQUEST_INIT;
    request.unique_identifier.text = id;
    request.key_format_type = format;
    kmip_get_response got = KMIP_GET_RESPONSE_INIT;
    if (!GO(s, "Get", kmip_get, &request, &got)) {
        return false;
    }
    *block = kit_key_block(got.object);
    if (*block == NULL) {
        return fail_wrong(s, "Get returned no key block: %s", kit_describe(s, got.object));
    }
    return true;
}

bool kit_public_key_info(session *s, const char *id, kmip_bytes *der)
{
    const kmip_item *block = NULL;
    if (kit_get_block(s, id, KMIP_KEY_FORMAT_TYPE_X_509, &block)) {
        return kit_block_bytes(s, block, der);
    }
    if (!was_refused(s)) {
        return false;
    }
    outcome refused = set_aside(s);
    if (kit_get_block(s, id, KMIP_KEY_FORMAT_TYPE_PKCS_8, &block)) {
        drop_aside(refused);
        if (!kit_block_bytes(s, block, der)) {
            return false;
        }
        note(s, "the server refuses the public key in X.509 and gives it as PKCS#8, a name KMIP "
                "has for private keys only");
        return true;
    }
    if (!was_refused(s)) {
        drop_aside(refused);
        return false;
    }
    forgive(s);
    if (!kit_get_block(s, id, 0, &block)) {
        forgive(s);
        return fail_again(s, refused);
    }
    drop_aside(refused);
    uint32_t format = child_enumeration(block, KMIP_TAG_KEY_FORMAT_TYPE);
    note(s, "the server refuses the public key in X.509: read as it gives it, %s",
         enum_name(s, KMIP_TAG_KEY_FORMAT_TYPE, format));
    if (format == KMIP_KEY_FORMAT_TYPE_RAW) {
        kmip_bytes raw;
        return kit_block_bytes(s, block, &raw) &&
               raw_public_info(s, child_enumeration(block, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM), raw,
                               der);
    }
    EVP_PKEY *key = public_of(s, block);
    return key != NULL && local_ok(s, local_public_key_to_der(s, key, der));
}

bool kit_block_bytes(session *s, const kmip_item *block, kmip_bytes *bytes)
{
    const kmip_item *material = kit_key_material(block);
    uint32_t format = child_enumeration(block, KMIP_TAG_KEY_FORMAT_TYPE);
    if (kmip_item_type(material) == KMIP_ITEM_TYPE_BYTE_STRING) {
        *bytes = kmip_item_get_bytes(material);
        return true;
    }
    if (material != NULL && format == KMIP_KEY_FORMAT_TYPE_TRANSPARENT_SYMMETRIC_KEY &&
        kmip_item_child(material, KMIP_TAG_KEY) != NULL) {
        *bytes = child_bytes(material, KMIP_TAG_KEY);
        return true;
    }
    return fail_wrong(s, "the key block (%s) has no byte-string key material: %s",
                      enum_name(s, KMIP_TAG_KEY_FORMAT_TYPE, format),
                      material == NULL ? "nothing" : "another structure");
}

const char *kit_describe(session *s, const kmip_item *object)
{
    const char *type = enum_name(s, KMIP_TAG_OBJECT_TYPE, kit_object_type(object));
    const kmip_item *block = kit_key_block(object);
    if (block == NULL) {
        return type;
    }
    return keep_format(
        s, "%s with a %s key block%s", type,
        enum_name(s, KMIP_TAG_KEY_FORMAT_TYPE, child_enumeration(block, KMIP_TAG_KEY_FORMAT_TYPE)),
        kmip_item_child(block, KMIP_TAG_KEY_WRAPPING_DATA) != NULL ? " (wrapped)" : "");
}

/* ---- Reading what the library rejects ---------------------------------------- */

/*
 * INTEROP (2026-12-08, Cosmian KMS 5.30.0)
 * Change: a copy of an item of a response in which Short Unique Identifier
 *   sent as a Text String becomes a Byte String, and Protection Period,
 *   Rotate Interval and Rotate Offset sent as Long Integers become
 *   Intervals.
 * Reason: Cosmian KMS sends them so, the library rejects the whole response
 *   (rightly), and the checks of Export and Get Attributes could not look at
 *   the rest of it. The variants "as the library reads it" of those checks
 *   record the rejection itself.
 * Standard: KMIP 2.1 section 4.47 (Short Unique Identifier is a Byte
 *   String), 4.38, 4.63 and 4.66 (Interval).
 *
 * The attributes of a later KMIP version than the message's are left out
 * too: the server has no business sending them, and the library rejects
 * them.
 */
static kmip_item *tolerable(const kmip_item *item, uint32_t version)
{
    uint32_t tag = kmip_item_tag(item);
    uint32_t type = kmip_item_type(item);
    if (type == KMIP_ITEM_TYPE_STRUCTURE) {
        kmip_item *copy = kmip_item_structure(tag);
        for (size_t i = 0; i < kmip_item_count(item); i++) {
            const kmip_item *child = kmip_item_at(item, i);
            uint32_t child_tag = kmip_item_tag(child);
            /* A tag the standard does not define at all (a vendor's) stays. */
            if (tag == KMIP_TAG_ATTRIBUTES && kmip_tag_name(child_tag) != NULL &&
                !kmip_tag_in_version(child_tag, version)) {
                continue;
            }
            kmip_item_add(copy, tolerable(child, version));
        }
        return copy;
    }
    if (type == KMIP_ITEM_TYPE_TEXT_STRING && tag == KMIP_TAG_SHORT_UNIQUE_IDENTIFIER) {
        kmip_bytes text = kmip_item_get_text(item);
        return kmip_item_bytes(tag, text.data, text.len);
    }
    int64_t seconds = 0;
    if (type == KMIP_ITEM_TYPE_LONG_INTEGER &&
        (tag == KMIP_TAG_PROTECTION_PERIOD || tag == KMIP_TAG_ROTATE_INTERVAL ||
         tag == KMIP_TAG_ROTATE_OFFSET) &&
        kmip_item_get_long_integer(item, &seconds)) {
        uint32_t interval = seconds < 0 || seconds > UINT32_MAX ? UINT32_MAX : (uint32_t)seconds;
        return kmip_item_interval(tag, interval);
    }
    return kmip_item_clone(item);
}

/* Sends a request and gives the payload of the response as the server sent
 * it (kmip_send_raw), after tolerable() has rewritten it. It arrives whole
 * the flexible way too: a raw send never sets attributes apart. */
bool kit_send_tolerant(session *s, const char *step, uint32_t operation, const void *request,
                       const kmip_item **payload)
{
    kmip_client *client = session_client(s);
    if (client == NULL) {
        return false;
    }
    kmip_item *sent = NULL;
    kmip_error *error = NULL;
    kmip_status status = kmip_send_raw(client, operation, request, NULL, &sent, &error);
    if (status != KMIP_STATUS_OK) {
        if (kmip_error_is_connection_failure(error)) {
            session_reconnect(s);
        }
        return fail_step(s, step, status, error);
    }
    *payload = keep_item(s, tolerable(sent, session_version(s)));
    kmip_item_free(sent);
    return true;
}

/* Whether the State among these attributes, if there is one, is an
 * Enumeration: the one attribute the checks of the tolerant reading compare
 * the value of. Rust decodes them all. */
static bool state_is_readable(session *s, const char *step, item_array attributes)
{
    const kmip_item *state = items_get(attributes, KMIP_TAG_STATE);
    if (state == NULL || kmip_item_type(state) == KMIP_ITEM_TYPE_ENUMERATION) {
        return true;
    }
    set_failure(s, unreadable(step, "the response cannot be read, even accepting the encodings "
                                    "of `kit::tolerable`: State is not an Enumeration"));
    return false;
}

bool kit_export(session *s, const kmip_export_request *request, exported *out)
{
    const kmip_item *payload = NULL;
    if (!kit_send_tolerant(s, "Export", KMIP_OPERATION_EXPORT, request, &payload)) {
        return false;
    }
    memset(out, 0, sizeof *out);
    out->object_type = child_enumeration(payload, KMIP_TAG_OBJECT_TYPE);
    out->unique_identifier = child_text(s, payload, KMIP_TAG_UNIQUE_IDENTIFIER);
    const kmip_item *attributes = kmip_item_child(payload, KMIP_TAG_ATTRIBUTES);
    out->attributes.count = kmip_item_count(attributes);
    out->attributes.items = keep_new(s, out->attributes.count * sizeof *out->attributes.items);
    for (size_t i = 0; i < out->attributes.count; i++) {
        out->attributes.items[i] = kmip_item_at(attributes, i);
    }
    /* The object is the field that is a managed object. */
    for (size_t i = 0; i < kmip_item_count(payload); i++) {
        if (kit_object_type(kmip_item_at(payload, i)) != 0) {
            out->object = kmip_item_at(payload, i);
        }
    }
    if (out->object == NULL) {
        return fail_wrong(s, "Export: the response has no object");
    }
    return state_is_readable(s, "Export", out->attributes);
}

bool kit_all_attributes(session *s, const char *id, item_array *found)
{
    kmip_get_attributes_request request = KMIP_GET_ATTRIBUTES_REQUEST_INIT;
    request.unique_identifier.text = id;
    const kmip_item *payload = NULL;
    if (!kit_send_tolerant(s, "Get Attributes", KMIP_OPERATION_GET_ATTRIBUTES, &request,
                           &payload)) {
        return false;
    }
    const kmip_item *attributes = kmip_item_child(payload, KMIP_TAG_ATTRIBUTES);
    found->count = kmip_item_count(attributes);
    found->items = keep_new(s, found->count * sizeof *found->items);
    for (size_t i = 0; i < found->count; i++) {
        found->items[i] = kmip_item_at(attributes, i);
    }
    return state_is_readable(s, "Get Attributes", *found);
}
