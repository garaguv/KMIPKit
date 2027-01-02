/*
 * Small steps most checks share: making keys on the server, reading
 * attributes, building parameters. The counterpart of
 * verifications/runners/rust/src/kit.rs.
 *
 * Where the Rust library has a type for each structure of KMIP (a key block,
 * an attribute, cryptographic parameters), the C ABI has items: a tag, a
 * type and a value or other items inside. The functions here build and read
 * the items the checks use most.
 *
 * WHO OWNS AN ITEM: a function called make_*() returns an item nobody owns
 * yet. Give it to a parent with kmip_item_add(), to a list with
 * kmip_attributes_add_item(), or to the session with keep_item(). A
 * function called kit_*() returns something the session already keeps.
 */

#ifndef KMIPKIT_VERIFY_KIT_H
#define KMIPKIT_VERIFY_KIT_H

#include "verify.h"

/* Encrypt and Decrypt. */
#define CIPHER_USAGE \
    (KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT | KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT)
/* MAC Generate and MAC Verify. */
#define MAC_USAGE \
    (KMIP_CRYPTOGRAPHIC_USAGE_MASK_MAC_GENERATE | KMIP_CRYPTOGRAPHIC_USAGE_MASK_MAC_VERIFY)
/* Wrap Key and Unwrap Key, and Encrypt and Decrypt (the server wraps by
 * encrypting). */
#define WRAP_USAGE                                                                \
    (KMIP_CRYPTOGRAPHIC_USAGE_MASK_WRAP_KEY | KMIP_CRYPTOGRAPHIC_USAGE_MASK_UNWRAP_KEY | \
     CIPHER_USAGE)

/* ---- Bytes ------------------------------------------------------------------ */

/* Bytes that are different for every `seed`, to use as keys and data; kept
 * by the session. */
kmip_bytes kit_bytes(session *s, uint8_t seed, size_t length);
/* `length` bytes at `data`, as a kmip_bytes. Nothing is copied. */
kmip_bytes bytes_of(const void *data, size_t length);
/* The bytes of a C string, without its final zero. Nothing is copied. */
kmip_bytes text_bytes(const char *text);
/* Whether both have the same bytes. A null `data` is equal only to another. */
bool bytes_equal(kmip_bytes a, kmip_bytes b);
/* Lower-case hexadecimal, shortened in the middle when long; kept. */
const char *kit_hex(session *s, kmip_bytes bytes);

/* ---- Reading items ------------------------------------------------------------ */

/* Several items that belong to something else (a response, a list). */
typedef struct item_array {
    const kmip_item **items;
    size_t count;
} item_array;

/* The first item with this tag, or NULL. */
const kmip_item *items_get(item_array items, uint32_t tag);
/* Whether one of the items is equal to `item`. */
bool items_contain(item_array items, const kmip_item *item);
/* The attributes of a list as an array, kept by the session. */
item_array kit_attribute_array(session *s, const kmip_attributes *attributes);

/* Whether two items are the same: tag, type and value, all the way down. */
bool item_equal(const kmip_item *a, const kmip_item *b);
/* The value of the Enumeration `tag` directly inside `parent`; 0 if there
 * is none (no enumeration of KMIP has the value 0 but Result Status). */
uint32_t child_enumeration(const kmip_item *parent, uint32_t tag);
/* The bytes of the Byte String or Big Integer `tag` directly inside
 * `parent`; `data` is NULL if there is none. They belong to `parent`. */
kmip_bytes child_bytes(const kmip_item *parent, uint32_t tag);
/* The text of the item `tag` directly inside `parent` as a C string kept by
 * the session, or NULL. */
const char *child_text(session *s, const kmip_item *parent, uint32_t tag);
/* The text of an item as a C string kept by the session, or NULL. */
const char *item_text(session *s, const kmip_item *item);
/* An item in one line, for messages: what kmip_item_describe() says, with
 * its lines joined. "nothing" for NULL. Kept by the session. */
const char *item_line(session *s, const kmip_item *item);
/* The same for several items: "[a, b]". */
const char *items_line(session *s, item_array items);

/* ---- Building items ------------------------------------------------------------ */

/* The attribute Name, of type Uninterpreted Text String. */
kmip_item *make_name(const char *name);
/* A Link attribute of `link_type` to the object `linked`. */
kmip_item *make_link(session *s, uint32_t link_type, const char *linked);
/* The tag of the attribute that holds a link of this type, and the attribute:
 * 2.x has one Link with its type inside (make_link); 3.0, an attribute for
 * each type. */
uint32_t link_tag(session *s, uint32_t link_type);
kmip_item *make_link_attribute(session *s, uint32_t link_type, const char *linked);
/* An Attribute Reference to a standard attribute. */
kmip_item *make_reference(uint32_t attribute_tag);
/* A key block whose key material is a byte string in `format`. `algorithm`
 * 0 and `bits` 0 leave those fields out. */
kmip_item *make_key_block(uint32_t format, kmip_bytes material, uint32_t algorithm, int32_t bits);
/* A key block with a transparent key structure: `material` is the Key
 * Material structure, which the block becomes the owner of. */
kmip_item *make_transparent_block(uint32_t format, kmip_item *material, uint32_t algorithm,
                                  int32_t bits);
/* A managed object that is a key block and nothing else: `tag` is
 * KMIP_TAG_SYMMETRIC_KEY, KMIP_TAG_PUBLIC_KEY or KMIP_TAG_PRIVATE_KEY. The
 * object becomes the owner of the block. */
kmip_item *make_key(uint32_t tag, kmip_item *block);
/* A Symmetric Key with `material` in the Raw format; kept by the session. */
kmip_item *kit_symmetric_key(session *s, kmip_bytes material, uint32_t algorithm, int32_t bits);
/* The Object Type of a managed object item, from its tag; 0 if it is not one. */
uint32_t kit_object_type(const kmip_item *object);

/* Cryptographic Parameters. Zero and NULL mean "not given"; an optional
 * number is a pointer, as in the ABI (`.tag_length = &(int32_t){16}`). */
typedef struct crypto_parameters {
    uint32_t block_cipher_mode;
    uint32_t padding_method;
    uint32_t hashing_algorithm;
    uint32_t key_role_type;
    uint32_t digital_signature_algorithm;
    uint32_t cryptographic_algorithm;
    const bool *random_iv;
    const int32_t *iv_length;
    const int32_t *tag_length;
    const int32_t *fixed_field_length;
    const int32_t *invocation_field_length;
    const int32_t *counter_length;
    const int32_t *initial_counter_value;
    const int32_t *salt_length;
    uint32_t mask_generator;
    uint32_t mask_generator_hashing_algorithm;
    kmip_bytes p_source;
    const int32_t *trailer_field;
    uint32_t kem_algorithm;    /* KMIP 3.0 */
    kmip_bytes context_string; /* KMIP 3.0 */
} crypto_parameters;

/* The Cryptographic Parameters structure; kept by the session. */
kmip_item *kit_parameters(session *s, const crypto_parameters *parameters);
/* The same, owned by nobody: to put inside another structure. */
kmip_item *make_parameters(const crypto_parameters *parameters);
/* Cryptographic parameters for a block cipher mode (`padding` 0: none). GCM
 * has its Tag Length, which KMIP 2.1 (4.16) says SHALL be provided. */
kmip_item *kit_mode(session *s, uint32_t algorithm, uint32_t mode, uint32_t padding);
/* Cryptographic parameters naming an algorithm, a padding and a hash (0:
 * not given). The paddings with a mask, OAEP and PSS, name its hash too, the
 * same one: KMIP 2.1 (4.16) says SHA-1 for one that is left out, whatever the
 * other is. PSS has its Salt Length too, that of the digest: one left out is
 * the block size. */
kmip_item *kit_padded(session *s, uint32_t algorithm, uint32_t padding, uint32_t hash);
/* The attributes for registering a key: Cryptographic Algorithm,
 * Cryptographic Length and Cryptographic Usage Mask. Kept by the session. */
kmip_attributes *kit_key_attributes(session *s, uint32_t algorithm, int32_t bits, uint32_t usage);

/* ---- Steps ------------------------------------------------------------------ */
/* Each returns false, with the failure recorded, if the server or the
 * library did not do it. Identifiers and items they give are kept by the
 * session. */

/* Create: an AES key, named, in the Pre-Active state. */
bool kit_create_aes(session *s, int32_t bits, uint32_t usage, const char **id);
/* Activate. */
bool kit_activate(session *s, const char *id);
/* Create and Activate: an AES key ready to use. */
bool kit_active_aes(session *s, int32_t bits, uint32_t usage, const char **id);
/* Register: stores `object` with `attributes` (may be NULL) and a name. */
bool kit_register(session *s, const kmip_item *object, kmip_attributes *attributes,
                  const char **id);
/* The Cryptographic Length of a key of this many bytes: that of a 3DES key
 * does not count the parity bit every byte has. */
int32_t kit_key_bits(uint32_t algorithm, size_t bytes);
/* Register and Activate: a symmetric key the check knows the bytes of. */
bool kit_register_symmetric(session *s, uint32_t algorithm, kmip_bytes material, uint32_t usage,
                            const char **id);
/* The same, with these Cryptographic Parameters as an attribute of the key;
 * NULL for none. */
bool kit_register_symmetric_with(session *s, uint32_t algorithm, kmip_bytes material,
                                 uint32_t usage, const crypto_parameters *parameters,
                                 const char **id);
/* Create Key Pair, leaving both keys Pre-Active. `bits` 0 and `curve` 0
 * leave Cryptographic Length and Cryptographic Domain Parameters out. */
bool kit_create_key_pair(session *s, uint32_t algorithm, int32_t bits, uint32_t curve,
                         uint32_t private_usage, uint32_t public_usage, const char **private_id,
                         const char **public_id);
/* Create Key Pair and Activate both keys. */
bool kit_key_pair(session *s, uint32_t algorithm, int32_t bits, uint32_t curve,
                  uint32_t private_usage, uint32_t public_usage, const char **private_id,
                  const char **public_id);
/* The same two, with the algorithm sent as its number, unchecked: an
 * algorithm of a later KMIP version in a message of this one. */
bool kit_create_key_pair_by_value(session *s, uint32_t algorithm, int32_t bits, uint32_t curve,
                                  uint32_t private_usage, uint32_t public_usage,
                                  const char **private_id, const char **public_id);
bool kit_key_pair_by_value(session *s, uint32_t algorithm, int32_t bits, uint32_t curve,
                           uint32_t private_usage, uint32_t public_usage,
                           const char **private_id, const char **public_id);
/* Get Attributes: the attributes with these tags (all, if `count` is 0). */
bool kit_attributes(session *s, const char *id, const uint32_t *tags, size_t count,
                    item_array *found);
/* Get Attributes: the one attribute with this tag; NULL if the object does
 * not have it. */
bool kit_attribute(session *s, const char *id, uint32_t tag, const kmip_item **found);
/* Whether the attempt failed because the server says that it does not have the
 * object, and not that this client may not see it. */
bool was_gone(session *s);
/* What AES-GCM gave is as it was asked for: a tag of 16 bytes, and an IV. */
bool is_sealed(session *s, kmip_bytes iv, kmip_bytes tag);
/* Tracks those of `found`, what Locate gives by a Name that only this check
 * uses, that have it. A server may give others too, which are not of the
 * check: they are told, and never destroyed. */
bool track_named(session *s, const kmip_locate_response *found, const char *name,
                 const char *wanted);
/* Get Attributes: the State of an object. */
bool kit_state(session *s, const char *id, uint32_t *state);
/* Fails unless the object is in `expected` state. */
bool kit_expect_state(session *s, const char *id, uint32_t expected);
/* Revoke with this reason. */
bool kit_revoke(session *s, const char *id, uint32_t revocation_reason_code);
/* Get: the object. */
bool kit_get(session *s, const char *id, const kmip_item **object);
/* Get: the bytes of a Symmetric Key. */
bool kit_get_bytes(session *s, const char *id, kmip_bytes *bytes);
/* Get: the bytes of an object, which must be of this type. */
bool kit_get_bytes_of(session *s, const char *id, uint32_t object_type, kmip_bytes *bytes);
/* Get in a format (0: the server's choice): the key block. */
bool kit_get_block(session *s, const char *id, uint32_t format, const kmip_item **block);
/* The SubjectPublicKeyInfo of a public key, by whatever name this server
 * gives it: a check that tries something else does not fail for a format.
 *
 * It is the format X.509 of KMIP, whose PKCS#8 is of private keys only. A
 * server that refuses it is asked as Cosmian KMS calls it, and then for the
 * key as it gives it when nobody says a format. */
bool kit_public_key_info(session *s, const char *id, kmip_bytes *der);

/* The key (or secret) of an object as bytes, if its key material is a byte
 * string that is not wrapped; false, recording nothing, if it is not. */
bool kit_key_bytes(session *s, const kmip_item *object, kmip_bytes *bytes);
/* The key block of an object, or NULL if it is one that has none. */
const kmip_item *kit_key_block(const kmip_item *object);
/* The Key Material of a key block that is not wrapped, or NULL. */
const kmip_item *kit_key_material(const kmip_item *block);
/* The byte-string key material of a key block; fails the check if it has
 * none. */
bool kit_block_bytes(session *s, const kmip_item *block, kmip_bytes *bytes);
/* What an object is, without its secrets, for messages. */
const char *kit_describe(session *s, const kmip_item *object);

/* What Export answered, read by kit_export(). */
typedef struct exported {
    uint32_t object_type;
    const char *unique_identifier;
    const kmip_item *object;
    item_array attributes;
} exported;

/* Sends a request and gives the fields of the response payload as the
 * server sent them, after tolerating what Cosmian KMS 5.30.0 sends in a way
 * the library rejects (see kit.c). `operation` and `request` are as in
 * kmip_send(). `payload` receives a Response Payload structure. */
bool kit_send_tolerant(session *s, const char *step, uint32_t operation, const void *request,
                       const kmip_item **payload);
/* Export, read tolerantly (see kit_send_tolerant): the check "Export as the
 * library reads it" records what happens without that. */
bool kit_export(session *s, const kmip_export_request *request, exported *out);
/* Get Attributes for every attribute, read tolerantly. */
bool kit_all_attributes(session *s, const char *id, item_array *found);

#endif /* KMIPKIT_VERIFY_KIT_H */
