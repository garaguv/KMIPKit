/*
 * What changing keys and algorithms over time needs of a server: where the
 * Name of a key goes when it is re-keyed, whether the old key still opens
 * what it encrypted, how the key in use is found again, whether a batch can
 * re-encrypt without the plaintext leaving the server, and the attributes
 * that say how safe a key must be. Each row measures something a later
 * choice of the library depends on
 * (docs/decisions/0036-crypto-agility-a-package-of-its-own.md).
 *
 * The counterpart of verifications/runners/rust/src/checks/agility.rs: the same
 * checks, in the same order, with the same rows, variants and texts.
 */

/* nanosleep */
#define _POSIX_C_SOURCE 200809L

#include <string.h>
#include <time.h>

#include "checks.h"

#define AREA AREA_ROTATION

/* The plaintext the checks encrypt. */
static const char PLAINTEXT[] = "kmipkit crypto-agility";

static kmip_bytes plaintext(void)
{
    return text_bytes(PLAINTEXT);
}

static void wait_ms(long milliseconds)
{
    struct timespec pause = {milliseconds / 1000, (milliseconds % 1000) * 1000000L};
    nanosleep(&pause, NULL);
}

/* Data of a cryptographic operation that is these bytes. */
static kmip_data data_of(kmip_bytes bytes)
{
    kmip_data data = {bytes.data, bytes.len, KMIP_DATA_BYTES, 0};
    return data;
}

/* The identifiers of a list as the Rust verifier prints them:
 * [Id("a"), Id("b")]. Kept by the session. */
static const char *ids_line(session *s, const char *const *ids, size_t count)
{
    text line = {0};
    text_add(&line, "[");
    for (size_t i = 0; i < count; i++) {
        text_addf(&line, "%sId(\"%s\")", i > 0 ? ", " : "", ids[i] != NULL ? ids[i] : "");
    }
    text_add(&line, "]");
    return keep_memory(s, line.data);
}

/* The identifiers a Locate found, as ids_line() prints them. */
static const char *found_line(session *s, kmip_id_list ids)
{
    const char **texts = keep_new(s, (ids.count + 1) * sizeof *texts);
    for (size_t i = 0; i < ids.count; i++) {
        texts[i] = ids.items[i].text;
    }
    return ids_line(s, texts, ids.count);
}

/* Whether the identifiers are this one and no other. */
static bool only_id(kmip_id_list ids, const char *id)
{
    return ids.count == 1 && ids.items[0].text != NULL && strcmp(ids.items[0].text, id) == 0;
}

/* ---- What Encrypt returns ------------------------------------------------------ */

/* What Encrypt returns that Decrypt needs back: the ciphertext, and the IV and
 * the tag the server chose (the server's default mode may be GCM). Absent ones
 * have a null `data`. They belong to a response the session keeps. */
typedef struct sealed {
    kmip_bytes data;
    kmip_bytes iv;
    kmip_bytes tag;
} sealed;

static bool sealed_of(session *s, const kmip_encrypt_response *encrypted, sealed *out)
{
    if (encrypted->data.data == NULL) {
        return fail_wrong(s, "Encrypt returned no data");
    }
    out->data = bytes_of(encrypted->data.data, encrypted->data.len);
    out->iv = encrypted->iv_counter_nonce;
    out->tag = encrypted->authenticated_encryption_tag;
    return true;
}

/* A Decrypt of it with `id`. */
static kmip_decrypt_request decrypt_request(session *s, const sealed *ciphertext, const char *id)
{
    kmip_decrypt_request request = KMIP_DECRYPT_REQUEST_INIT;
    request.unique_identifier.text = id;
    request.cryptographic_parameters = gcm_random_iv(s);
    request.data = data_of(ciphertext->data);
    request.iv_counter_nonce = ciphertext->iv;
    request.authenticated_encryption_tag = ciphertext->tag;
    return request;
}

/* An Active AES key and what it encrypted. */
static bool key_with_ciphertext(session *s, int32_t bits, const char **id, sealed *ciphertext)
{
    if (!kit_active_aes(s, bits, CIPHER_USAGE, id)) {
        return false;
    }
    kmip_encrypt_request request = KMIP_ENCRYPT_REQUEST_INIT;
    request.unique_identifier.text = *id;
    request.cryptographic_parameters = gcm_random_iv(s);
    request.data = data_of(plaintext());
    kmip_encrypt_response encrypted = KMIP_ENCRYPT_RESPONSE_INIT;
    return GO(s, "Encrypt", kmip_encrypt, &request, &encrypted) &&
           sealed_of(s, &encrypted, ciphertext);
}

static bool decrypt(session *s, const char *step, const char *id, const sealed *ciphertext,
                    kmip_bytes *opened)
{
    kmip_decrypt_request request = decrypt_request(s, ciphertext, id);
    kmip_decrypt_response decrypted = KMIP_DECRYPT_RESPONSE_INIT;
    if (!GO(s, step, kmip_decrypt, &request, &decrypted)) {
        return false;
    }
    if (decrypted.data.data == NULL) {
        return fail_wrong(s, "%s returned no data", step);
    }
    *opened = decrypted.data;
    return true;
}

/* ---- Names ---------------------------------------------------------------------- */

/* The names of an object, as text kept by the session. */
typedef struct names {
    const char **items;
    size_t count;
} names;

static bool names_of(session *s, const char *id, names *out)
{
    item_array found;
    if (!kit_attributes(s, id, &(uint32_t){KMIP_TAG_NAME}, 1, &found)) {
        return false;
    }
    out->items = keep_new(s, (found.count + 1) * sizeof *out->items);
    out->count = 0;
    for (size_t i = 0; i < found.count; i++) {
        const kmip_item *name = found.items[i];
        if (kmip_item_tag(name) != KMIP_TAG_NAME) {
            continue;
        }
        /* A structure with a value and a type in KMIP 2.x; a Text String in
         * 3.0. */
        const char *value = kmip_item_type(name) == KMIP_ITEM_TYPE_TEXT_STRING
                                ? item_text(s, name)
                                : child_text(s, name, KMIP_TAG_NAME_VALUE);
        if (value != NULL) {
            out->items[out->count++] = value;
        }
    }
    return true;
}

static bool names_contain(const names *list, const char *name)
{
    for (size_t i = 0; i < list->count; i++) {
        if (strcmp(list->items[i], name) == 0) {
            return true;
        }
    }
    return false;
}

/* A list of names as Rust prints one for debugging: ["a", "b"]. */
static const char *names_line(session *s, const names *list)
{
    text line = {0};
    text_add(&line, "[");
    for (size_t i = 0; i < list->count; i++) {
        text_addf(&line, "%s\"%s\"", i > 0 ? ", " : "", list->items[i]);
    }
    text_add(&line, "]");
    return keep_memory(s, line.data);
}

/* ---- Re-key ---------------------------------------------------------------------- */

static bool re_key_name_moves(session *s, const void *argument)
{
    (void)argument;
    const char *old = NULL, *new_id = NULL;
    names before;
    if (!kit_active_aes(s, 256, CIPHER_USAGE, &old) || !names_of(s, old, &before)) {
        return false;
    }
    if (before.count == 0) {
        return fail_wrong(s, "the key has no Name before Re-key");
    }
    const char *name = before.items[0];
    names on_new, on_old;
    if (!re_key(s, old, NULL, NULL, &new_id) || !names_of(s, new_id, &on_new) ||
        !names_of(s, old, &on_old)) {
        return false;
    }
    note(s, "Names of the new key: %s; of the old key: %s", names_line(s, &on_new),
         names_line(s, &on_old));
    /* 2.1 §6.1.46, Re-key Attribute Requirements: "Set to the name(s) of the
     * existing key; all name attributes are removed from the existing key". */
    return ensure(s, names_contain(&on_new, name), "the new key does not have the Name %s",
                  name) &&
           ensure(s, on_old.count == 0, "the old key still has the Name: %s",
                  names_line(s, &on_old));
}

static bool re_key_old_decrypts(session *s, const void *argument)
{
    (void)argument;
    const char *old = NULL, *new_id = NULL;
    sealed ciphertext;
    uint32_t state = 0;
    if (!key_with_ciphertext(s, 256, &old, &ciphertext) ||
        !re_key(s, old, NULL, NULL, &new_id) || !kit_state(s, old, &state)) {
        return false;
    }
    note(s, "State of the old key after Re-key: %s", enum_name(s, KMIP_TAG_STATE, state));
    kmip_bytes opened;
    if (!decrypt(s, "Decrypt with the old key", old, &ciphertext, &opened)) {
        return false;
    }
    return ensure(s, bytes_equal(opened, plaintext()), "the old key decrypted to something else");
}

static bool re_key_new_length(session *s, const void *argument)
{
    (void)argument;
    const char *old = NULL;
    if (!kit_active_aes(s, 128, CIPHER_USAGE, &old)) {
        return false;
    }
    kmip_attributes *changed = keep_attributes(s);
    kmip_attributes_add_integer(changed, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256);
    const char *new_id = NULL;
    kmip_bytes key;
    if (!re_key(s, old, NULL, changed, &new_id) || !kit_get_bytes(s, new_id, &key)) {
        return false;
    }
    return ensure(s, key.len == 32, "the new key has %zu bits", key.len * 8);
}

static void re_keying(session *s)
{
    /* [rotation/re-key-the-name-moves-to-the-new-key]
     * After a Re-key the new key has the Name, and the old one has none.
     * KMIP: Re-key (6.1.42 in 2.0, 6.1.46 in 2.1, 6.1.53 in 3.0); Name (4.32 in 2.0 and 2.1, 4.36
     * in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="ReKey"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *   </RequestPayload> */
    check(s, AREA, "Re-key: the Name moves to the new key", "an Active AES key with a Name",
          "Create (with a Name); Activate; Re-key; Get Attributes (Name) of both",
          re_key_name_moves, NULL);
    /* [rotation/re-key-the-old-key-still-decrypts]
     * What the old key encrypted before the Re-key can still be decrypted with it.
     * KMIP: Re-key (6.1.42 in 2.0, 6.1.46 in 2.1, 6.1.53 in 3.0); Decrypt (6.1.11 in 2.0 and 2.1,
     * 6.1.16 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Decrypt"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <CryptographicParameters>
     *       <BlockCipherMode type="Enumeration" value="GCM"/>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <RandomIV type="Boolean" value="true"/>
     *       <TagLength type="Integer" value="16"/>
     *     </CryptographicParameters>
     *     <Data type="ByteString" value="(22 bytes)"/>
     *     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
     *     <AuthenticatedEncryptionTag type="ByteString" value="(16 bytes)"/>
     *   </RequestPayload> */
    check(s, AREA, "Re-key: the old key still decrypts", "what it encrypted before",
          "Create; Activate; Encrypt; Re-key; Get Attributes (State) of the old key; Decrypt "
          "with it",
          re_key_old_decrypts, NULL);
    /* [rotation/re-key-a-new-cryptographic-length]
     * A Re-key that asks for another length gives a key of that length: 32 bytes in place of 16.
     * KMIP: Re-key (6.1.42 in 2.0, 6.1.46 in 2.1, 6.1.53 in 3.0); Cryptographic Length (4.15 in 2.0
     * and 2.1, 4.17 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="ReKey"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <Attributes>
     *       <CryptographicLength type="Integer" value="256"/>
     *     </Attributes>
     *   </RequestPayload> */
    check(s, AREA, "Re-key: a new Cryptographic Length", "AES-128 to AES-256",
          "Create (AES-128); Activate; Re-key (Attributes: Cryptographic Length 256); Get the "
          "new key",
          re_key_new_length, NULL);
}

/* ---- Finding the key in use -------------------------------------------------------- */

static bool locate_name_and_state(session *s, const void *argument)
{
    (void)argument;
    const char *name = new_name(s);
    const char *old = NULL, *new_id = NULL;
    if (!create_aes(s, 256, name, NULL, &old) || !kit_activate(s, old) ||
        !re_key(s, old, NULL, NULL, &new_id)) {
        return false;
    }
    kmip_attributes *wanted = keep_attributes(s);
    kmip_attributes_add_name(wanted, name, 0);
    kmip_attributes_add_enumeration(wanted, KMIP_TAG_STATE, KMIP_STATE_ACTIVE);
    kmip_locate_response found = KMIP_LOCATE_RESPONSE_INIT;
    if (!locate(s, wanted, NULL, NULL, &found)) {
        return false;
    }
    return ensure(s, only_id(found.unique_identifiers, new_id),
                  "Locate found %s; the key in use is %s",
                  found_line(s, found.unique_identifiers), new_id);
}

/* The attribute Rotate Name: a structure with a value and a type in KMIP 2.x,
 * like Name; KMIP 3.0 made it a Text String. Owned by nobody. */
static kmip_item *make_rotate_name(session *s, const char *value)
{
    if (session_version(s) >= KMIP_VERSION_3_0) {
        return kmip_item_text(KMIP_TAG_ROTATE_NAME, value);
    }
    kmip_item *name = kmip_item_structure(KMIP_TAG_ROTATE_NAME);
    kmip_item_add(name, kmip_item_text(KMIP_TAG_ROTATE_NAME_VALUE, value));
    kmip_item_add(name, kmip_item_enumeration(KMIP_TAG_ROTATE_NAME_TYPE,
                                              KMIP_ROTATE_NAME_TYPE_UNINTERPRETED_TEXT_STRING));
    return name;
}

static bool locate_rotate_latest(session *s, const void *argument)
{
    (void)argument;
    /* As the test case TC-REKEY-4: Rotate Latest is the server's to keep for
     * a key that rotates (2.1 Table 134), and with no interval the server
     * rotates nothing itself. */
    const char *rotate_name = new_name(s);
    kmip_attributes *attributes = keep_attributes(s);
    kmip_attributes_add_enumeration(attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                    KMIP_CRYPTOGRAPHIC_ALGORITHM_AES);
    kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256);
    kmip_attributes_add_mask(attributes, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK, CIPHER_USAGE);
    kmip_attributes_add_item(attributes, make_rotate_name(s, rotate_name));
    kmip_attributes_add_boolean(attributes, KMIP_TAG_ROTATE_AUTOMATIC, true);
    kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
    request.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    request.attributes = attributes;
    kmip_create_response created = KMIP_CREATE_RESPONSE_INIT;
    if (!GO(s, "Create", kmip_create, &request, &created)) {
        return false;
    }
    const char *old = created.unique_identifier.text, *new_id = NULL;
    track(s, old);
    if (!kit_activate(s, old) || !re_key(s, old, NULL, NULL, &new_id)) {
        return false;
    }
    kmip_attributes *wanted = keep_attributes(s);
    kmip_attributes_add_item(wanted, make_rotate_name(s, rotate_name));
    kmip_attributes_add_boolean(wanted, KMIP_TAG_ROTATE_LATEST, true);
    kmip_locate_response found = KMIP_LOCATE_RESPONSE_INIT;
    if (!locate(s, wanted, NULL, NULL, &found)) {
        return false;
    }
    return ensure(s, only_id(found.unique_identifiers, new_id),
                  "Locate found %s; the latest key is %s",
                  found_line(s, found.unique_identifiers), new_id);
}

static void finding_the_key_in_use(session *s)
{
    /* [rotation/locate-by-name-and-state-the-key-in-use]
     * After a Re-key, the Name and the State Active find the new key and nothing else.
     * KMIP: Re-key (6.1.42 in 2.0, 6.1.46 in 2.1, 6.1.53 in 3.0); Locate (6.1.27 in 2.0, 6.1.28 in
     * 2.1, 6.1.34 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Locate"/>
     *   <RequestPayload>
     *     <Attributes>
     *       <Name>
     *         <NameValue type="TextString" value="$NAME_0"/>
     *         <NameType type="Enumeration" value="UninterpretedTextString"/>
     *       </Name>
     *       <State type="Enumeration" value="Active"/>
     *     </Attributes>
     *   </RequestPayload> */
    check(s, AREA, "Locate by Name and State: the key in use after Re-key",
          "Name and State Active",
          "Create (with a Name); Activate; Re-key; Locate (Name, State Active)",
          locate_name_and_state, NULL);
    /* [rotation/locate-by-rotate-name-and-rotate-latest]
     * After a Re-key, the Rotate Name and Rotate Latest find the new key and nothing else.
     * KMIP: Rotate Name (4.53 in 2.1, 4.59 in 3.0); Rotate Latest (4.52 in 2.1, 4.58 in 3.0);
     * Locate (6.1.27 in 2.0, 6.1.28 in 2.1, 6.1.34 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Locate"/>
     *   <RequestPayload>
     *     <Attributes>
     *       <RotateName>
     *         <RotateNameValue type="TextString" value="$NAME_0"/>
     *         <RotateNameType type="Enumeration" value="UninterpretedTextString"/>
     *       </RotateName>
     *       <RotateLatest type="Boolean" value="true"/>
     *     </Attributes>
     *   </RequestPayload> */
    check(s, AREA, "Locate by Rotate Name and Rotate Latest", "after Re-key",
          "Create (Rotate Name, Rotate Automatic true, no Rotate Interval); Activate; Re-key; "
          "Locate (Rotate Name, Rotate Latest true)",
          locate_rotate_latest, NULL);
}

/* ---- Re-encrypting ------------------------------------------------------------------ */

/* What every step of the batch below does with a status of the library. */
static bool batch_ok(session *s, const char *step, kmip_status status, kmip_error *error)
{
    return status == KMIP_STATUS_OK || fail_step(s, step, status, error);
}

static bool batch_re_encrypt(session *s, const void *argument)
{
    (void)argument;
    const char *old = NULL, *new_id = NULL;
    sealed ciphertext;
    if (!key_with_ciphertext(s, 256, &old, &ciphertext) ||
        !kit_active_aes(s, 256, CIPHER_USAGE, &new_id)) {
        return false;
    }
    kmip_client *client = session_client(s);
    if (client == NULL) {
        return false;
    }
    kmip_decrypt_request decrypt_old = decrypt_request(s, &ciphertext, old);
    kmip_encrypt_request encrypt_new = KMIP_ENCRYPT_REQUEST_INIT;
    encrypt_new.unique_identifier.text = new_id;
    encrypt_new.cryptographic_parameters = gcm_random_iv(s);
    encrypt_new.data.kind = KMIP_DATA_OUTPUT_OF;
    encrypt_new.data.number = (int32_t)KMIP_DATA_DECRYPT;

    kmip_batch *batch = keep_batch(s, kmip_batch_new(client));
    size_t decrypted_receipt = 0, encrypted_receipt = 0;
    kmip_error *error = NULL;
    kmip_status status = kmip_batch_add_decrypt(batch, &decrypt_old, &decrypted_receipt, &error);
    if (!batch_ok(s, "Batch", status, error)) {
        return false;
    }
    status = kmip_batch_add_encrypt(batch, &encrypt_new, &encrypted_receipt, &error);
    if (!batch_ok(s, "Batch", status, error)) {
        return false;
    }
    status = kmip_batch_set_ephemeral(batch, decrypted_receipt, &error);
    if (!batch_ok(s, "Batch", status, error)) {
        return false;
    }
    /* Settled as GO() settles a request: a failure of the transport makes
     * the next request open another connection. */
    kmip_batch_results *results = NULL;
    status = kmip_batch_send(batch, &results, &s->error);
    if (!session_settle(s, "Batch", status, NULL)) {
        return false;
    }
    keep_results(s, results);

    kmip_decrypt_response came_back = KMIP_DECRYPT_RESPONSE_INIT;
    status = kmip_batch_get_decrypt(results, decrypted_receipt, &came_back, &error);
    if (!batch_ok(s, "Decrypt (Ephemeral)", status, error)) {
        return false;
    }
    keep_response(s, &came_back);
    kmip_encrypt_response encrypted = KMIP_ENCRYPT_RESPONSE_INIT;
    status = kmip_batch_get_encrypt(results, encrypted_receipt, &encrypted, &error);
    if (!batch_ok(s, "Encrypt (the output of the Decrypt)", status, error)) {
        return false;
    }
    keep_response(s, &encrypted);
    sealed rewrapped;
    if (!sealed_of(s, &encrypted, &rewrapped) ||
        !ensure(s, came_back.data.data == NULL,
                "the server returned the plaintext of the ephemeral Decrypt")) {
        return false;
    }
    kmip_bytes opened;
    if (!decrypt(s, "Decrypt with the new key", new_id, &rewrapped, &opened)) {
        return false;
    }
    kmip_bytes expected = plaintext();
    return ensure(s, bytes_equal(opened, expected),
                  "the new key decrypted to %zu bytes, not the %zu of the plaintext: %s",
                  opened.len, expected.len,
                  kit_hex(s, bytes_of(opened.data, opened.len < 32 ? opened.len : 32)));
}

static void re_encrypting(session *s)
{
    /* [rotation/batch-decrypt-with-ephemeral-then]
     * Data go from one key to another without leaving the server: the Decrypt, which is Ephemeral,
     * does not give them, and the Encrypt of the same message takes them.
     * KMIP: Decrypt (6.1.11 in 2.0 and 2.1, 6.1.16 in 3.0); Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23
     * in 3.0); Request Batch Item (8.3 in 2.0 and 2.1, 8.1.3 in 3.0); Data Enumeration (11.13).
     * It sends, in KMIP 2.1:
     *   <RequestMessage>
     *     <RequestHeader>
     *       <ProtocolVersion>
     *         <ProtocolVersionMajor type="Integer" value="2"/>
     *         <ProtocolVersionMinor type="Integer" value="1"/>
     *       </ProtocolVersion>
     *       <BatchCount type="Integer" value="2"/>
     *     </RequestHeader>
     *     <BatchItem>
     *       <Operation type="Enumeration" value="Decrypt"/>
     *       <Ephemeral type="Boolean" value="true"/>
     *       <UniqueBatchItemID type="ByteString" value="0000000000000000"/>
     *       <RequestPayload>
     *         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *         <CryptographicParameters>
     *           <BlockCipherMode type="Enumeration" value="GCM"/>
     *           <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *           <RandomIV type="Boolean" value="true"/>
     *           <TagLength type="Integer" value="16"/>
     *         </CryptographicParameters>
     *         <Data type="ByteString" value="(22 bytes)"/>
     *         <IVCounterNonce type="ByteString" value="(12 bytes)"/>
     *         <AuthenticatedEncryptionTag type="ByteString" value="(16 bytes)"/>
     *       </RequestPayload>
     *     </BatchItem>
     *     <BatchItem>
     *       <Operation type="Enumeration" value="Encrypt"/>
     *       <UniqueBatchItemID type="ByteString" value="0000000000000001"/>
     *       <RequestPayload>
     *         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
     *         <CryptographicParameters>
     *           <BlockCipherMode type="Enumeration" value="GCM"/>
     *           <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *           <RandomIV type="Boolean" value="true"/>
     *           <TagLength type="Integer" value="16"/>
     *         </CryptographicParameters>
     *         <Data type="Enumeration" value="Decrypt"/>
     *       </RequestPayload>
     *     </BatchItem>
     *   </RequestMessage> */
    check(s, AREA, "Batch: Decrypt with Ephemeral, then Encrypt of its output",
          "from one AES key to another",
          "Encrypt with a key; one message with Decrypt (Ephemeral) and Encrypt (Data: the "
          "output of the Decrypt) with another; Decrypt with that one",
          batch_re_encrypt, NULL);
}

/* ---- Replacing ------------------------------------------------------------------------ */

static bool replacement_links(session *s, const void *argument)
{
    (void)argument;
    const char *old = NULL, *new_id = NULL;
    if (!kit_create_aes(s, 256, CIPHER_USAGE, &old) ||
        !kit_create_aes(s, 256, CIPHER_USAGE, &new_id)) {
        return false;
    }
    const struct {
        const char *from;
        uint32_t link_type;
        const char *to;
    } links[] = {
        {old, KMIP_LINK_TYPE_REPLACEMENT_OBJECT_LINK, new_id},
        {new_id, KMIP_LINK_TYPE_REPLACED_OBJECT_LINK, old},
    };
    for (size_t i = 0; i < sizeof links / sizeof links[0]; i++) {
        kmip_add_attribute_request request = KMIP_ADD_ATTRIBUTE_REQUEST_INIT;
        request.unique_identifier.text = links[i].from;
        request.new_attribute =
            keep_item(s, make_link_attribute(s, links[i].link_type, links[i].to));
        kmip_add_attribute_response added = KMIP_ADD_ATTRIBUTE_RESPONSE_INIT;
        if (!GO(s, "Add Attribute", kmip_add_attribute, &request, &added)) {
            return false;
        }
    }
    return expect_link(s, old, KMIP_LINK_TYPE_REPLACEMENT_OBJECT_LINK, new_id) &&
           expect_link(s, new_id, KMIP_LINK_TYPE_REPLACED_OBJECT_LINK, old);
}

/* The objects `id` links to as its replacement, or as the one it replaced, kept
 * by the session. */
static bool links_of(session *s, const char *id, uint32_t kind, names *out)
{
    const uint32_t tag = link_tag(s, kind);
    item_array found;
    if (!kit_attributes(s, id, &tag, 1, &found)) {
        return false;
    }
    out->items = keep_new(s, (found.count + 1) * sizeof *out->items);
    out->count = 0;
    for (size_t i = 0; i < found.count; i++) {
        const kmip_item *link = found.items[i];
        const char *linked = NULL;
        if (kmip_item_tag(link) == KMIP_TAG_LINK &&
            child_enumeration(link, KMIP_TAG_LINK_TYPE) == kind) {
            linked = child_text(s, link, KMIP_TAG_LINKED_OBJECT_IDENTIFIER);
        } else if (tag != KMIP_TAG_LINK && kmip_item_tag(link) == tag) {
            linked = item_text(s, link);
        }
        if (linked != NULL) {
            out->items[out->count++] = linked;
        }
    }
    return true;
}

/* Tracks every generation after `id`, whose replacements are `first`: each
 * replacement and, in turn, what replaced it. A server that has rotated a key
 * links both ways, and only then is it of this check. The list of those seen
 * keeps a loop of links from going on forever. `replaced` says if there is any. */
static bool track_generations(session *s, const char *id, const names *first, bool *replaced)
{
    /* Each of `pending` with the one that names it, at the same place in `of`. */
    strings pending = {0}, of = {0}, seen = {0};
    strings_add(&seen, id);
    for (size_t i = 0; i < first->count; i++) {
        strings_add(&pending, first->items[i]);
        strings_add(&of, id);
    }
    bool followed = true;
    while (followed && pending.count > 0) {
        char *next = pending.items[--pending.count], *before = of.items[--of.count];
        names linked;
        if (!strings_contain(&seen, next)) {
            followed = links_of(s, next, KMIP_LINK_TYPE_REPLACED_OBJECT_LINK, &linked);
            bool back = false;
            for (size_t i = 0; followed && i < linked.count; i++) {
                back = back || strcmp(linked.items[i], before) == 0;
            }
            if (back) {
                track(s, next);
                followed = links_of(s, next, KMIP_LINK_TYPE_REPLACEMENT_OBJECT_LINK, &linked);
                for (size_t i = 0; followed && i < linked.count; i++) {
                    strings_add(&pending, linked.items[i]);
                    strings_add(&of, next);
                }
                strings_add(&seen, next);
            } else if (followed) {
                note(s, "%s has no Link to %s, which it would replace: it is left as it was", next,
                     before);
            }
        }
        free(next);
        free(before);
    }
    *replaced = seen.count > 1;
    strings_free(&pending);
    strings_free(&of);
    strings_free(&seen);
    return followed;
}

static bool rotate_automatic(session *s, const void *argument)
{
    (void)argument;
    kmip_attributes *attributes = keep_attributes(s);
    kmip_attributes_add_enumeration(attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                    KMIP_CRYPTOGRAPHIC_ALGORITHM_AES);
    kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256);
    kmip_attributes_add_mask(attributes, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK, CIPHER_USAGE);
    kmip_attributes_add_boolean(attributes, KMIP_TAG_ROTATE_AUTOMATIC, true);
    kmip_attributes_add_interval(attributes, KMIP_TAG_ROTATE_INTERVAL, 3);
    kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
    request.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    request.attributes = attributes;
    kmip_create_response created = KMIP_CREATE_RESPONSE_INIT;
    if (!GO(s, "Create", kmip_create, &request, &created)) {
        return false;
    }
    const char *id = created.unique_identifier.text;
    track(s, id);
    if (!kit_activate(s, id)) {
        return false;
    }
    wait_ms(4000);
    /* A key the server rotated links to its replacement (2.1 §4.48: Rotate
     * Automatic). The replacement rotates in turn (Re-key copies Rotate
     * Automatic and Rotate Interval), so every generation is followed and
     * destroyed with the rest; with an interval of 3 seconds the next is not
     * due before the cleanup. */
    names replacements;
    bool replaced = false;
    if (!links_of(s, id, KMIP_LINK_TYPE_REPLACEMENT_OBJECT_LINK, &replacements) ||
        !track_generations(s, id, &replacements, &replaced)) {
        return false;
    }
    const kmip_item *generation = NULL;
    if (!kit_attribute(s, id, KMIP_TAG_ROTATE_GENERATION, &generation)) {
        return false;
    }
    note(s, "Rotate Generation of the key: %s; its replacements: %s",
         generation == NULL ? "None" : keep_format(s, "Some(%s)", item_line(s, generation)),
         ids_line(s, replacements.items, replacements.count));
    /* Another than the key itself, which it may link to. */
    return ensure(s, replaced, "the key has no replacement 4 seconds later");
}

static void replacing(session *s)
{
    /* [rotation/replacement-links-written-by-the-client]
     * The server keeps the links that a client writes between a key and the one that takes its
     * place.
     * KMIP: Link (4.31 in 2.0 and 2.1); Add Attribute (6.1.2).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="AddAttribute"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <NewAttribute>
     *       <Link>
     *         <LinkType type="Enumeration" value="ReplacementObjectLink"/>
     *         <LinkedObjectIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
     *       </Link>
     *     </NewAttribute>
     *   </RequestPayload> */
    check(s, AREA, "Replacement links written by the client",
          "Replacement Object and Replaced Object",
          "Create two AES keys; Add Attribute (Link: Replacement Object) to the first and (Link: "
          "Replaced Object) to the second; Get Attributes (Link)",
          replacement_links, NULL);
    /* [rotation/rotate-automatic-a-short-interval]
     * The server makes a new key by itself when the interval has passed, and links it to the old
     * one.
     * KMIP: Rotate Automatic (4.48 in 2.1, 4.54 in 3.0); Rotate Interval (4.51 in 2.1, 4.57 in
     * 3.0); Rotate Generation (4.50 in 2.1, 4.56 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Create"/>
     *   <RequestPayload>
     *     <ObjectType type="Enumeration" value="SymmetricKey"/>
     *     <Attributes>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <CryptographicLength type="Integer" value="256"/>
     *       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
     *       <RotateAutomatic type="Boolean" value="true"/>
     *       <RotateInterval type="Interval" value="3"/>
     *     </Attributes>
     *   </RequestPayload> */
    check(s, AREA, "Rotate Automatic: a short interval rotates the key",
          "Rotate Interval of 3 seconds, 4 seconds later",
          "Create (Rotate Automatic true, Rotate Interval 3); Activate; wait 4 seconds; Get "
          "Attributes (Link: Replacement Object, Rotate Generation) of it and of each "
          "replacement",
          rotate_automatic, NULL);
}

/* ---- Protection ------------------------------------------------------------------------ */

/* Create: AES-128, Protection Level High, Protection Period 13 years and, if
 * `quantum_safe`, Quantum Safe true. */
static bool create_protected(session *s, const char *step, bool quantum_safe, const char **id)
{
    kmip_attributes *attributes = keep_attributes(s);
    kmip_attributes_add_enumeration(attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                    KMIP_CRYPTOGRAPHIC_ALGORITHM_AES);
    kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 128);
    kmip_attributes_add_mask(attributes, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK, CIPHER_USAGE);
    kmip_attributes_add_enumeration(attributes, KMIP_TAG_PROTECTION_LEVEL,
                                    KMIP_PROTECTION_LEVEL_HIGH);
    kmip_attributes_add_interval(attributes, KMIP_TAG_PROTECTION_PERIOD, 409968000);
    if (quantum_safe) {
        kmip_attributes_add_boolean(attributes, KMIP_TAG_QUANTUM_SAFE, true);
    }
    kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
    request.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    request.attributes = attributes;
    kmip_create_response created = KMIP_CREATE_RESPONSE_INIT;
    if (!GO(s, step, kmip_create, &request, &created)) {
        return false;
    }
    *id = created.unique_identifier.text;
    track(s, *id);
    return true;
}

static bool quantum_safe_refused(session *s, const void *argument)
{
    (void)argument;
    /* The same request without Quantum Safe first: a refusal of the second
     * is then about Quantum Safe, not about how it was written. */
    const char *control = NULL, *id = NULL;
    if (!create_protected(s, "Create without Quantum Safe", false, &control)) {
        return false;
    }
    if (create_protected(s, "Create", true, &id)) {
        return fail_wrong(s, "the server created a 128-bit key that must stay safe for 13 years "
                             "against a quantum computer");
    }
    if (!was_refused(s)) {
        return false;
    }
    note(s, "refused: %s \"%s\"", refusal_reason(s), refusal_message(s));
    forgive(s);
    return true;
}

static void protection(session *s)
{
    /* [rotation/quantum-safe-aes-128-for-13-years]
     * Asked for a key that a quantum computer must not break in 13 years, the server refuses one of
     * 128 bits, as the test case QS-M-2 of the KMIP Profiles expects. Without that, it makes it.
     * KMIP: Quantum Safe (4.45 in 2.0 and 2.1, 4.51 in 3.0); Protection Level (4.42 in 2.0 and 2.1,
     * 4.48 in 3.0); Protection Period (4.43 in 2.0 and 2.1, 4.49 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Create"/>
     *   <RequestPayload>
     *     <ObjectType type="Enumeration" value="SymmetricKey"/>
     *     <Attributes>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <CryptographicLength type="Integer" value="128"/>
     *       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
     *       <ProtectionLevel type="Enumeration" value="High"/>
     *       <ProtectionPeriod type="Interval" value="409968000"/>
     *       <QuantumSafe type="Boolean" value="true"/>
     *     </Attributes>
     *   </RequestPayload> */
    check(s, AREA, "Quantum Safe: AES-128 for 13 years is refused (QS-M-2)",
          "Protection Level High, Protection Period 409968000 seconds, Quantum Safe true",
          "Create (AES-128, Protection Level High, Protection Period 13 years), which must "
          "work; the same with Quantum Safe true: the test case QS-M-2 expects Operation Failed",
          quantum_safe_refused, NULL);
}

/* ---- Policy objects --------------------------------------------------------------------- */

/* An extension value: the standard defines no Opaque Data Type. */
static const uint32_t VENDOR_OPAQUE_DATA_TYPE = 0x80000001u;

/* The Last Change Date of an object; `present` is false if it has none. */
static bool last_change(session *s, const char *id, bool *present, int64_t *date)
{
    const kmip_item *found = NULL;
    if (!kit_attribute(s, id, KMIP_TAG_LAST_CHANGE_DATE, &found)) {
        return false;
    }
    *present = found != NULL && kmip_item_get_date_time(found, date);
    return true;
}

/* A date that may be absent, as Rust prints an Option: Some(...) or None. */
static const char *maybe_date(session *s, bool present, int64_t date)
{
    return present ? keep_format(s, "Some(%lld)", (long long)date) : "None";
}

static bool opaque_last_change(session *s, const void *argument)
{
    (void)argument;
    kmip_bytes value = kit_bytes(s, 42, 64);
    kmip_item *object = keep_item(s, kmip_item_structure(KMIP_TAG_OPAQUE_OBJECT));
    kmip_item_add(object,
                  kmip_item_enumeration(KMIP_TAG_OPAQUE_DATA_TYPE, VENDOR_OPAQUE_DATA_TYPE));
    kmip_item_add(object, kmip_item_bytes(KMIP_TAG_OPAQUE_DATA_VALUE, value.data, value.len));
    const char *id = NULL;
    const kmip_item *got = NULL;
    if (!kit_register(s, object, NULL, &id) || !kit_get(s, id, &got)) {
        return false;
    }
    if (kmip_item_tag(got) != KMIP_TAG_OPAQUE_OBJECT) {
        return fail_wrong(s, "Get returned %s", kit_describe(s, got));
    }
    if (!ensure(s, bytes_equal(child_bytes(got, KMIP_TAG_OPAQUE_DATA_VALUE), value),
                "Get returned other bytes")) {
        return false;
    }
    const kmip_item *digest = NULL;
    if (!kit_attribute(s, id, KMIP_TAG_DIGEST, &digest)) {
        return false;
    }
    note(s, "Digest: %s", digest != NULL ? "present" : "absent");
    bool had_before = false, has_after = false;
    int64_t before = 0, after = 0;
    if (!last_change(s, id, &had_before, &before)) {
        return false;
    }
    /* 2.1 Table 87: it "SHALL always have a value", set at Register. */
    if (!had_before) {
        return fail_wrong(s, "Register left no Last Change Date");
    }
    wait_ms(1100);
    kmip_add_attribute_request request = KMIP_ADD_ATTRIBUTE_REQUEST_INIT;
    request.unique_identifier.text = id;
    request.new_attribute = keep_item(s, make_name(new_name(s)));
    kmip_add_attribute_response added = KMIP_ADD_ATTRIBUTE_RESPONSE_INIT;
    if (!GO(s, "Add Attribute", kmip_add_attribute, &request, &added) ||
        !last_change(s, id, &has_after, &after)) {
        return false;
    }
    note(s, "Last Change Date before: %lld; after: %s", (long long)before,
         maybe_date(s, has_after, after));
    return ensure(s, has_after && after > before,
                  "Last Change Date did not move after the change");
}

static void policy_objects(session *s)
{
    /* [rotation/opaque-object-last-change-date-follows]
     * An object has a later Last Change Date after a Name is added to it.
     * KMIP: Last Change Date (4.29 in 2.0 and 2.1, 4.33 in 3.0); Opaque Object (2.3 in 2.0 and 2.1,
     * 2.2.3 in 3.0).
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
     *       <OpaqueDataType type="Enumeration" value="0x80000001"/>
     *       <OpaqueDataValue type="ByteString" value="(64 bytes)"/>
     *     </OpaqueObject>
     *   </RequestPayload> */
    check(s, AREA, "Opaque Object: Last Change Date follows a change", "a Name added",
          "Register (Opaque Object); Get; Get Attributes (Digest, Last Change Date); Add "
          "Attribute (Name); Get Attributes (Last Change Date)",
          opaque_last_change, NULL);
}

/* ---- Enforcing ------------------------------------------------------------------------- */

static bool protect_stop_date(session *s, const void *argument)
{
    (void)argument;
    const char *id = NULL;
    kmip_item *stop = kmip_item_date_time(KMIP_TAG_PROTECT_STOP_DATE, (int64_t)time(NULL) + 5);
    if (!create_aes(s, 256, NULL, stop, &id) || !kit_activate(s, id)) {
        return false;
    }
    kmip_encrypt_request request = KMIP_ENCRYPT_REQUEST_INIT;
    request.unique_identifier.text = id;
    request.cryptographic_parameters = gcm_random_iv(s);
    request.data = data_of(plaintext());
    kmip_encrypt_response before = KMIP_ENCRYPT_RESPONSE_INIT;
    if (!GO(s, "Encrypt before the date", kmip_encrypt, &request, &before)) {
        return false;
    }
    /* The margins allow the clocks of the two sides to differ by a second or
     * two. */
    wait_ms(7000);
    /* 2.1 §4.41: after it the key "SHALL NOT be used for applying
     * cryptographic protection (e.g., encryption or wrapping)". */
    kmip_encrypt_response after = KMIP_ENCRYPT_RESPONSE_INIT;
    if (GO(s, "Encrypt after the date", kmip_encrypt, &request, &after)) {
        return fail_wrong(s, "the server encrypted after the Protect Stop Date");
    }
    if (!was_refused(s)) {
        return false;
    }
    note(s, "refused: %s \"%s\"", refusal_reason(s), refusal_message(s));
    forgive(s);
    return true;
}

/* Create: an AES key of `bits` that Encrypts and Decrypts, as `step`. */
static bool create_sized(session *s, const char *step, int32_t bits, const char **id)
{
    kmip_attributes *attributes = keep_attributes(s);
    kmip_attributes_add_enumeration(attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                    KMIP_CRYPTOGRAPHIC_ALGORITHM_AES);
    kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, bits);
    kmip_attributes_add_mask(attributes, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK, CIPHER_USAGE);
    kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
    request.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    request.attributes = attributes;
    kmip_create_response created = KMIP_CREATE_RESPONSE_INIT;
    if (!GO(s, step, kmip_create, &request, &created)) {
        return false;
    }
    *id = created.unique_identifier.text;
    track(s, *id);
    return true;
}

/* What the two Creates of the check gave under the constraints. */
typedef struct two_creates {
    const kmip_item *constraints;
    outcome outside; /* of kind OUTCOME_PASS: it was made */
    outcome inside;
} two_creates;

static bool create_two(session *s, const void *argument)
{
    two_creates *const *of = argument;
    if (!set_constraints(s, (*of)->constraints)) {
        return false;
    }
    /* 2.1 §6.1.52 says what the constraints are, not how a server applies
     * them: this row measures whether it refuses a Create that does not meet
     * them. */
    const char *made = NULL;
    create_sized(s, "Create (AES-128)", 128, &made);
    (*of)->outside = set_aside(s);
    create_sized(s, "Create (AES-256)", 256, &made);
    (*of)->inside = set_aside(s);
    return true;
}

static bool create_outside_constraints(session *s, const void *argument)
{
    (void)argument;
    /* Without the constraints first: the refusal is then theirs. */
    const char *without = NULL;
    if (!kit_create_aes(s, 128, CIPHER_USAGE, &without)) {
        return false;
    }
    kmip_item *types = kmip_item_structure(KMIP_TAG_OBJECT_TYPES);
    kmip_item_add(types,
                  kmip_item_enumeration(KMIP_TAG_OBJECT_TYPE, KMIP_OBJECT_TYPE_SYMMETRIC_KEY));
    kmip_item *required = kmip_item_structure(KMIP_TAG_ATTRIBUTES);
    kmip_item_add(required, kmip_item_integer(KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256));
    kmip_item *constraint = kmip_item_structure(KMIP_TAG_CONSTRAINT);
    kmip_item_add(constraint, types);
    kmip_item_add(constraint, required);
    kmip_item *constraints = keep_item(s, kmip_item_structure(KMIP_TAG_CONSTRAINTS));
    kmip_item_add(constraints, constraint);

    two_creates creates = {constraints, {0}, {0}};
    two_creates *const filled = &creates;
    if (!keeping(s, SETTING_CONSTRAINTS, create_two, &filled)) {
        drop_aside(creates.outside);
        drop_aside(creates.inside);
        return false;
    }
    if (creates.inside.kind != OUTCOME_PASS) {
        drop_aside(creates.outside);
        return fail_again(s, creates.inside);
    }
    if (creates.outside.kind == OUTCOME_PASS) {
        return fail_wrong(s, "the server created an AES-128 key under a constraint of 256 bits");
    }
    fail_again(s, creates.outside);
    if (!was_refused(s)) {
        return false;
    }
    note(s, "refused: %s \"%s\"", refusal_reason(s), refusal_message(s));
    forgive(s);
    return true;
}

static void enforcing(session *s)
{
    /* [rotation/protect-stop-date-past-it-encrypt]
     * A key encrypts before its Protect Stop Date, and is refused after it.
     * KMIP: Protect Stop Date (4.41 in 2.0 and 2.1, 4.47 in 3.0); Encrypt (6.1.17 in 2.0 and 2.1,
     * 6.1.23 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Create"/>
     *   <RequestPayload>
     *     <ObjectType type="Enumeration" value="SymmetricKey"/>
     *     <Attributes>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <CryptographicLength type="Integer" value="256"/>
     *       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
     *       <ProtectStopDate type="DateTime" value="$NOW+10"/>
     *     </Attributes>
     *   </RequestPayload> */
    check(s, AREA, "Protect Stop Date: past it, Encrypt is refused",
          "5 seconds after Create, 7 seconds later",
          "Create (Protect Stop Date: 5 seconds later); Activate; Encrypt; wait 7 seconds; Encrypt",
          protect_stop_date, NULL);
    /* [rotation/set-constraints-a-create-outside-them]
     * With a constraint of 256 bits, a Create of 128 is refused and one of 256 is done. Only with
     * --server-settings: it changes what every client gets.
     * KMIP: Set Constraints (6.1.52 in 2.1, 6.1.59 in 3.0); Constraints (7.7 in 2.1 and 3.0);
     * Create (6.1.8).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="SetConstraints"/>
     *   <RequestPayload>
     *     <Constraints>
     *       <Constraint>
     *         <ObjectTypes>
     *           <ObjectType type="Enumeration" value="SymmetricKey"/>
     *         </ObjectTypes>
     *         <Attributes>
     *           <CryptographicLength type="Integer" value="256"/>
     *         </Attributes>
     *       </Constraint>
     *     </Constraints>
     *   </RequestPayload> */
    check_if(s, AREA, "Set Constraints: a Create outside them is refused",
             "symmetric keys of 256 bits only",
             "Create (AES-128), which must work; Get Constraints; Set Constraints (Object Types: "
             "Symmetric Key; Attributes: Cryptographic Length 256); Create (AES-128); Create "
             "(AES-256); Set Constraints (those of before, none or else empty); Get Constraints",
             OF_THE_SERVER, create_outside_constraints, NULL);
}

/* ---- Marks ------------------------------------------------------------------------------ */

/* The namespace of the marks the checks write: the one of the package
 * kmipkit-agility, which writes in each object the policies it was made
 * under (docs/agility.md). */
static const char NAMESPACE[] = "kmipkit-agility";

static kmip_item *make_information(const char *namespace_, const char *data)
{
    kmip_item *information = kmip_item_structure(KMIP_TAG_APPLICATION_SPECIFIC_INFORMATION);
    kmip_item_add(information, kmip_item_text(KMIP_TAG_APPLICATION_NAMESPACE, namespace_));
    kmip_item_add(information, kmip_item_text(KMIP_TAG_APPLICATION_DATA, data));
    return information;
}

static kmip_item *make_mark(const char *data)
{
    return make_information(NAMESPACE, data);
}

/* The Application Data of each Application Specific Information of the
 * object, of any namespace, as Get Attributes returns them: "namespace:
 * data", in a names list. */
static bool marks_of(session *s, const char *id, names *out)
{
    item_array found;
    if (!kit_attributes(s, id, &(uint32_t){KMIP_TAG_APPLICATION_SPECIFIC_INFORMATION}, 1,
                        &found)) {
        return false;
    }
    out->items = keep_new(s, (found.count + 1) * sizeof *out->items);
    out->count = 0;
    for (size_t i = 0; i < found.count; i++) {
        const kmip_item *information = found.items[i];
        if (kmip_item_tag(information) != KMIP_TAG_APPLICATION_SPECIFIC_INFORMATION) {
            continue;
        }
        const char *namespace_ = child_text(s, information, KMIP_TAG_APPLICATION_NAMESPACE);
        const char *data = child_text(s, information, KMIP_TAG_APPLICATION_DATA);
        out->items[out->count++] = keep_format(s, "%s: %s", namespace_ != NULL ? namespace_ : "",
                                               data != NULL ? data : "");
    }
    return true;
}

static bool has_mark(session *s, const char *id, const char *data, const char *which)
{
    names found;
    if (!marks_of(s, id, &found)) {
        return false;
    }
    note(s, "%s: %s", which, names_line(s, &found));
    return ensure(s, names_contain(&found, keep_format(s, "%s: %s", NAMESPACE, data)),
                  "%s does not have the Application Specific Information written", which);
}

static bool two_instances(session *s, const void *argument)
{
    (void)argument;
    kmip_attributes *attributes = keep_attributes(s);
    kmip_attributes_add_enumeration(attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                    KMIP_CRYPTOGRAPHIC_ALGORITHM_AES);
    kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256);
    kmip_attributes_add_mask(attributes, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK, CIPHER_USAGE);
    kmip_attributes_add_item(attributes, make_mark("one"));
    kmip_attributes_add_item(attributes, make_information("kmipkit-verify", "the program's"));
    kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
    request.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    request.attributes = attributes;
    kmip_create_response created = KMIP_CREATE_RESPONSE_INIT;
    if (!GO(s, "Create", kmip_create, &request, &created)) {
        return false;
    }
    const char *id = created.unique_identifier.text;
    track(s, id);
    names found;
    if (!marks_of(s, id, &found)) {
        return false;
    }
    note(s, "%s", names_line(s, &found));
    return ensure(s,
                  names_contain(&found, keep_format(s, "%s: one", NAMESPACE)) &&
                      names_contain(&found, "kmipkit-verify: the program's"),
                  "the key does not have both instances");
}

static bool long_data(session *s, const void *argument)
{
    (void)argument;
    text data = {0};
    text_add(&data, "{\"policies\":[],\"pad\":\"");
    for (int i = 0; i < 1024 - 24; i++) {
        text_add(&data, "x");
    }
    text_add(&data, "\"}");
    const char *written = keep_memory(s, data.data);
    const char *id = NULL;
    names found;
    if (!create_aes(s, 256, NULL, make_mark(written), &id) || !marks_of(s, id, &found)) {
        return false;
    }
    if (names_contain(&found, keep_format(s, "%s: %s", NAMESPACE, written))) {
        return true;
    }
    text lengths = {0};
    text_add(&lengths, "[");
    for (size_t i = 0; i < found.count; i++) {
        text_addf(&lengths, "%s%zu", i > 0 ? ", " : "", strlen(found.items[i]));
    }
    text_add(&lengths, "]");
    return fail_wrong(s, "the Application Data read back is not the one written: %s",
                      (const char *)keep_memory(s, lengths.data));
}

static bool in_key_pair(session *s, const void *argument)
{
    (void)argument;
    const char *name = new_name(s);
    kmip_attributes *common = keep_attributes(s);
    kmip_attributes_add_enumeration(common, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                    KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA);
    kmip_attributes_add_integer(common, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 2048);
    kmip_attributes_add_item(common, make_mark("pair"));
    kmip_attributes *private_attributes = keep_attributes(s);
    kmip_attributes_add_name(private_attributes, keep_format(s, "%s-private", name), 0);
    kmip_attributes_add_mask(private_attributes, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK,
                             KMIP_CRYPTOGRAPHIC_USAGE_MASK_SIGN);
    kmip_attributes *public_attributes = keep_attributes(s);
    kmip_attributes_add_name(public_attributes, keep_format(s, "%s-public", name), 0);
    kmip_attributes_add_mask(public_attributes, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK,
                             KMIP_CRYPTOGRAPHIC_USAGE_MASK_VERIFY);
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
    return has_mark(s, pair.private_key_unique_identifier.text, "pair", "the private key") &&
           has_mark(s, pair.public_key_unique_identifier.text, "pair", "the public key");
}

static bool kept_by_register(session *s, const void *argument)
{
    (void)argument;
    kmip_attributes *attributes =
        kit_key_attributes(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_AES, 256, CIPHER_USAGE);
    kmip_attributes_add_item(attributes, make_mark("registered"));
    const kmip_item *key =
        kit_symmetric_key(s, kit_bytes(s, 7, 32), KMIP_CRYPTOGRAPHIC_ALGORITHM_AES, 256);
    const char *id = NULL;
    return kit_register(s, key, attributes, &id) && has_mark(s, id, "registered", "the key");
}

static bool re_key_keeps_mark(session *s, const void *argument)
{
    (void)argument;
    const char *id = NULL, *new_id = NULL;
    if (!create_aes(s, 256, NULL, make_mark("rotated"), &id) || !kit_activate(s, id) ||
        !re_key(s, id, NULL, NULL, &new_id)) {
        return false;
    }
    /* 3.0 Table 57 (and 2.1 §4.4): set implicitly by Re-key, Re-key Key Pair
     * and Re-certify. */
    return has_mark(s, new_id, "rotated", "the new key");
}

/* Where the mark of the policies can go, past the one instance in a Create
 * the table of attributes measures: what the package kmipkit-agility writes,
 * and where a server may lose it. */
static void marks(session *s)
{
    /* [rotation/application-specific-information-two]
     * A key keeps two of them, of two namespaces, given in one Create.
     * KMIP: Application Specific Information (4.4); Create (6.1.8).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Create"/>
     *   <RequestPayload>
     *     <ObjectType type="Enumeration" value="SymmetricKey"/>
     *     <Attributes>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <CryptographicLength type="Integer" value="256"/>
     *       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
     *       <ApplicationSpecificInformation>
     *         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
     *         <ApplicationData type="TextString" value="one"/>
     *       </ApplicationSpecificInformation>
     *       <ApplicationSpecificInformation>
     *         <ApplicationNamespace type="TextString" value="kmipkit-verify"/>
     *         <ApplicationData type="TextString" value="the program's"/>
     *       </ApplicationSpecificInformation>
     *     </Attributes>
     *   </RequestPayload> */
    check(s, AREA, "Application Specific Information: two instances in one Create",
          "two namespaces",
          "Create (AES-256, two Application Specific Information); Get Attributes",
          two_instances, NULL);
    /* [rotation/application-specific-information-1024]
     * The server keeps 1024 characters of Application Data, whole.
     * KMIP: Application Specific Information (4.4); Create (6.1.8).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Create"/>
     *   <RequestPayload>
     *     <ObjectType type="Enumeration" value="SymmetricKey"/>
     *     <Attributes>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <CryptographicLength type="Integer" value="256"/>
     *       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
     *       <ApplicationSpecificInformation>
     *         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
     *         <ApplicationData type="TextString"
     *             value="{&quot;policies&quot;:[],&quot;pad&quot;:&quot;xxx... (1054 characters)"/>
     *       </ApplicationSpecificInformation>
     *     </Attributes>
     *   </RequestPayload> */
    check(s, AREA, "Application Specific Information: 1024 characters of Application Data",
          "a JSON text of 1024 characters",
          "Create (AES-256, Application Specific Information); Get Attributes", long_data, NULL);
    /* [rotation/application-specific-information]
     * Given in the attributes that both keys share, both keys have it.
     * KMIP: Application Specific Information (4.4); Create Key Pair (6.1.9 in 2.0 and 2.1, 6.1.11
     * in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="CreateKeyPair"/>
     *   <RequestPayload>
     *     <CommonAttributes>
     *       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
     *       <CryptographicLength type="Integer" value="2048"/>
     *       <ApplicationSpecificInformation>
     *         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
     *         <ApplicationData type="TextString" value="pair"/>
     *       </ApplicationSpecificInformation>
     *     </CommonAttributes>
     *     <PrivateKeyAttributes>
     *       <Name>
     *         <NameValue type="TextString" value="$NAME_0-private"/>
     *         <NameType type="Enumeration" value="UninterpretedTextString"/>
     *       </Name>
     *       <CryptographicUsageMask type="Integer" value="Sign"/>
     *     </PrivateKeyAttributes>
     *     <PublicKeyAttributes>
     *       <Name>
     *         <NameValue type="TextString" value="$NAME_0-public"/>
     *         <NameType type="Enumeration" value="UninterpretedTextString"/>
     *       </Name>
     *       <CryptographicUsageMask type="Integer" value="Verify"/>
     *     </PublicKeyAttributes>
     *   </RequestPayload> */
    check(s, AREA,
          "Application Specific Information: in the common attributes of Create Key Pair",
          "RSA-2048",
          "Create Key Pair (Application Specific Information in the common attributes); Get "
          "Attributes of both keys",
          in_key_pair, NULL);
    /* [rotation/application-specific-information-kept]
     * A key that is registered with one keeps it.
     * KMIP: Application Specific Information (4.4); Register (6.1.39 in 2.0, 6.1.43 in 2.1, 6.1.50
     * in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Register"/>
     *   <RequestPayload>
     *     <ObjectType type="Enumeration" value="SymmetricKey"/>
     *     <Attributes>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <CryptographicLength type="Integer" value="256"/>
     *       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
     *       <ApplicationSpecificInformation>
     *         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
     *         <ApplicationData type="TextString" value="registered"/>
     *       </ApplicationSpecificInformation>
     *       <Name>
     *         <NameValue type="TextString" value="$NAME_0"/>
     *         <NameType type="Enumeration" value="UninterpretedTextString"/>
     *       </Name>
     *     </Attributes>
     *     <SymmetricKey>
     *       <KeyBlock>
     *         <KeyFormatType type="Enumeration" value="Raw"/>
     *         <KeyValue>
     *           <KeyMaterial type="ByteString" value="(32 bytes)"/>
     *         </KeyValue>
     *         <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *         <CryptographicLength type="Integer" value="256"/>
     *       </KeyBlock>
     *     </SymmetricKey>
     *   </RequestPayload> */
    check(s, AREA, "Application Specific Information: kept by Register", "an AES-256 key",
          "Register (Symmetric Key, Application Specific Information); Get Attributes",
          kept_by_register, NULL);
    /* [rotation/application-specific-information-re-key]
     * The key that takes the place of another has the one of the old key.
     * KMIP: Application Specific Information (4.4); Re-key (6.1.42 in 2.0, 6.1.46 in 2.1, 6.1.53 in
     * 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Create"/>
     *   <RequestPayload>
     *     <ObjectType type="Enumeration" value="SymmetricKey"/>
     *     <Attributes>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <CryptographicLength type="Integer" value="256"/>
     *       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
     *       <ApplicationSpecificInformation>
     *         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
     *         <ApplicationData type="TextString" value="rotated"/>
     *       </ApplicationSpecificInformation>
     *     </Attributes>
     *   </RequestPayload> */
    check(s, AREA, "Application Specific Information: Re-key gives it to the new key",
          "an Active AES key with one",
          "Create (Application Specific Information); Activate; Re-key; Get Attributes of the "
          "new key",
          re_key_keeps_mark, NULL);
}

void checks_agility(session *s)
{
    re_keying(s);
    finding_the_key_in_use(s);
    re_encrypting(s);
    replacing(s);
    protection(s);
    policy_objects(s);
    enforcing(s);
    marks(s);
}
