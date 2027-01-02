/*
 * What a program does with the envelope besides sealing: the columns of a
 * database, the index to find them by (docs/field-encryption.md,
 * docs/blind-index.md), and a secret of its configuration read from the
 * server (docs/config-secrets.md).
 *
 * The counterpart of verifications/runners/rust/src/checks/data.rs: the same checks,
 * in the same order, with the same rows, variants and texts.
 */

#include <string.h>

#include "../../../crates/kmipkit-ffi/examples/config_secret.h"
#include "checks.h"

static const char COLUMN[] = "users.iban";
static const char IBAN[] = "ES9121000418450200051332";

/* ---- The columns of a database. C has no adapter of one: the column is the
 * ---- context, as docs/c/envelope.md says. */

static bool is_the_value(session *s, const char *step, kmip_envelope *envelope, kmip_bytes sealed,
                         const char *what)
{
    kmip_buffer opened = KMIP_BUFFER_INIT;
    return session_client(s) != NULL &&
           session_settle(s, step,
                          kmip_envelope_open(envelope, s->client, sealed.data, sealed.len,
                                             (const uint8_t *)COLUMN, strlen(COLUMN), &opened,
                                             &s->error),
                          NULL) &&
           ensure(s, bytes_equal(keep_buffer(s, opened), text_bytes(IBAN)), "%s", what);
}

static bool seal_iban(session *s, kmip_envelope *envelope, kmip_bytes *sealed)
{
    kmip_buffer buffer = KMIP_BUFFER_INIT;
    if (session_client(s) == NULL ||
        !session_settle(s, "Seal",
                        kmip_envelope_seal(envelope, s->client, (const uint8_t *)IBAN, strlen(IBAN),
                                           (const uint8_t *)COLUMN, strlen(COLUMN), &buffer,
                                           &s->error),
                        NULL)) {
        return false;
    }
    *sealed = keep_buffer(s, buffer);
    return true;
}

static bool rewrap(session *s, kmip_envelope *envelope, kmip_bytes sealed, const char *new_key,
                   kmip_bytes *moved)
{
    kmip_buffer buffer = KMIP_BUFFER_INIT;
    if (session_client(s) == NULL ||
        !session_settle(s, "Rewrap",
                        kmip_envelope_rewrap(envelope, s->client, sealed.data, sealed.len, &(kmip_id){.text = new_key},
                                             &buffer, &s->error),
                        NULL)) {
        return false;
    }
    *moved = keep_buffer(s, buffer);
    return true;
}

static bool its_column_only(session *s, const void *argument)
{
    (void)argument;
    const char *key = NULL;
    kmip_envelope *envelope = NULL;
    kmip_bytes sealed;
    return kms_key(s, &key) && kept_envelope(s, key, &envelope) &&
           seal_iban(s, envelope, &sealed) &&
           is_the_value(s, "Open", envelope, sealed, "the value read is not the one written") &&
           envelope_refused(s, "Open in another column", envelope, sealed, "users.phone");
}

static bool column_moved(session *s, const void *argument)
{
    (void)argument;
    const char *old_key = NULL, *new_key = NULL;
    kmip_envelope *before = NULL, *during = NULL, *after = NULL;
    kmip_bytes sealed, moved;
    /* While they are moved, the program reads both and writes the new. */
    return kms_key(s, &old_key) && kms_key(s, &new_key) && kept_envelope(s, old_key, &before) &&
           seal_iban(s, before, &sealed) && kept_envelope(s, new_key, &during) &&
           session_settle(s, "Envelope", kmip_envelope_accept(during, &(kmip_id){.text = old_key}, &s->error), NULL) &&
           is_the_value(s, "Open with either key", during, sealed,
                        "the value read is not the one written") &&
           rewrap(s, before, sealed, new_key, &moved) && kept_envelope(s, new_key, &after) &&
           is_the_value(s, "Open with the new key", after, moved,
                        "the value moved is not the one written");
}

/* ---- The blind index ------------------------------------------------------------ */

static bool new_index_key(session *s, kmip_envelope *envelope, kmip_bytes *sealed)
{
    kmip_buffer buffer = KMIP_BUFFER_INIT;
    if (session_client(s) == NULL ||
        !session_settle(s, "Make the key of the index",
                        kmip_blind_index_new_key_for_any_column(envelope, s->client, &buffer, &s->error), NULL)) {
        return false;
    }
    *sealed = keep_buffer(s, buffer);
    return true;
}

static void release_index(void *index)
{
    kmip_blind_index_free(index);
}

static bool open_index(session *s, kmip_envelope *envelope, kmip_bytes sealed,
                       kmip_blind_index **index)
{
    if (session_client(s) == NULL ||
        !session_settle(s, "Open the key of the index",
                        kmip_blind_index_open(envelope, s->client, sealed.data, sealed.len,
                                              (const uint8_t *)COLUMN, strlen(COLUMN), index,
                                              &s->error),
                        NULL)) {
        return false;
    }
    keep_other(s, *index, release_index);
    return true;
}

static bool fingerprint(session *s, const kmip_blind_index *index, kmip_bytes value,
                        const char **out)
{
    char *made = NULL;
    if (!session_settle(s, "Make a fingerprint",
                        kmip_blind_index_fingerprint(index, value.data, value.len, &made,
                                                     &s->error),
                        NULL)) {
        return false;
    }
    *out = keep_string(s, made);
    return true;
}

static bool index_opened_twice(session *s, const void *argument)
{
    (void)argument;
    static const uint8_t bytes[] = {0x61, 0, 0xff};
    const char *key = NULL, *value = NULL, *again = NULL, *other = NULL;
    kmip_envelope *envelope = NULL;
    kmip_blind_index *first = NULL, *second = NULL;
    kmip_bytes sealed;
    return kms_key(s, &key) && kept_envelope(s, key, &envelope) &&
           new_index_key(s, envelope, &sealed) && open_index(s, envelope, sealed, &first) &&
           open_index(s, envelope, sealed, &second) &&
           fingerprint(s, first, bytes_of(bytes, 3), &value) &&
           ensure(s, strlen(value) == 64, "a fingerprint of %zu characters, not 64",
                  strlen(value)) &&
           fingerprint(s, second, bytes_of(bytes, 3), &again) &&
           ensure(s, strcmp(value, again) == 0, "the same value has two fingerprints") &&
           fingerprint(s, first, bytes_of(bytes, 1), &other) &&
           ensure(s, strcmp(value, other) != 0, "two values have the same fingerprint");
}

static bool index_moved(session *s, const void *argument)
{
    (void)argument;
    const char *old_key = NULL, *new_key = NULL, *one = NULL, *other = NULL;
    kmip_envelope *old_one = NULL, *new_one = NULL;
    kmip_blind_index *before = NULL, *after = NULL;
    kmip_bytes sealed, moved;
    return kms_key(s, &old_key) && kms_key(s, &new_key) && kept_envelope(s, old_key, &old_one) &&
           new_index_key(s, old_one, &sealed) && open_index(s, old_one, sealed, &before) &&
           rewrap(s, old_one, sealed, new_key, &moved) && kept_envelope(s, new_key, &new_one) &&
           open_index(s, new_one, moved, &after) &&
           fingerprint(s, before, text_bytes(IBAN), &one) &&
           fingerprint(s, after, text_bytes(IBAN), &other) &&
           ensure(s, strcmp(one, other) == 0, "the fingerprint is another with the key moved");
}

/* ---- A secret of the configuration. C reads them with the client: the library
 * ---- has nothing of its own for a configuration, but the command `kmipkit run`. */

static const char PASSWORD[] = "contrase\xC3\xB1" "a de la base de datos";

/* A password in the server, and its name. */
static bool registered(session *s, const char **id, const char **name)
{
    *name = new_name(s);
    kmip_item *secret = keep_item(s, kmip_item_structure(KMIP_TAG_SECRET_DATA));
    kmip_item_add(secret, kmip_item_enumeration(KMIP_TAG_SECRET_DATA_TYPE,
                                                KMIP_SECRET_DATA_TYPE_PASSWORD));
    kmip_item_add(secret, make_key_block(KMIP_KEY_FORMAT_TYPE_RAW, text_bytes(PASSWORD), 0, 0));
    kmip_attributes *attributes = keep_attributes(s);
    kmip_attributes_add_mask(attributes, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK,
                             KMIP_CRYPTOGRAPHIC_USAGE_MASK_DERIVE_KEY);
    kmip_attributes_add_name(attributes, *name, 0);
    kmip_register_request request = KMIP_REGISTER_REQUEST_INIT;
    request.object_type = kit_object_type(secret);
    request.attributes = attributes;
    request.object = secret;
    kmip_register_response made = KMIP_REGISTER_RESPONSE_INIT;
    if (!GO(s, "Register", kmip_register, &request, &made)) {
        return false;
    }
    *id = made.unique_identifier.text;
    track(s, *id);
    return true;
}

static bool is_the_password(session *s, const char *id)
{
    kmip_bytes bytes;
    return kit_get_bytes_of(s, id, KMIP_OBJECT_TYPE_SECRET_DATA, &bytes) &&
           ensure(s, bytes_equal(bytes, text_bytes(PASSWORD)),
                  "the secret read is not the one registered");
}

static bool secret_by_name(session *s, const void *argument)
{
    (void)argument;
    const char *id = NULL, *name = NULL;
    if (!registered(s, &id, &name)) {
        return false;
    }
    kmip_attributes *named = keep_attributes(s);
    kmip_attributes_add_name(named, name, 0);
    kmip_locate_response found = KMIP_LOCATE_RESPONSE_INIT;
    return locate(s, named, NULL, NULL, &found) &&
           ensure(s, found.unique_identifiers.count == 1,
                  "Locate found %zu objects of a name that one has",
                  found.unique_identifiers.count) &&
           is_the_password(s, found.unique_identifiers.items[0].text);
}

static bool secret_by_identifier(session *s, const void *argument)
{
    (void)argument;
    const char *id = NULL, *name = NULL;
    return registered(s, &id, &name) && is_the_password(s, id);
}

static bool secret_revoked(session *s, const void *argument)
{
    (void)argument;
    const char *id = NULL, *name = NULL;
    if (!registered(s, &id, &name) || !kit_activate(s, id) ||
        !kit_revoke(s, id, KMIP_REVOCATION_REASON_CODE_CESSATION_OF_OPERATION) ||
        session_client(s) == NULL) {
        return false;
    }
    char why[512] = "";
    char *secret = config_secret(s->client, keep_format(s, "name=%s", name), why, sizeof why);
    const bool given = secret != NULL;
    config_secret_free(secret);
    return ensure(s, !given, "a revoked secret was given") &&
           ensure(s, strstr(why, "it was revoked") != NULL, "refused, but for another reason: %s",
                  why);
}

void checks_data(session *s)
{
    static const char *const envelope[] = {"Encrypt", "Decrypt", NULL};
    /* [data-field-encryption/a-value-opens-in-its-column-and-in-no]
     * A value that is encrypted for a column is decrypted for it, and is refused if it is moved to
     * another one.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Encrypt"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <CryptographicParameters>
     *       <BlockCipherMode type="Enumeration" value="GCM"/>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <IVLength type="Integer" value="96"/>
     *       <TagLength type="Integer" value="16"/>
     *     </CryptographicParameters>
     *     <Data type="ByteString" value="(32 bytes)"/>
     *     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
     *     <AuthenticatedEncryptionAdditionalData type="ByteString"
     *         value="4B4B45560101000000010000"/>
     *   </RequestPayload> */
    check_if(s, AREA_FIELDS, "Columns: a value opens in its column and in no other",
             "a text in users.iban", "Create; Activate; Encrypt; Decrypt (twice)", envelope,
             its_column_only, NULL);
    /* [data-field-encryption/values-moved-to-another-kms-key]
     * Values of the old key and of the new one are decrypted after the column moves to another key
     * of the KMS.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Encrypt"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <CryptographicParameters>
     *       <BlockCipherMode type="Enumeration" value="GCM"/>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <IVLength type="Integer" value="96"/>
     *       <TagLength type="Integer" value="16"/>
     *     </CryptographicParameters>
     *     <Data type="ByteString" value="(32 bytes)"/>
     *     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
     *     <AuthenticatedEncryptionAdditionalData type="ByteString"
     *         value="4B4B45560101000000010000"/>
     *   </RequestPayload> */
    check_if(s, AREA_FIELDS, "Columns: values moved to another KMS key",
             "a value of the old key, and one of the new",
             "Create; Activate (two keys); Encrypt; Decrypt; Encrypt (with the second key); "
             "Decrypt",
             envelope, column_moved, NULL);
    /* The common case blind_index_with_a_new_key. */
    /* [data-blind-index/a-new-key-opened-twice]
     * The same value has the same fingerprint when the key of the index is opened again, and
     * another value has another.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Encrypt"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <CryptographicParameters>
     *       <BlockCipherMode type="Enumeration" value="GCM"/>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <IVLength type="Integer" value="96"/>
     *       <TagLength type="Integer" value="16"/>
     *     </CryptographicParameters>
     *     <Data type="ByteString" value="(32 bytes)"/>
     *     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
     *     <AuthenticatedEncryptionAdditionalData type="ByteString"
     *         value="4B4B45560101000000010000"/>
     *   </RequestPayload> */
    check_if(s, AREA_BLIND_INDEX, "Blind index: a new key, opened twice",
             "the bytes 61 00 ff, and 61", "Create; Activate; Encrypt; Decrypt (twice)", envelope,
             index_opened_twice, NULL);
    /* [data-blind-index/its-key-moved-to-another-kms-key]
     * The fingerprints do not change when the key of the index is protected by another key of the
     * KMS.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Encrypt"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <CryptographicParameters>
     *       <BlockCipherMode type="Enumeration" value="GCM"/>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <IVLength type="Integer" value="96"/>
     *       <TagLength type="Integer" value="16"/>
     *     </CryptographicParameters>
     *     <Data type="ByteString" value="(32 bytes)"/>
     *     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
     *     <AuthenticatedEncryptionAdditionalData type="ByteString"
     *         value="4B4B45560101000000010000"/>
     *   </RequestPayload> */
    check_if(s, AREA_BLIND_INDEX, "Blind index: its key moved to another KMS key",
             "the fingerprints do not change",
             "Create; Activate (two keys); Encrypt; Decrypt; Encrypt (with the second key); "
             "Decrypt (twice)",
             envelope, index_moved, NULL);
    static const char *const by_name[] = {"Register", "Locate", "Get", NULL};
    /* [data-secrets/one-by-its-name]
     * A setting that names a secret by its Name has the value of the KMS.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Locate"/>
     *   <RequestPayload>
     *     <Attributes>
     *       <Name>
     *         <NameValue type="TextString" value="$NAME_0"/>
     *         <NameType type="Enumeration" value="UninterpretedTextString"/>
     *       </Name>
     *     </Attributes>
     *   </RequestPayload> */
    check_if(s, AREA_SECRETS, "Secrets: one by its Name", "a password",
             "Register (Secret Data, Name); Locate (Name); Get", by_name, secret_by_name, NULL);
    static const char *const by_identifier[] = {"Register", "Get", NULL};
    /* [data-secrets/one-by-its-identifier]
     * A setting that names a secret by its identifier has the value of the KMS.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Get"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *   </RequestPayload> */
    check_if(s, AREA_SECRETS, "Secrets: one by its identifier", "a password",
             "Register (Secret Data, Name); Get", by_identifier, secret_by_identifier, NULL);
    static const char *const by_state[] = {"Register", "Activate", "Revoke", "Locate",
                                           "Get Attributes", NULL};
    /* [data-secrets/a-revoked-one-is-refused]
     * A secret that was revoked is not given, and the error says why.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="GetAttributes"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <AttributeReference type="Enumeration" value="State"/>
     *   </RequestPayload> */
    check_if(s, AREA_SECRETS, "Secrets: a revoked one is refused", "a password",
             "Register (Secret Data, Name); Activate; Revoke; Locate; Get Attributes (State)",
             by_state, secret_revoked, NULL);
}
