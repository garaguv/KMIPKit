/*
 * Keys that go to another place: wrapped for a cloud (docs/byok.md), and moved
 * to a second server (docs/transfer.md). What moves is only what the check
 * made, and its copies are destroyed in both servers.
 *
 * The counterpart of verifications/runners/rust/src/checks/transfer.rs: the same
 * checks, in the same order, with the same rows, variants and texts.
 */

/* stat */
#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include <openssl/pem.h>

#include "checks.h"

/* A key identifier as those of Azure. It is only written in the file. */
static const char KEK_ID[] =
    "https://kmipkit.vault.azure.net/keys/wrap/0123456789abcdef0123456789abcdef";

static const char *const TO_ANOTHER[] = {"--to-host", "Get", "Register", NULL};

/* ---- For a cloud ------------------------------------------------------------------------ */

/* A public key in PEM or in DER, kept by the session; NULL if it is neither. */
static EVP_PKEY *read_public(session *s, const uint8_t *data, size_t length)
{
    BIO *pem = BIO_new_mem_buf(data, (int)length);
    EVP_PKEY *key =
        local_keep_key(s, pem != NULL ? PEM_read_bio_PUBKEY(pem, NULL, NULL, NULL) : NULL);
    BIO_free(pem);
    return key != NULL ? key : local_public_key_from_der(s, bytes_of(data, length));
}

/* What the file of Azure has wrapped. */
static bool ciphertext(session *s, kmip_bytes blob, kmip_bytes *out)
{
    static const char start[] = "\"ciphertext\": \"";
    const char *text = keep_format(s, "%.*s", (int)blob.len, (const char *)blob.data);
    const char *at = strstr(text, start);
    const char *end = at != NULL ? strchr(at + sizeof start - 1, '"') : NULL;
    if (!ensure(s, end != NULL, "the file for Azure has no ciphertext")) {
        return false;
    }
    at += sizeof start - 1;
    const size_t length = (size_t)(end - at), padding = (4 - length % 4) % 4;
    char *standard = keep_format(s, "%.*s%.*s", (int)length, at, (int)padding, "===");
    for (char *one = standard; *one != '\0'; one++) {
        *one = *one == '-' ? '+' : *one == '_' ? '/' : *one;
    }
    uint8_t *bytes = keep_new(s, length + padding + 1);
    const int read =
        EVP_DecodeBlock(bytes, (const unsigned char *)standard, (int)(length + padding));
    if (!ensure(s, read >= (int)padding && padding < 3,
                "the ciphertext of the file for Azure is not base64url")) {
        return false;
    }
    *out = bytes_of(bytes, (size_t)read - padding);
    return true;
}

/* The key that wraps: that of --cloud-key, or the pair of a cloud made here. */
static bool wrapping_key(session *s, uint32_t cloud, EVP_PKEY **key)
{
    const char *path = option("cloud-key");
    if (path == NULL) {
        *key = local_rsa_of_a_cloud();
        return true;
    }
    size_t length = 0;
    uint8_t *data = read_file(path, &length);
    if (!ensure(s, data != NULL, "%s cannot be read", path)) {
        return false;
    }
    keep_memory(s, data);
    *key = read_public(s, data, length);
    if (!local_ok(s, *key != NULL)) {
        return false;
    }
    return cloud != KMIP_CLOUD_GOOGLE || EVP_PKEY_get_bits(*key) >= 3072 ||
           fail_not_run(s, "Google wraps with an RSA key of 3072 or 4096 bits, and that of "
                           "--cloud-key has fewer");
}

/* Has the server wrap a key for a cloud, and opens it as that cloud does;
 * `opened` has no data with the key of a real one (--cloud-key), that nobody
 * here opens. */
static bool for_cloud(session *s, const char *id, uint32_t cloud, bool direct, kmip_bytes *opened)
{
    *opened = (kmip_bytes){0};
    EVP_PKEY *key = NULL;
    kmip_bytes der, wrapped;
    kmip_buffer buffer = KMIP_BUFFER_INIT;
    if (!wrapping_key(s, cloud, &key) || !local_ok(s, local_public_key_to_der(s, key, &der)) ||
        session_client(s) == NULL ||
        !session_settle(s, "Wrap the key for the cloud",
                        kmip_byok_wrap(s->client, &(kmip_id){.text = id}, cloud, der.data, der.len,
                                       cloud == KMIP_CLOUD_AZURE ? KEK_ID : NULL, &buffer,
                                       &s->error),
                        NULL)) {
        return false;
    }
    wrapped = keep_buffer(s, buffer);
    uint32_t hash = KMIP_HASHING_ALGORITHM_SHA_256;
    if (cloud == KMIP_CLOUD_AZURE) {
        hash = KMIP_HASHING_ALGORITHM_SHA_1;
        if (!ciphertext(s, wrapped, &wrapped)) {
            return false;
        }
    }
    const size_t first = (size_t)EVP_PKEY_get_size(key);
    if (!ensure(s, direct ? wrapped.len == first : wrapped.len > first,
                "%zu bytes, with a wrapping key of %zu: not that form", wrapped.len, first)) {
        return false;
    }
    if (option("cloud-key") != NULL) {
        note(s, "wrapped with the key of --cloud-key: only its form was looked at");
        return true;
    }
    kmip_bytes inner;
    if (!ensure(s, local_rsa_decrypt(s, key, hash, bytes_of(wrapped.data, first), &inner),
                "the private key of the cloud does not open it")) {
        return false;
    }
    if (direct) {
        *opened = inner;
        return true;
    }
    return ensure(s, inner.len == 32, "the key in the middle has %zu bytes, not 32", inner.len) &&
           ensure(s,
                  local_aes_unwrap(s, inner, bytes_of(wrapped.data + first, wrapped.len - first),
                                   true, opened),
                  "the key in the middle does not open the private key");
}

static bool same(session *s, kmip_bytes got, kmip_bytes expected)
{
    return ensure(s, bytes_equal(got, expected), "it is not the same key");
}

/* A pair of the server that signs. */
static bool signing_pair(session *s, uint32_t algorithm, int32_t bits, const char **private_id,
                         const char **public_id)
{
    const uint32_t curve =
        algorithm == KMIP_CRYPTOGRAPHIC_ALGORITHM_EC ? KMIP_RECOMMENDED_CURVE_P_256 : 0;
    return kit_key_pair(s, algorithm, bits, curve, KMIP_CRYPTOGRAPHIC_USAGE_MASK_SIGN,
                        KMIP_CRYPTOGRAPHIC_USAGE_MASK_VERIFY, private_id, public_id);
}

/* A key that goes to a cloud. */
typedef struct cloud_check {
    uint32_t cloud;
    uint32_t algorithm;
    int32_t bits;
} cloud_check;

static bool aes_for(session *s, const void *argument)
{
    const cloud_check *of = argument;
    const char *id = NULL;
    kmip_bytes bytes, opened;
    return local_ok(s, local_random(s, 32, &bytes)) &&
           kit_register_symmetric(s, of->algorithm, bytes, CIPHER_USAGE, &id) &&
           for_cloud(s, id, of->cloud, true, &opened) &&
           (opened.data == NULL || same(s, opened, bytes));
}

static bool private_key_for(session *s, const void *argument)
{
    const cloud_check *of = argument;
    const char *private_id = NULL, *public_id = NULL;
    kmip_signing_key *key = NULL;
    if (!signing_pair(s, of->algorithm, of->bits, &private_id, &public_id) ||
        !read_signing_key(s, private_id, public_id, &key)) {
        return false;
    }
    size_t length = 0;
    const uint8_t *der = kmip_signing_key_public_key(key, &length);
    EVP_PKEY *public_key = local_public_key_from_der(s, bytes_of(der, length));
    kmip_bytes opened;
    if (!local_ok(s, public_key != NULL) || !for_cloud(s, private_id, of->cloud, false, &opened)) {
        return false;
    }
    if (opened.data == NULL) {
        return true;
    }
    EVP_PKEY *wrapped = local_private_key_from_der(s, KMIP_KEY_FORMAT_TYPE_PKCS_8, opened);
    return ensure(s, wrapped != NULL, "what was wrapped is not a key in PKCS#8") &&
           ensure(s, EVP_PKEY_eq(wrapped, public_key) == 1,
                  "what was wrapped is not the private key of the pair");
}

static void clouds(session *s)
{
    static const char *const WITH_A_KEY[] = {"Get", "Register", NULL};
    static const char *const WITH_A_PAIR[] = {"Create Key Pair", "Get", "Register", NULL};
    static const struct {
        const char *row;
        uint32_t cloud;
        const char *how; /* of a private key; NULL: an AES key */
    } ROWS[] = {
        {"Cloud: an AES key for AWS", KMIP_CLOUD_AWS, NULL},
        {"Cloud: an AES key for Google", KMIP_CLOUD_GOOGLE, NULL},
        {"Cloud: a private key for AWS", KMIP_CLOUD_AWS, "RSA AES key wrap with SHA-256"},
        {"Cloud: a private key for Azure", KMIP_CLOUD_AZURE, "RSA AES key wrap with SHA-1"},
        {"Cloud: a private key for Google", KMIP_CLOUD_GOOGLE, "RSA AES key wrap with SHA-256"},
    };
    for (size_t i = 0; i < sizeof ROWS / sizeof ROWS[0]; i++) {
        if (ROWS[i].how == NULL) {
            const cloud_check aes = {ROWS[i].cloud, KMIP_CRYPTOGRAPHIC_ALGORITHM_AES, 256};
            /* [transfer-cloud/aes]
             * The key goes wrapped as that cloud asks for: OpenSSL opens it with the key of the
             * cloud, and has the same bytes. No cloud is called.
             * It makes 2 checks: Cloud: an AES key for AWS | Cloud: an AES key for Google.
             * It sends, in KMIP 2.1, for Cloud: an AES key for AWS:
             *   <Operation type="Enumeration" value="Get"/>
             *   <RequestPayload>
             *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
             *     <KeyWrappingSpecification>
             *       <WrappingMethod type="Enumeration" value="Encrypt"/>
             *       <EncryptionKeyInformation>
             *         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
             *         <CryptographicParameters>
             *           <PaddingMethod type="Enumeration" value="OAEP"/>
             *           <HashingAlgorithm type="Enumeration" value="SHA_256"/>
             *           <CryptographicAlgorithm type="Enumeration" value="RSA"/>
             *           <MaskGenerator type="Enumeration" value="MGF1"/>
             *           <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
             *         </CryptographicParameters>
             *       </EncryptionKeyInformation>
             *       <EncodingOption type="Enumeration" value="NoEncoding"/>
             *     </KeyWrappingSpecification>
             *   </RequestPayload> */
            check_if(s, AREA_CLOUD, ROWS[i].row, "AES-256, RSA-OAEP with SHA-256",
                     "Register; Activate; Register the key of the cloud; Get (wrapped with it)",
                     WITH_A_KEY, aes_for, &aes);
            continue;
        }
        for (int ec = 0; ec < 2; ec++) {
            const cloud_check pair = {
                ROWS[i].cloud,
                ec ? KMIP_CRYPTOGRAPHIC_ALGORITHM_EC : KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA,
                ec ? 256 : 2048};
            char *variant = format_text("%s, %s", ec ? "EC P-256" : "RSA-2048", ROWS[i].how);
            /* [transfer-cloud/private]
             * The private key goes wrapped by an AES key, and that one by the key of the cloud:
             * OpenSSL opens both, and has the key. No cloud is called.
             * It makes 6 checks: Cloud: a private key for AWS: RSA-2048, RSA AES key wrap with
             * SHA-256 | Cloud: a private key for AWS: EC P-256, RSA AES key wrap with SHA-256 |
             * Cloud: a private key for Azure: RSA-2048, RSA AES key wrap with SHA-1 | Cloud: a
             * private key for Azure: EC P-256, RSA AES key wrap with SHA-1 | and more.
             * It sends, in KMIP 2.1, for Cloud: a private key for AWS: RSA-2048, RSA AES key wrap
             * with SHA-256 (in the others change HashingAlgorithm, MaskGeneratorHashingAlgorithm):
             *   <Operation type="Enumeration" value="Get"/>
             *   <RequestPayload>
             *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
             *     <KeyWrappingSpecification>
             *       <WrappingMethod type="Enumeration" value="Encrypt"/>
             *       <EncryptionKeyInformation>
             *         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
             *         <CryptographicParameters>
             *           <PaddingMethod type="Enumeration" value="OAEP"/>
             *           <HashingAlgorithm type="Enumeration" value="SHA_256"/>
             *           <CryptographicAlgorithm type="Enumeration" value="RSA"/>
             *           <MaskGenerator type="Enumeration" value="MGF1"/>
             *           <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
             *         </CryptographicParameters>
             *       </EncryptionKeyInformation>
             *       <EncodingOption type="Enumeration" value="NoEncoding"/>
             *     </KeyWrappingSpecification>
             *   </RequestPayload> */
            check_if(s, AREA_CLOUD, ROWS[i].row, variant,
                     "Create Key Pair; Activate; Register the key of the cloud; Create an AES key; "
                     "Get (the pair's private key wrapped with the AES key, and that one with the "
                     "cloud's)",
                     WITH_A_PAIR, private_key_for, &pair);
            free(variant);
        }
    }
}

/* ---- To another server ------------------------------------------------------------------ */

/* The outcome and the material by their names in the reports of a transfer. */
static const char *outcome_name(uint32_t outcome)
{
    static const char *const names[] = {"something else", "moved",   "already_there",
                                        "would_move",     "differs", "not_moved"};
    return names[outcome < sizeof names / sizeof names[0] ? outcome : 0];
}

static const char *material_name(uint32_t material)
{
    static const char *const names[] = {"not told", "wrapped", "as_stored", "public", "clear"};
    return names[material < sizeof names / sizeof names[0] ? material : 0];
}

/* Whether the server encrypts and decrypts, for its keys to be used; if it does
 * not say what it does, it is tried. */
static bool encrypts(kmip_client *client)
{
    const uint32_t functions[] = {KMIP_QUERY_FUNCTION_QUERY_OPERATIONS};
    kmip_query_request request = KMIP_QUERY_REQUEST_INIT;
    request.query_functions.items = functions;
    request.query_functions.count = 1;
    kmip_query_response says = KMIP_QUERY_RESPONSE_INIT;
    if (kmip_query(client, &request, &says, NULL) != KMIP_STATUS_OK) {
        return true;
    }
    bool encrypt = false, decrypt = false;
    for (size_t i = 0; i < says.operations.count; i++) {
        encrypt = encrypt || says.operations.items[i] == KMIP_OPERATION_ENCRYPT;
        decrypt = decrypt || says.operations.items[i] == KMIP_OPERATION_DECRYPT;
    }
    kmip_response_free(&says);
    return encrypt && decrypt;
}

static void release_report(void *report)
{
    kmip_transfer_report_free(report);
}

/* What the report has wrong, recorded as the failure. */
static bool all_moved(session *s, const kmip_transfer_report *report, size_t count)
{
    const char *stopped = kmip_transfer_report_stopped(report);
    if (!ensure(s, stopped == NULL, "the transfer stopped: %s", stopped)) {
        return false;
    }
    const size_t found = kmip_transfer_report_object_count(report);
    for (size_t i = 0; i < found; i++) {
        const kmip_transferred_object *object = kmip_transfer_report_object(report, i);
        if (!ensure(s,
                    object->outcome != KMIP_TRANSFER_OUTCOME_NOT_MOVED &&
                        object->outcome != KMIP_TRANSFER_OUTCOME_DIFFERS,
                    "the %s is %s: %s",
                    object->object_type != NULL ? object->object_type : "object",
                    outcome_name(object->outcome),
                    object->reason != NULL ? object->reason : "it does not say why")) {
            return false;
        }
    }
    return ensure(s, found == count, "%zu objects, of %zu", found, count);
}

/* Moves `ids` from the server of the run to the one of `target`, and notes in
 * `made` what that one has of them, whatever happens after. The report is kept
 * by the session. */
static bool moved(session *s, kmip_client *target, strings *made, const char *folder,
                  const char *const *ids, size_t count, kmip_transfer_options options,
                  const kmip_transfer_report **out)
{
    if (session_client(s) == NULL) {
        return false;
    }
    /* As docs/transfer.md says: with a Digest that is not of the key, only its
     * use says that it is the same. */
    options.check_use = encrypts(s->client) && encrypts(target);
    options.only.items = ids;
    options.only.count = count;
    /* A target may remember what other runs had, by the name of the source: that
     * of the folder, which no other check of any run has. */
    const char *slash = strrchr(folder, '/');
    kmip_transfer_report *report = NULL;
    if (!session_settle(s, "Move the objects",
                        kmip_transfer(s->client, target, slash != NULL ? slash + 1 : folder,
                                      keep_format(s, "%s/journal", folder), &options, &report,
                                      &s->error),
                        NULL)) {
        return false;
    }
    keep_other(s, report, release_report);
    *out = report;
    for (size_t i = 0; i < kmip_transfer_report_object_count(report); i++) {
        const kmip_transferred_object *object = kmip_transfer_report_object(report, i);
        if (object->outcome != KMIP_TRANSFER_OUTCOME_ALREADY_THERE && object->target_id != NULL) {
            strings_add(made, object->target_id);
        }
        for (size_t j = 0; j < object->not_compared.count; j++) {
            static const char another[] = "Digest: it is another";
            if (strncmp(object->not_compared.items[j], another, sizeof another - 1) == 0) {
                note(s, "%s", object->not_compared.items[j]);
            }
        }
    }
    return all_moved(s, report, count);
}

/* The identifier in the target of what was moved, by that of the source. */
static bool in_target(session *s, const kmip_transfer_report *report, const char *id,
                      const char **found)
{
    for (size_t i = 0; i < kmip_transfer_report_object_count(report); i++) {
        const kmip_transferred_object *object = kmip_transfer_report_object(report, i);
        if (object->target_id != NULL && strcmp(object->source_id, id) == 0) {
            *found = object->target_id;
            return true;
        }
    }
    return fail_wrong(s, "the report does not say where the key is");
}

static void release_client(void *client)
{
    kmip_client_free(client);
}

/* moved(), within the server of the run, over another connection: what was made
 * is of the clean-up of the check. */
static bool moved_within(session *s, const char *folder, const char *id,
                         kmip_transfer_options options, const kmip_transfer_report **report)
{
    connecting how;
    how_to_connect(&how, s->config.transport, s->config.version, s->way, NULL);
    kmip_client *target = NULL;
    const kmip_status status = kmip_connect(&how.options, &target, &s->error);
    free(how.archive);
    if (!session_settle(s, "Connect again", status, NULL)) {
        return false;
    }
    keep_other(s, target, release_client);
    strings made = {0};
    const bool done = moved(s, target, &made, folder, &id, 1, options, report);
    for (size_t i = 0; i < made.count; i++) {
        track(s, made.items[i]);
    }
    strings_free(&made);
    return done;
}

static bool a_key_within(session *s, const void *argument)
{
    (void)argument;
    /* Without a name: the copy would have it too, and in a server no two objects
     * have the same one. */
    const char *key = NULL, *copy = NULL;
    if (!create_aes(s, 256, NULL, NULL, &key) || !kit_activate(s, key)) {
        return false;
    }
    const char *folder = new_folder(s);
    kmip_transfer_options options = KMIP_TRANSFER_OPTIONS_INIT;
    options.allow_clear_material = true;
    options.register_only = true;
    const kmip_transfer_report *report = NULL;
    kmip_bytes bytes, copied;
    return folder != NULL && moved_within(s, folder, key, options, &report) &&
           in_target(s, report, key, &copy) && kit_get_bytes(s, key, &bytes) &&
           kit_get_bytes(s, copy, &copied) && same(s, copied, bytes);
}

/* The objects with a name: how many, and whether they are `key` and no other. */
static bool named(session *s, const char *name, const char *key, size_t *count, bool *only)
{
    kmip_attributes *attributes = keep_attributes(s);
    kmip_attributes_add_name(attributes, name, 0);
    kmip_locate_response found = KMIP_LOCATE_RESPONSE_INIT;
    if (!locate(s, attributes, NULL, NULL, &found)) {
        return false;
    }
    *count = found.unique_identifiers.count;
    *only = *count == 1 && strcmp(found.unique_identifiers.items[0].text, key) == 0;
    return true;
}

static bool a_rehearsal(session *s, const void *argument)
{
    (void)argument;
    const char *name = new_name(s), *key = NULL;
    size_t before = 0, after = 0;
    bool only_before = false, only_after = false;
    if (!create_aes(s, 256, name, NULL, &key) || !kit_activate(s, key)) {
        return false;
    }
    const char *folder = new_folder(s);
    kmip_transfer_options options = KMIP_TRANSFER_OPTIONS_INIT;
    options.allow_clear_material = true;
    options.dry_run = true;
    const kmip_transfer_report *report = NULL;
    if (folder == NULL || !named(s, name, key, &before, &only_before) ||
        !moved_within(s, folder, key, options, &report)) {
        return false;
    }
    const kmip_transferred_object *object = kmip_transfer_report_object(report, 0);
    struct stat journal;
    return ensure(s,
                  object->outcome == KMIP_TRANSFER_OUTCOME_WOULD_MOVE && object->target_id == NULL,
                  "the key is %s", outcome_name(object->outcome)) &&
           ensure(s, stat(keep_format(s, "%s/journal", folder), &journal) != 0,
                  "the rehearsal wrote the journal") &&
           named(s, name, key, &after, &only_after) &&
           ensure(s, only_before && only_after,
                  "%zu objects with that name before the rehearsal, and %zu after it", before,
                  after);
}

static void within(session *s)
{
    static const char *const MOVING[] = {"Get", "Register", NULL};
    static const char *const REHEARSING[] = {"Get", "Locate", "Register", NULL};
    /* [transfer-servers/a-key-within-the-server]
     * A key is copied in the same server, and the copy has the same bytes.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Get"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *   </RequestPayload> */
    check_if(s, AREA_SERVERS, "Transfer: a key, within the server",
             "AES-256, in clear, with Register",
             "Create; Activate; Get; Register; Get of the copy", MOVING, a_key_within, NULL);
    /* [transfer-servers/a-rehearsal-writes-nothing]
     * A rehearsal says that the key would be moved, and writes nothing in the server or on the
     * disk.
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
    check_if(s, AREA_SERVERS, "Transfer: a rehearsal writes nothing", "AES-256, within the server",
             "Create; Activate; Locate by its name; the rehearsal; Locate again", REHEARSING,
             a_rehearsal, NULL);
}

/* The server of --to-host, and what the check made there. */
typedef struct second {
    kmip_client *client;
    strings made;
} second;

typedef bool second_body(session *s, second *there);

/* Connects to the second server, in the newest version it speaks. */
static kmip_status connect_second(const session *s, kmip_client **client, kmip_error **error)
{
    kmip_options options = KMIP_OPTIONS_INIT;
    options.host = option("to-host");
    options.port = port_option("to-port", 5696);
    options.ca_file = option("to-ca");
    if (option("to-cert") != NULL && option("to-key") != NULL) {
        options.certificate_file = option("to-cert");
        options.key_file = option("to-key");
    }
    const kmip_profile *profile = session_flexible(s) ? options_to_profile() : NULL;
    if (profile != NULL) {
        options.profile_product = kmip_profile_product(profile);
        options.profile_version = kmip_profile_version(profile);
    }
    return kmip_connect(&options, client, error);
}

/* Destroys there what was made, and says what is left. */
static void clean_second(session *s, const second *there)
{
    strings left = {0};
    if (!connection_destroy_all(there->client, &there->made, &left)) {
        /* Its connection was lost: once more, on a new one. */
        kmip_client *again = NULL;
        if (connect_second(s, &again, NULL) == KMIP_STATUS_OK) {
            strings_free(&left);
            left = (strings){0};
            connection_destroy_all(again, &there->made, &left);
            kmip_client_free(again);
        }
    }
    for (size_t i = 0; i < left.count; i++) {
        char *where = format_text("%s (in the server of --to-host)", left.items[i]);
        strings_add(&s->left_behind, where);
        free(where);
    }
    strings_free(&left);
}

/* Does a body with the second server, and destroys there what was made, also
 * after a failure. */
static bool with_second(session *s, second_body *body)
{
    second there = {0};
    if (!session_settle(s, "Connect to --to-host", connect_second(s, &there.client, &s->error),
                        NULL)) {
        return false;
    }
    const bool done = body(s, &there);
    clean_second(s, &there);
    strings_free(&there.made);
    kmip_client_free(there.client);
    return done;
}

/* The flexible way, with Register: for an Import that is not that of KMIP. */
static kmip_transfer_options in_clear(const session *s)
{
    kmip_transfer_options options = KMIP_TRANSFER_OPTIONS_INIT;
    options.allow_clear_material = true;
    options.register_only = session_flexible(s);
    return options;
}

/* The bytes of a key of the second server. */
static bool bytes_there(session *s, kmip_client *client, const char *id, kmip_bytes *bytes)
{
    kmip_get_request request = KMIP_GET_REQUEST_INIT;
    request.unique_identifier.text = id;
    kmip_get_response got = KMIP_GET_RESPONSE_INIT;
    if (!session_settle(s, "Get in --to-host", kmip_get(client, &request, &got, &s->error), &got)) {
        return false;
    }
    const kmip_item *block = kit_key_block(got.object);
    return ensure(s,
                  block != NULL && kmip_item_child(block, KMIP_TAG_KEY_WRAPPING_DATA) == NULL,
                  "Get in --to-host returned %s", kit_describe(s, got.object)) &&
           kit_block_bytes(s, block, bytes);
}

/* Whether the copy in the second server has the bytes of the object here. */
static bool same_there(session *s, second *there, const kmip_transfer_report *report,
                       const char *id, uint32_t object_type)
{
    const char *copy = NULL;
    kmip_bytes bytes, copied;
    return kit_get_bytes_of(s, id, object_type, &bytes) && in_target(s, report, id, &copy) &&
           bytes_there(s, there->client, copy, &copied) && same(s, copied, bytes);
}

static bool several(session *s, second *there)
{
    const char *key = NULL, *private_id = NULL, *public_id = NULL, *secret = NULL;
    if (!kit_active_aes(s, 256, CIPHER_USAGE, &key) ||
        !signing_pair(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_EC, 256, &private_id, &public_id)) {
        return false;
    }
    kmip_item *object = keep_item(s, kmip_item_structure(KMIP_TAG_SECRET_DATA));
    kmip_item_add(object, kmip_item_enumeration(KMIP_TAG_SECRET_DATA_TYPE,
                                                KMIP_SECRET_DATA_TYPE_PASSWORD));
    kmip_item_add(object, make_key_block(KMIP_KEY_FORMAT_TYPE_RAW,
                                         text_bytes("a secret that is not a key"), 0, 0));
    kmip_attributes *attributes = keep_attributes(s);
    kmip_attributes_add_item(attributes,
                             kmip_item_mask(KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK,
                                            KMIP_CRYPTOGRAPHIC_USAGE_MASK_DERIVE_KEY));
    if (!kit_register(s, object, attributes, &secret)) {
        return false;
    }
    const char *folder = new_folder(s);
    const char *const ids[] = {key, private_id, public_id, secret};
    const kmip_transfer_report *report = NULL;
    return folder != NULL &&
           moved(s, there->client, &there->made, folder, ids, 4, in_clear(s), &report) &&
           same_there(s, there, report, key, KMIP_OBJECT_TYPE_SYMMETRIC_KEY) &&
           same_there(s, there, report, secret, KMIP_OBJECT_TYPE_SECRET_DATA);
}

static bool a_second_run(session *s, second *there)
{
    const char *key = NULL, *first_id = NULL, *again_id = NULL;
    const kmip_transfer_report *first = NULL, *again = NULL;
    if (!kit_active_aes(s, 256, CIPHER_USAGE, &key)) {
        return false;
    }
    const char *folder = new_folder(s);
    if (folder == NULL ||
        !moved(s, there->client, &there->made, folder, &key, 1, in_clear(s), &first) ||
        !moved(s, there->client, &there->made, folder, &key, 1, in_clear(s), &again)) {
        return false;
    }
    const uint32_t outcome = kmip_transfer_report_object(again, 0)->outcome;
    return in_target(s, first, key, &first_id) && in_target(s, again, key, &again_id) &&
           ensure(s,
                  outcome == KMIP_TRANSFER_OUTCOME_ALREADY_THERE && strcmp(first_id, again_id) == 0,
                  "the second time the key is %s", outcome_name(outcome));
}

/* A key that wraps, in both servers: the same bytes. */
static bool wrapping_key_in_both(session *s, second *there, const char **here, const char **far)
{
    const uint32_t aes = KMIP_CRYPTOGRAPHIC_ALGORITHM_AES;
    kmip_bytes bytes;
    if (!local_ok(s, local_random(s, 32, &bytes))) {
        return false;
    }
    const kmip_item *object = kit_symmetric_key(s, bytes, aes, 256);
    kmip_attributes *lists[2];
    for (size_t i = 0; i < 2; i++) {
        lists[i] = kit_key_attributes(s, aes, 256, WRAP_USAGE);
        kmip_attributes_add_item(
            lists[i],
            kmip_item_clone(kit_mode(s, aes, KMIP_BLOCK_CIPHER_MODE_AESKEYWRAPPADDING, 0)));
    }
    if (!kit_register(s, object, lists[0], here) || !kit_activate(s, *here)) {
        return false;
    }
    kmip_attributes_add_name(lists[1], new_name(s), 0);
    kmip_register_request request = KMIP_REGISTER_REQUEST_INIT;
    request.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    request.attributes = lists[1];
    request.object = object;
    kmip_register_response registered = KMIP_REGISTER_RESPONSE_INIT;
    if (!session_settle(s, "Register in --to-host",
                        kmip_register(there->client, &request, &registered, &s->error),
                        &registered)) {
        return false;
    }
    *far = registered.unique_identifier.text;
    strings_add(&there->made, *far);
    kmip_activate_request activate = KMIP_ACTIVATE_REQUEST_INIT;
    activate.unique_identifier.text = *far;
    kmip_activate_response active = KMIP_ACTIVATE_RESPONSE_INIT;
    return session_settle(s, "Activate in --to-host",
                          kmip_activate(there->client, &activate, &active, &s->error), &active);
}

static bool goes_wrapped(session *s, second *there)
{
    const char *key = NULL;
    kmip_transfer_options options = KMIP_TRANSFER_OPTIONS_INIT;
    options.register_only = session_flexible(s);
    if (!wrapping_key_in_both(s, there, &options.wrapping_key_in_source,
                              &options.wrapping_key_in_target) ||
        !kit_active_aes(s, 256, CIPHER_USAGE, &key)) {
        return false;
    }
    const char *folder = new_folder(s);
    const kmip_transfer_report *report = NULL;
    if (folder == NULL ||
        !moved(s, there->client, &there->made, folder, &key, 1, options, &report)) {
        return false;
    }
    const kmip_transferred_object *object = kmip_transfer_report_object(report, 0);
    /* Not with Get: a server may keep it wrapped, and give it so. */
    bool compared = false;
    for (size_t i = 0; i < object->compared.count; i++) {
        const char *what = object->compared.items[i];
        compared = compared || strcmp(what, "Digest") == 0 || strcmp(what, "Use") == 0;
    }
    return ensure(s, object->material == KMIP_TRANSFER_MATERIAL_WRAPPED,
                  "the key went %s, not wrapped", material_name(object->material)) &&
           ensure(s, compared, "nothing says that it is the same key");
}

/* The body of the checks that need the second server. */
typedef struct second_check {
    second_body *body;
} second_check;

static bool under_second(session *s, const void *argument)
{
    return with_second(s, ((const second_check *)argument)->body);
}

static void to_another(session *s)
{
    static const char *const ALL_OF_THEM[] = {"--to-host", "Create Key Pair", "Get", "Register",
                                              NULL};
    static const second_check SEVERAL = {several}, AGAIN = {a_second_run},
                              WRAPPED = {goes_wrapped};
    /* [transfer-servers/a-key-a-pair-and-a-secret]
     * In the other server the key decrypts what it encrypted here, the pair signs what is verified
     * here, and the secret is the same.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Export"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *   </RequestPayload> */
    check_if(s, AREA_SERVERS, "Transfer: a key, a pair and a secret to another server",
             "AES-256, a pair of P-256 and a password, in clear, and used in both",
             "Create; Create Key Pair; Register; Get; in the other: Import or Register, Encrypt, "
             "Sign; here: Decrypt, Signature Verify",
             ALL_OF_THEM, under_second, &SEVERAL);
    /* [transfer-servers/a-second-run-makes-nothing-again]
     * A second run, with the journal of the first, makes no object again.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Export"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *   </RequestPayload> */
    check_if(s, AREA_SERVERS, "Transfer: a second run makes nothing again",
             "AES-256, in clear, with the same journal",
             "Create; Activate; Get; in the other: Import or Register; and all of it again",
             TO_ANOTHER, under_second, &AGAIN);
    /* [transfer-servers/a-key-that-goes-wrapped]
     * The key leaves this server wrapped with a key that both have, and never in clear.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Export"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <KeyWrappingSpecification>
     *       <WrappingMethod type="Enumeration" value="Encrypt"/>
     *       <EncryptionKeyInformation>
     *         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
     *         <CryptographicParameters>
     *           <BlockCipherMode type="Enumeration" value="AESKeyWrapPadding"/>
     *           <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *         </CryptographicParameters>
     *       </EncryptionKeyInformation>
     *       <EncodingOption type="Enumeration" value="NoEncoding"/>
     *     </KeyWrappingSpecification>
     *   </RequestPayload> */
    check_if(s, AREA_SERVERS, "Transfer: a key that goes wrapped",
             "AES-256, with an AES-256 key that both servers have",
             "Register the wrapping key in both; Create; Activate; Get (wrapped); in the other: "
             "Import or Register (wrapped)",
             TO_ANOTHER, under_second, &WRAPPED);
}

void checks_transfer(session *s)
{
    clouds(s);
    within(s);
    to_another(s);
}
