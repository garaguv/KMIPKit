/*
 * The package of crypto-agility, kmipkit_agility.h, against the server: the
 * keys its recipes make, the requests its rules refuse, fill in or report,
 * and what it does over time (rotation, migration, encrypting again, two
 * signatures). checks_agility.c measures what the server does by itself;
 * here the library does the work, and a check that does not pass says what a
 * program with policies cannot do on this server.
 * Where the policies are kept is in checks_policy_places.c.
 *
 * The counterpart of verifications/runners/rust/src/checks/policies.rs: the same
 * checks, in the same order, with the same rows, variants and texts.
 */

/* pthread, stat */
#define _POSIX_C_SOURCE 200809L

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "checks.h"

/* The plaintext the checks encrypt and sign. */
static const char PLAINTEXT[] = "kmipkit crypto-agility";

#define CONTACT "kmipkit-interop@example.com"

/* The rows that --policy runs with its own recipes (theirs()). */
typedef enum their_row { BY_RECIPE, PAIR_BY_RECIPE, WHETHER_IT_CAN, ROTATED, PAIR_ROTATED } their_row;
static const struct {
    const char *row;
    enum area area;
} OF_THEIR_RECIPES[] = {
    [BY_RECIPE] = {"Policy: a key by recipe", AREA_POLICIES},
    [PAIR_BY_RECIPE] = {"Policy: a key pair by recipe", AREA_POLICIES},
    [WHETHER_IT_CAN] = {"Policy: whether the server can make its keys", AREA_POLICIES},
    [ROTATED] = {"Policy: a key rotated by its name", AREA_ROTATE},
    [PAIR_ROTATED] = {"Policy: a key pair rotated by its name", AREA_ROTATE},
};
#define THEIR_ROWS (sizeof OF_THEIR_RECIPES / sizeof OF_THEIR_RECIPES[0])

/* Its rules are of Create only, so that what a check cleans up is never
 * refused. */
const char *policy_text(session *s, int length)
{
    return keep_format(
        s,
        "format: 1\n"
        "name: interop\n"
        "recipes:\n"
        "  dek:\n"
        "    object_type: Symmetric Key\n"
        "    rotate_every: 90 days\n"
        "    attributes:\n"
        "      Cryptographic Algorithm: AES\n"
        "      Cryptographic Length: %d\n"
        "      Cryptographic Usage Mask: [Encrypt, Decrypt]\n"
        "  signing:\n"
        "    object_type: Key Pair\n"
        "    attributes: {Cryptographic Algorithm: RSA, Cryptographic Length: 2048}\n"
        "    private_key_attributes: {Cryptographic Usage Mask: [Sign]}\n"
        "    public_key_attributes: {Cryptographic Usage Mask: [Verify]}\n"
        "  signing-long:\n"
        "    object_type: Key Pair\n"
        "    attributes: {Cryptographic Algorithm: RSA, Cryptographic Length: 3072}\n"
        "    private_key_attributes: {Cryptographic Usage Mask: [Sign]}\n"
        "    public_key_attributes: {Cryptographic Usage Mask: [Verify]}\n"
        "rules:\n"
        "  - rule: length\n"
        "    operations: [Create]\n"
        "    object_types: [Symmetric Key]\n"
        "    field: Cryptographic Length\n"
        "    allow: {at_least: %d}\n"
        "  - rule: contact\n"
        "    operations: [Create]\n"
        "    field: Contact Information\n"
        "    fill: " CONTACT "\n",
        length, length);
}

/* ---- What the package gives ------------------------------------------------- */

static void release_policy(void *policy)
{
    kmip_agility_policy_free(policy);
}

static void release_guard(void *guard)
{
    kmip_agility_guard_free(guard);
}

static void release_store(void *store)
{
    kmip_agility_store_free(store);
}

static void release_step(void *step)
{
    kmip_agility_step_free(step);
    free(step);
}

static void release_created(void *created)
{
    kmip_agility_created_free(created);
    free(created);
}

static void release_string(void *string)
{
    kmip_agility_string_free(string);
}

char *keep_agility_string(session *s, char *string)
{
    keep_other(s, string, release_string);
    return string;
}

/* An empty result of a task; kept. */
static kmip_agility_step *new_step(session *s)
{
    static const kmip_agility_step empty = KMIP_AGILITY_STEP_INIT;
    kmip_agility_step *step = calloc(1, sizeof *step);
    if (step == NULL) {
        abort();
    }
    *step = empty;
    keep_other(s, step, release_step);
    return step;
}

bool agility_settle(session *s, const char *step, kmip_status status, kmip_agility_error *said)
{
    if (said == NULL) {
        return session_settle(s, step, status, NULL);
    }
    fail_wrong(s, "%s: %s", step, kmip_agility_error_message(said));
    kmip_agility_error_free(said);
    return false;
}

static bool policy_of(session *s, const char *text, kmip_agility_policy **policy)
{
    kmip_agility_error *said = NULL;
    const kmip_status status = kmip_agility_policy_from_yaml(text, policy, &said);
    if (!agility_settle(s, "the policy cannot be read", status, said)) {
        return false;
    }
    keep_other(s, *policy, release_policy);
    return true;
}

static bool read_policy(session *s, int length, kmip_agility_policy **policy)
{
    return policy_of(s, policy_text(s, length), policy);
}

bool new_store(session *s, kmip_agility_source *source, const kmip_agility_store_options *options,
               kmip_agility_store **store, kmip_agility_guard **guard)
{
    kmip_agility_error *said = NULL;
    if (!agility_settle(s, "the store", kmip_agility_store_new(source, options, store, &said),
                        said)) {
        return false;
    }
    keep_other(s, *store, release_store);
    if (!agility_settle(s, "the store",
                        kmip_agility_store_guard(*store, KMIP_AGILITY_MODE_ENFORCE, guard, &said),
                        said)) {
        return false;
    }
    keep_other(s, *guard, release_guard);
    return true;
}

/* ---- Under a guard ------------------------------------------------------------ */

bool guarded(session *s, kmip_agility_guard *guard, guarded_body *body, const void *argument)
{
    const bool passed =
        session_client(s) != NULL &&
        session_settle(s, "the request hook",
                       kmip_client_set_request_hook(s->client, kmip_agility_hook, guard,
                                                    &s->error),
                       NULL) &&
        body(s, guard, argument);
    session_reconnect(s);
    return passed;
}

void ours(session *s, area a, const char *row, const char *variant, const char *sent,
          check_body *body, const void *argument)
{
    if (option("policy") == NULL) {
        check(s, a, row, variant, sent, body, argument);
        return;
    }
    for (size_t i = 0; i < THEIR_ROWS; i++) {
        if (strcmp(OF_THEIR_RECIPES[i].row, row) == 0) {
            return; /* theirs() ran it */
        }
    }
    not_run(s, a, row, variant, sent,
            "needs the policy of this program, and --policy gives another");
}

/* A check that runs under a guard of its own with the policy. */
typedef struct policy_check {
    guarded_body *body;
    int length; /* of the data keys of the policy */
    uint32_t mode;
    const void *argument;
} policy_check;

static bool under_policy(session *s, const void *argument)
{
    const policy_check *of = argument;
    kmip_agility_policy *policy = NULL;
    if (!read_policy(s, of->length, &policy)) {
        return false;
    }
    kmip_agility_guard *guard = NULL;
    kmip_agility_error *said = NULL;
    if (!agility_settle(s, "the guard", kmip_agility_guard_new(policy, of->mode, &guard, &said), said)) {
        return false;
    }
    keep_other(s, guard, release_guard);
    return guarded(s, guard, of->body, of->argument);
}

bool make_by_recipe(session *s, const kmip_agility_guard *guard, const char *recipe,
                 const char *name, const kmip_agility_created **made)
{
    kmip_agility_created *created = calloc(1, sizeof *created);
    if (created == NULL) {
        abort();
    }
    keep_other(s, created, release_created);
    kmip_agility_error *said = NULL;
    if (session_client(s) == NULL) {
        return false;
    }
    const kmip_status status =
        kmip_agility_create_key(s->client, guard, recipe, name, created, &said, &s->error);
    if (!agility_settle(s, "Create by recipe", status, said)) {
        return false;
    }
    track(s, created->unique_identifier.text);
    if (created->public_key.text != NULL) {
        track(s, created->public_key.text);
    }
    *made = created;
    return true;
}

/* The same, Active. */
static bool make_active(session *s, const kmip_agility_guard *guard, const char *recipe,
                        const char *name, const kmip_agility_created **made)
{
    return make_by_recipe(s, guard, recipe, name, made) && kit_activate(s, (*made)->unique_identifier.text) &&
           ((*made)->public_key.text == NULL || kit_activate(s, (*made)->public_key.text));
}

static bool expect_name(session *s, const kmip_agility_guard *guard, const char *name,
                        const char *key)
{
    if (session_client(s) == NULL) {
        return false;
    }
    kmip_agility_error *said = NULL;
    kmip_agility_step *found = new_step(s);
    const kmip_status status = kmip_agility_key(s->client, guard, name, found, &said, &s->error);
    if (!agility_settle(s, "the key by its name", status, said)) {
        return false;
    }
    const char *leads = found->unique_identifier.text;
    return ensure(s, strcmp(leads, key) == 0, "%s leads to %s, not %s", name, leads, key);
}

/* The new key of a rotation, for the clean-up. */
static void track_new(session *s, const kmip_agility_step *done)
{
    if (done->unique_identifier.text != NULL) {
        track(s, done->unique_identifier.text);
    }
    if (done->public_key.text != NULL) {
        track(s, done->public_key.text);
    }
}

/* Notes each problem of what was made. */
static void note_problems(session *s, const kmip_agility_step *done)
{
    for (const char *one = json_first(json_member(done->json, "problems")); one != NULL;
         one = json_next(one)) {
        note(s, "%s: %s", json_text(s, json_member(one, "kind")),
             json_text(s, json_member(one, "message")));
    }
}

/* What a rotation or a migration made, with nothing left to look at. */
static bool replaced(session *s, const kmip_agility_guard *guard, const char *name,
                     const kmip_agility_step *done)
{
    track_new(s, done);
    note_problems(s, done);
    return ensure(s, done->problems == 0, "the new key was made, with problems: %s",
                  done->json) &&
           expect_name(s, guard, name, done->unique_identifier.text);
}

static bool rotate(session *s, const kmip_agility_guard *guard, const char *step,
                   const char *recipe, const char *name, const kmip_agility_step **rotated)
{
    if (session_client(s) == NULL) {
        return false;
    }
    kmip_agility_error *said = NULL;
    kmip_agility_step *done = new_step(s);
    *rotated = done;
    const kmip_status status =
        kmip_agility_rotate(s->client, guard, recipe, name, NULL, done, &said, &s->error);
    return agility_settle(s, step, status, said);
}

bool expect_length(session *s, const char *id, int length)
{
    const kmip_item *read = NULL;
    int32_t found = 0;
    return kit_attribute(s, id, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, &read) &&
           ensure(s, kmip_item_get_integer(read, &found) && found == length,
                  "the key has %s, not %d", item_line(s, read), length);
}

/* ---- Data ------------------------------------------------------------------------ */

static kmip_data data_of(kmip_bytes bytes)
{
    const kmip_data data = {bytes.data, bytes.len, KMIP_DATA_BYTES, 0};
    return data;
}

/* An item in TTLV, as the package takes Cryptographic Parameters; kept. */
static bool in_ttlv(session *s, const kmip_item *item, kmip_bytes *encoded)
{
    kmip_buffer buffer = KMIP_BUFFER_INIT;
    if (!session_settle(s, "Cryptographic Parameters",
                        kmip_item_encode(item, KMIP_ENCODING_TTLV, NULL, &buffer, &s->error), NULL)) {
        return false;
    }
    *encoded = keep_buffer(s, buffer);
    return true;
}

static bool encrypt_with(session *s, const char *id, kmip_agility_encrypted *encrypted)
{
    const kmip_item *parameters = gcm_random_iv(s);
    kmip_encrypt_request request = KMIP_ENCRYPT_REQUEST_INIT;
    request.unique_identifier.text = id;
    request.cryptographic_parameters = parameters;
    request.data = data_of(text_bytes(PLAINTEXT));
    kmip_encrypt_response answer = KMIP_ENCRYPT_RESPONSE_INIT;
    if (!GO(s, "Encrypt", kmip_encrypt, &request, &answer) ||
        !ensure(s, answer.data.data != NULL, "Encrypt returned no data")) {
        return false;
    }
    encrypted->unique_identifier.text = id;
    encrypted->data = answer.data;
    encrypted->iv_counter_nonce = answer.iv_counter_nonce;
    encrypted->authenticated_encryption_tag = answer.authenticated_encryption_tag;
    return in_ttlv(s, parameters, &encrypted->cryptographic_parameters);
}

static bool expect_decrypts(session *s, const kmip_agility_encrypted *encrypted)
{
    kmip_decrypt_request request = KMIP_DECRYPT_REQUEST_INIT;
    request.unique_identifier = encrypted->unique_identifier;
    request.cryptographic_parameters = gcm_random_iv(s);
    request.data = data_of(encrypted->data);
    request.iv_counter_nonce = encrypted->iv_counter_nonce;
    request.authenticated_encryption_tag = encrypted->authenticated_encryption_tag;
    kmip_decrypt_response answer = KMIP_DECRYPT_RESPONSE_INIT;
    return GO(s, "Decrypt", kmip_decrypt, &request, &answer) &&
           ensure(s, bytes_equal(answer.data, text_bytes(PLAINTEXT)),
                  "Decrypt gave something else than what was encrypted");
}

/* ---- The answers in JSON ----------------------------------------------------- */

/* Where the value (or the name) that starts at `at` ends: at the comma, the
 * colon or the bracket after it. */
static const char *json_end(const char *at)
{
    int depth = 0;
    while (*at != '\0' && (depth > 0 || strchr(",:]}", *at) == NULL)) {
        if (*at == '"') {
            for (at++; *at != '"' && *at != '\0'; at++) {
                if (*at == '\\' && at[1] != '\0') {
                    at++;
                }
            }
            if (*at == '\0') {
                break;
            }
        } else if (*at == '{' || *at == '[') {
            depth++;
        } else if (*at == '}' || *at == ']') {
            depth--;
        }
        at++;
    }
    return at;
}

static const char *json_start(const char *at)
{
    return at + strspn(at, " \t\r\n");
}

const char *json_member(const char *object, const char *name)
{
    const size_t length = strlen(name);
    const char *at = object;
    while (*at == '{' || *at == ',') {
        at = json_start(at + 1);
        const char *value = json_end(at);
        if (*value != ':') {
            break;
        }
        const bool found = *at == '"' && strncmp(at + 1, name, length) == 0 && at[length + 1] == '"';
        value = json_start(value + 1);
        if (found) {
            return value;
        }
        at = json_end(value);
    }
    return "";
}

const char *json_first(const char *array)
{
    const char *at = *array == '[' ? json_start(array + 1) : "";
    return *at == '{' ? at : NULL;
}

const char *json_next(const char *object)
{
    const char *at = json_end(object);
    return *at == ',' ? json_start(at + 1) : NULL;
}

const char *json_text(session *s, const char *value)
{
    const char *end = json_end(value);
    if (*value != '"') {
        return keep_format(s, "%.*s", (int)(end - value), value);
    }
    value++;
    while (end > value && *--end != '"') {
    }
    char *text = keep_format(s, "%.*s", (int)(end - value), value);
    /* A quote and a backslash, which the words of a server may have. */
    char *to = text;
    for (const char *from = text; *from != '\0'; from++) {
        if (*from == '\\' && (from[1] == '"' || from[1] == '\\')) {
            from++;
        }
        *to++ = *from;
    }
    *to = '\0';
    return text;
}

/* ---- Recipes --------------------------------------------------------------------- */

static bool is_id(kmip_id id, const char *expected)
{
    return id.text != NULL && strcmp(id.text, expected) == 0;
}

static bool locate_by_name(session *s, const char *name, kmip_locate_response *found)
{
    kmip_attributes *attributes = keep_attributes(s);
    kmip_attributes_add_name(attributes, name, 0);
    return locate(s, attributes, NULL, NULL, found);
}

static bool key_by_recipe(session *s, kmip_agility_guard *guard, const void *argument)
{
    (void)argument;
    static const uint32_t TAGS[] = {KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                    KMIP_TAG_CRYPTOGRAPHIC_LENGTH};
    const char *name = new_name(s);
    const kmip_agility_created *key = NULL;
    item_array read = {0};
    if (!make_by_recipe(s, guard, "dek", name, &key) ||
        !kit_attributes(s, key->unique_identifier.text, TAGS, 2, &read)) {
        return false;
    }
    const kmip_item *expected[] = {
        keep_item(s, kmip_item_enumeration(KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                           KMIP_CRYPTOGRAPHIC_ALGORITHM_AES)),
        keep_item(s, kmip_item_integer(KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256)),
    };
    for (size_t i = 0; i < 2; i++) {
        if (!ensure(s, items_contain(read, expected[i]), "the key does not have %s",
                    item_line(s, expected[i]))) {
            return false;
        }
    }
    kmip_locate_response found = KMIP_LOCATE_RESPONSE_INIT;
    return locate_by_name(s, name, &found) &&
           ensure(s,
                  found.unique_identifiers.count == 1 &&
                      is_id(found.unique_identifiers.items[0], key->unique_identifier.text),
                  "Locate by its Name does not give the key alone");
}

static bool pair_by_recipe(session *s, kmip_agility_guard *guard, const void *argument)
{
    (void)argument;
    const char *name = new_name(s);
    const kmip_agility_created *made = NULL;
    return make_active(s, guard, "signing", name, &made) &&
           ensure(s, made->public_key.text != NULL, "no public key was given") &&
           expect_name(s, guard, name, made->unique_identifier.text) &&
           expect_name(s, guard, keep_format(s, "%s" KMIP_AGILITY_PUBLIC_SUFFIX, name),
                       made->public_key.text);
}

static bool was_not_in_version(const session *s)
{
    return s->failed && s->failure.kind == OUTCOME_NOT_IN_VERSION;
}

/* Whether the server makes the keys of `policy` that its check says. */
static bool foreseen(session *s, const kmip_agility_guard *guard,
                     const kmip_agility_policy *policy)
{
    if (session_client(s) == NULL) {
        return false;
    }
    kmip_agility_error *said = NULL;
    char *report = NULL;
    const kmip_status status =
        kmip_agility_policy_check(s->client, policy, &report, &said, &s->error);
    if (!agility_settle(s, "Query", status, said)) {
        return false;
    }
    keep_agility_string(s, report);
    const char *recipe = json_first(json_member(report, "recipes"));
    if (!ensure(s, recipe != NULL, "the check says nothing of any recipe: %s", report)) {
        return false;
    }
    for (; recipe != NULL; recipe = json_next(recipe)) {
        const char *name = json_text(s, json_member(recipe, "recipe"));
        const char *can = json_text(s, json_member(recipe, "can"));
        note(s, "%s: %s (%s)", name, can, json_text(s, json_member(recipe, "why")));
        const kmip_agility_created *key = NULL;
        const bool made = make_by_recipe(s, guard, name, new_name(s), &key);
        if (!made && !was_refused(s) && !was_not_in_version(s)) {
            return false;
        }
        forgive(s);
        const bool right = strcmp(can, "yes") == 0 ? made : strcmp(can, "no") != 0 || !made;
        if (!ensure(s, right, "the check says %s of %s, and the server %s it", can, name,
                    made ? "made" : "did not make")) {
            return false;
        }
    }
    return true;
}

static bool whether_it_can(session *s, kmip_agility_guard *guard, const void *argument)
{
    (void)argument;
    kmip_agility_policy *policy = NULL;
    return read_policy(s, 256, &policy) && foreseen(s, guard, policy);
}

/* ---- Rules ------------------------------------------------------------------------ */

static bool refused_before_sent(session *s, kmip_agility_guard *guard, const void *argument)
{
    (void)guard;
    (void)argument;
    const char *name = new_name(s);
    kmip_attributes *attributes = keep_attributes(s);
    kmip_attributes_add_enumeration(attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                    KMIP_CRYPTOGRAPHIC_ALGORITHM_AES);
    kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 128);
    kmip_attributes_add_name(attributes, name, 0);
    kmip_attributes_add_mask(attributes, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK, CIPHER_USAGE);
    kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
    request.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    request.attributes = attributes;
    if (session_client(s) == NULL) {
        return false;
    }
    kmip_create_response made = KMIP_CREATE_RESPONSE_INIT;
    const kmip_status status = kmip_create(s->client, &request, &made, &s->error);
    if (status != KMIP_STATUS_REFUSED) {
        if (session_settle(s, "Create", status, &made)) {
            track(s, made.unique_identifier.text);
            fail_wrong(s, "the AES-128 key was made");
        }
        return false;
    }
    const char *reason = keep_text(s, kmip_error_message(s->error));
    kmip_error_free(s->error);
    s->error = NULL;
    kmip_locate_response found = KMIP_LOCATE_RESPONSE_INIT;
    return ensure(s, strstr(reason, "length") != NULL, "the refusal does not name the rule: %s",
                  reason) &&
           locate_by_name(s, name, &found) &&
           ensure(s, found.unique_identifiers.count == 0, "the server has the refused key");
}

/* The Contact Information of a new AES-256 key. */
static bool contact(session *s, const kmip_item **read)
{
    const char *key = NULL;
    return kit_create_aes(s, 256, CIPHER_USAGE, &key) &&
           kit_attribute(s, key, KMIP_TAG_CONTACT_INFORMATION, read);
}

static bool filled_in(session *s, kmip_agility_guard *guard, const void *argument)
{
    (void)guard;
    (void)argument;
    const kmip_item *read = NULL;
    if (!contact(s, &read)) {
        return false;
    }
    const char *found = item_text(s, read);
    return ensure(s, found != NULL && strcmp(found, CONTACT) == 0, "the key has %s",
                  item_line(s, read));
}

static void on_finding(void *user, const kmip_agility_finding *finding)
{
    if (finding->kind == KMIP_AGILITY_FINDING_FILLED && !finding->enforced) {
        *(bool *)user = true;
    }
}

static bool warned(session *s, kmip_agility_guard *guard, const void *argument)
{
    (void)argument;
    /* Kept: the guard is freed after this returns. */
    bool *reported = keep_new(s, sizeof *reported);
    kmip_agility_error *said = NULL;
    const kmip_item *read = NULL;
    const bool listening = agility_settle(
        s, "the listener", kmip_agility_guard_on_finding(guard, on_finding, reported, &said), said);
    const bool read_it = listening && contact(s, &read);
    kmip_agility_guard_on_finding(guard, NULL, NULL, NULL);
    return read_it && ensure(s, read == NULL, "the key has %s", item_line(s, read)) &&
           ensure(s, *reported, "the rule was not reported");
}

/* ---- What the keys say --------------------------------------------------------- */

static bool mark(session *s, kmip_agility_guard *guard, const void *argument)
{
    (void)argument;
    static const uint32_t TAG = KMIP_TAG_APPLICATION_SPECIFIC_INFORMATION;
    const kmip_agility_created *key = NULL;
    item_array read = {0};
    if (!make_by_recipe(s, guard, "dek", new_name(s), &key) ||
        !kit_attributes(s, key->unique_identifier.text, &TAG, 1, &read)) {
        return false;
    }
    const char *written = NULL;
    for (size_t i = 0; i < read.count && written == NULL; i++) {
        const char *space = child_text(s, read.items[i], KMIP_TAG_APPLICATION_NAMESPACE);
        if (space != NULL && strcmp(space, KMIP_AGILITY_TAG_NAMESPACE) == 0) {
            written = child_text(s, read.items[i], KMIP_TAG_APPLICATION_DATA);
        }
    }
    if (!ensure(s, written != NULL, "the key has no mark") ||
        !ensure(s, strstr(written, "\"recipe\":\"dek\"") != NULL,
                "the mark does not name the recipe: %s", written)) {
        return false;
    }
    kmip_item *information = kmip_item_structure(TAG);
    kmip_item_add(information, kmip_item_text(KMIP_TAG_APPLICATION_NAMESPACE,
                                              KMIP_AGILITY_TAG_NAMESPACE));
    kmip_item_add(information, kmip_item_text(KMIP_TAG_APPLICATION_DATA, written));
    kmip_attributes *attributes = keep_attributes(s);
    kmip_attributes_add_item(attributes, information);
    kmip_locate_response found = KMIP_LOCATE_RESPONSE_INIT;
    if (!locate(s, attributes, NULL, NULL, &found)) {
        return false;
    }
    for (size_t i = 0; i < found.unique_identifiers.count; i++) {
        if (is_id(found.unique_identifiers.items[i], key->unique_identifier.text)) {
            return true;
        }
    }
    return fail_wrong(s, "Locate by the mark does not find the key");
}

/* A key of the inventory, or NULL with the failure recorded. */
static const char *of_inventory(session *s, const char *inventory, const char *id)
{
    for (const char *key = json_first(json_member(inventory, "keys")); key != NULL;
         key = json_next(key)) {
        if (strcmp(json_text(s, json_member(key, "unique_identifier")), id) == 0) {
            return key;
        }
    }
    fail_wrong(s, "%s is not in the inventory", id);
    return NULL;
}

static bool inventory_exports(session *s, const char *inventory, const char *id);

/* `argument`: the identifier of a key made without the policy. */
static bool with_inventory(session *s, kmip_agility_guard *guard, const void *argument)
{
    const kmip_agility_created *made = NULL;
    if (!make_by_recipe(s, guard, "dek", new_name(s), &made) || session_client(s) == NULL) {
        return false;
    }
    kmip_agility_error *said = NULL;
    char *inventory = NULL;
    const kmip_status status =
        kmip_agility_inventory(s->client, guard, NULL, &inventory, &said, &s->error);
    if (!agility_settle(s, "the inventory", status, said)) {
        return false;
    }
    keep_agility_string(s, inventory);
    if (!ensure(s, strcmp(json_text(s, json_member(inventory, "complete")), "true") == 0,
                "the inventory is not complete")) {
        return false;
    }
    const char *key = of_inventory(s, inventory, made->unique_identifier.text);
    const char *old = key != NULL ? of_inventory(s, inventory, argument) : NULL;
    if (old == NULL) {
        return false;
    }
    const char *today = json_member(key, "today");
    const char *under = json_text(s, json_member(key, "made_under"));
    if (!ensure(s,
                strcmp(under, "in force") == 0 &&
                    strcmp(json_text(s, json_member(today, "rules")), "allowed") == 0,
                "the new key: %s, %s", under, json_text(s, today))) {
        return false;
    }
    today = json_member(old, "today");
    under = json_text(s, json_member(old, "made_under"));
    if (!ensure(s,
                strcmp(under, "unmarked") == 0 &&
                    strcmp(json_text(s, json_member(today, "rules")), "refused") == 0 &&
                    strcmp(json_text(s, json_member(today, "rule")), "length") == 0,
                "the AES-128 key: %s, %s", under, json_text(s, today))) {
        return false;
    }
    const char *safe = json_text(s, json_member(key, "quantum_safe"));
    const char *old_safe = json_text(s, json_member(old, "quantum_safe"));
    if (!ensure(s, strcmp(safe, "true") == 0 && strcmp(old_safe, "true") == 0,
                "quantum safe: AES-256 %s, AES-128 %s", safe, old_safe)) {
        return false;
    }
    return inventory_exports(s, inventory, made->unique_identifier.text);
}

/* The inventory as CSV, a row for each key, and as a CBOM that has `id`. */
static bool inventory_exports(session *s, const char *inventory, const char *id)
{
    char *csv = NULL;
    char *cbom = NULL;
    kmip_agility_error *said = NULL;
    kmip_status status = kmip_agility_inventory_export(inventory, KMIP_AGILITY_EXPORT_CSV, &csv, &said);
    if (!agility_settle(s, "the CSV", status, said)) {
        return false;
    }
    keep_agility_string(s, csv);
    status = kmip_agility_inventory_export(inventory, KMIP_AGILITY_EXPORT_CBOM, &cbom, &said);
    if (!agility_settle(s, "the CBOM", status, said)) {
        return false;
    }
    keep_agility_string(s, cbom);
    size_t keys = 0;
    for (const char *key = json_first(json_member(inventory, "keys")); key != NULL;
         key = json_next(key)) {
        keys++;
    }
    size_t rows = 0;
    for (const char *at = strstr(csv, "\r\n"); at != NULL; at = strstr(at + 2, "\r\n")) {
        rows++;
    }
    char row[512];
    snprintf(row, sizeof row, "%s,Symmetric Key,", id);
    char ref[512];
    snprintf(ref, sizeof ref, "\"bom-ref\": \"key:%s\"", id);
    return ensure(s, rows == keys + 1 && strstr(csv, row) != NULL,
                  "the CSV has not a row for each key") &&
           ensure(s, strstr(cbom, "\"specVersion\": \"1.6\"") != NULL && strstr(cbom, ref) != NULL,
                  "the CBOM has not the key");
}

static bool inventory(session *s, const void *argument)
{
    (void)argument;
    const char *old = NULL;
    if (!create_aes(s, 128, NULL, NULL, &old)) {
        return false;
    }
    const policy_check of = {with_inventory, 256, KMIP_AGILITY_MODE_ENFORCE, old};
    return under_policy(s, &of);
}

/* ---- A new version --------------------------------------------------------------- */

typedef struct followed {
    const kmip_agility_store *store;
    const char *file;
} followed;

static bool write_policy(session *s, const char *path, int length)
{
    return write_file(s, path, text_bytes(policy_text(s, length)));
}

static bool refresh(session *s, const kmip_agility_store *store)
{
    kmip_agility_error *said = NULL;
    kmip_agility_changes *changes = NULL;
    if (!agility_settle(s, "the store", kmip_agility_store_refresh(store, &changes, &said),
                        said)) {
        return false;
    }
    bool applied = false;
    for (size_t i = 0; i < kmip_agility_changes_count(changes); i++) {
        applied =
            applied || kmip_agility_changes_at(changes, i)->kind == KMIP_AGILITY_CHANGE_APPLIED;
    }
    kmip_agility_changes_free(changes);
    return ensure(s, applied, "the new version was not applied");
}

static bool follows(session *s, kmip_agility_guard *guard, const void *argument)
{
    const followed *of = argument;
    const kmip_agility_created *first = NULL, *second = NULL;
    return make_by_recipe(s, guard, "dek", new_name(s), &first) &&
           expect_length(s, first->unique_identifier.text, 128) && write_policy(s, of->file, 256) &&
           refresh(s, of->store) && make_by_recipe(s, guard, "dek", new_name(s), &second) &&
           expect_length(s, second->unique_identifier.text, 256);
}

static bool from_folder(session *s, const void *argument)
{
    (void)argument;
    const char *folder = new_folder(s);
    if (folder == NULL) {
        return false;
    }
    const char *file = keep_format(s, "%s/interop.yaml", folder);
    kmip_agility_error *said = NULL;
    kmip_agility_source *source = NULL;
    kmip_agility_store *store = NULL;
    kmip_agility_guard *guard = NULL;
    /* Without every_ms it is read again when the check says. */
    return write_policy(s, file, 128) &&
           agility_settle(s, "the store", kmip_agility_source_folder(folder, &source, &said),
                          said) &&
           new_store(s, source, NULL, &store, &guard) &&
           guarded(s, guard, follows, &(const followed){store, file});
}

/* ---- Rotation, migration, encrypting again ------------------------------------- */

static bool rotated(session *s, kmip_agility_guard *guard, const void *argument)
{
    (void)argument;
    const char *name = new_name(s);
    const kmip_agility_created *old = NULL;
    const kmip_agility_step *done = NULL;
    kmip_agility_encrypted before = KMIP_AGILITY_ENCRYPTED_INIT;
    kmip_agility_encrypted after = KMIP_AGILITY_ENCRYPTED_INIT;
    return make_active(s, guard, "dek", name, &old) &&
           encrypt_with(s, old->unique_identifier.text, &before) &&
           rotate(s, guard, "Re-key by policy", "dek", name, &done) &&
           replaced(s, guard, name, done) && expect_decrypts(s, &before) &&
           encrypt_with(s, done->unique_identifier.text, &after) && expect_decrypts(s, &after);
}

static bool pair_rotated(session *s, kmip_agility_guard *guard, const void *argument)
{
    (void)argument;
    const char *name = new_name(s);
    const kmip_agility_created *old = NULL;
    const kmip_agility_step *done = NULL;
    return make_active(s, guard, "signing", name, &old) &&
           rotate(s, guard, "Re-key Key Pair by policy", "signing", name, &done) &&
           replaced(s, guard, name, done);
}

static bool not_due(session *s, kmip_agility_guard *guard, const void *argument)
{
    (void)argument;
    const char *name = new_name(s);
    const kmip_agility_created *key = NULL;
    if (!make_active(s, guard, "dek", name, &key) || session_client(s) == NULL) {
        return false;
    }
    kmip_agility_error *said = NULL;
    kmip_agility_step *due = new_step(s);
    const kmip_status status =
        kmip_agility_rotate_if_due(s->client, guard, "dek", name, NULL, due, &said, &s->error);
    if (!agility_settle(s, "Re-key if due", status, said)) {
        return false;
    }
    track_new(s, due);
    return ensure(s, due->unique_identifier.text == NULL, "a key just made was rotated");
}

/* ---- A key rotated over the asynchronous pool: in C the program sends each request
 * ---- of the task, as docs/c/agility.md says. */

/* The answer to a request, from the thread of the pool. */
typedef struct pool_answer {
    pthread_mutex_t lock;
    pthread_cond_t changed;
    bool ready;
    kmip_status status;
    kmip_item *payload;
    kmip_error *error;
} pool_answer;

static void on_payload(void *user, kmip_status status, const void *response,
                       const kmip_error *error)
{
    pool_answer *to = user;
    pthread_mutex_lock(&to->lock);
    to->status = status;
    to->payload = status == KMIP_STATUS_OK ? kmip_item_clone(response) : NULL;
    to->error = error != NULL ? kmip_error_clone(error) : NULL;
    to->ready = true;
    pthread_cond_signal(&to->changed);
    pthread_mutex_unlock(&to->lock);
}

/* Gives the pool the request of a step of a rotation. */
static kmip_status give_step(const kmip_async_pool *pool, const kmip_agility_step *step,
                             pool_answer *to, kmip_error **error)
{
    const kmip_id id = step->unique_identifier;
    kmip_item *items = NULL;
    kmip_status status =
        kmip_item_decode(KMIP_ENCODING_TTLV, step->items, step->items_len, NULL, &items, error);
    if (status != KMIP_STATUS_OK) {
        return status;
    }
    const size_t count = kmip_item_count(items);
    kmip_attributes *attributes = kmip_attributes_new();
    const kmip_item **references = allocate((count + 1) * sizeof *references);
    for (size_t i = 0; i < count; i++) {
        references[i] = kmip_item_at(items, i);
    }
#define GIVE(request) \
    kmip_async_send_raw(pool, step->operation, &(request), NULL, on_payload, to, error)
    if (step->operation == KMIP_OPERATION_LOCATE) {
        for (size_t i = 0; i < count; i++) {
            kmip_attributes_add_item(attributes, kmip_item_clone(references[i]));
        }
        kmip_locate_request request = KMIP_LOCATE_REQUEST_INIT;
        request.maximum_items = step->maximum_items != 0 ? &step->maximum_items : NULL;
        request.offset_items = step->offset_items != 0 ? &step->offset_items : NULL;
        request.attributes = attributes;
        status = GIVE(request);
    } else if (step->operation == KMIP_OPERATION_GET_ATTRIBUTES) {
        kmip_get_attributes_request request = KMIP_GET_ATTRIBUTES_REQUEST_INIT;
        request.unique_identifier = id;
        request.attribute_references.items = references;
        request.attribute_references.count = count;
        status = GIVE(request);
    } else if (step->operation == KMIP_OPERATION_ACTIVATE) {
        kmip_activate_request request = KMIP_ACTIVATE_REQUEST_INIT;
        request.unique_identifier = id;
        status = GIVE(request);
    } else if (step->operation == KMIP_OPERATION_RE_KEY) {
        kmip_re_key_request request = KMIP_RE_KEY_REQUEST_INIT;
        request.unique_identifier = id;
        request.offset = step->has_offset ? &step->offset : NULL;
        status = GIVE(request);
    } else if (step->operation == KMIP_OPERATION_ADD_ATTRIBUTE && count == 1) {
        kmip_add_attribute_request request = KMIP_ADD_ATTRIBUTE_REQUEST_INIT;
        request.unique_identifier = id;
        request.new_attribute = references[0];
        status = GIVE(request);
    } else if (step->operation == KMIP_OPERATION_MODIFY_ATTRIBUTE && count == 2) {
        kmip_modify_attribute_request request = KMIP_MODIFY_ATTRIBUTE_REQUEST_INIT;
        request.unique_identifier = id;
        request.new_attribute = references[0];
        request.current_attribute = references[1];
        status = GIVE(request);
    } else if (step->operation == KMIP_OPERATION_DELETE_ATTRIBUTE && count == 1) {
        kmip_delete_attribute_request request = KMIP_DELETE_ATTRIBUTE_REQUEST_INIT;
        request.unique_identifier = id;
        request.current_attribute = references[0];
        status = GIVE(request);
    } else {
        status = KMIP_STATUS_INTERNAL; /* no request of a rotation of a key */
    }
#undef GIVE
    free(references);
    kmip_attributes_free(attributes);
    kmip_item_free(items);
    return status;
}

/* Sends the request of a step, waits, and gives the task its answer. The status
 * and the error (to free) are those of the request. */
static kmip_status exchange_step(const kmip_async_pool *pool, kmip_agility_steps *steps,
                                 const kmip_agility_step *step, kmip_error **error)
{
    pool_answer to = {.lock = PTHREAD_MUTEX_INITIALIZER, .changed = PTHREAD_COND_INITIALIZER};
    /* One with others after it goes in a batch, and a rotation has none. */
    kmip_status status =
        step->next == NULL ? give_step(pool, step, &to, error) : KMIP_STATUS_INTERNAL;
    if (status == KMIP_STATUS_OK) {
        pthread_mutex_lock(&to.lock);
        while (!to.ready) {
            pthread_cond_wait(&to.changed, &to.lock);
        }
        pthread_mutex_unlock(&to.lock);
        status = to.status;
        *error = to.error;
    }
    kmip_buffer answer = KMIP_BUFFER_INIT;
    if (status == KMIP_STATUS_OK) {
        status = kmip_item_encode(to.payload, KMIP_ENCODING_TTLV, NULL, &answer, error);
    }
    kmip_agility_failure failure = kmip_agility_failure_of(*error);
    if (*error == NULL) {
        failure.message = "the request cannot be sent";
        failure.status = status;
    }
    kmip_agility_steps_answer(steps, answer.data, answer.len,
                              status != KMIP_STATUS_OK ? &failure : NULL);
    kmip_buffer_free(&answer);
    kmip_item_free(to.payload);
    pthread_cond_destroy(&to.changed);
    pthread_mutex_destroy(&to.lock);
    return status;
}

static bool rotate_with(session *s, const kmip_async_pool *pool, const kmip_agility_guard *guard,
                        const char *name, kmip_agility_step *done)
{
    kmip_agility_task task = KMIP_AGILITY_TASK_INIT;
    task.kind = KMIP_AGILITY_TASK_ROTATE;
    task.recipe = "dek";
    task.name = name;
    kmip_agility_steps *steps = NULL;
    kmip_agility_error *said = NULL;
    kmip_status status =
        kmip_agility_guard_start(guard, &task, kmip_async_pool_version(pool), &steps, &said);
    if (status == KMIP_STATUS_OK) {
        status = kmip_agility_steps_next(steps, done, &said);
    }
    kmip_status sending = KMIP_STATUS_OK;
    while (status == KMIP_STATUS_OK && done->operation != 0) {
        kmip_error_free(s->error);
        s->error = NULL;
        sending = exchange_step(pool, steps, done, &s->error);
        kmip_agility_step_free(done);
        status = kmip_agility_steps_next(steps, done, &said);
    }
    kmip_agility_steps_free(steps);
    if (status == KMIP_AGILITY_STATUS_SENDING) {
        /* The error is that of the request. */
        kmip_agility_error_free(said);
        said = NULL;
        status = sending;
    }
    if (status == KMIP_STATUS_OK) {
        /* A failure once the server made the key is one of the problems. */
        kmip_error_free(s->error);
        s->error = NULL;
    }
    return agility_settle(s, "Re-key by policy", status, said);
}

static void release_async_pool(void *pool)
{
    kmip_async_pool_free(pool);
}

static bool rotated_over_the_pool(session *s, kmip_agility_guard *guard, const void *argument)
{
    (void)argument;
    const char *name = new_name(s);
    const kmip_agility_created *old = NULL;
    if (!make_active(s, guard, "dek", name, &old)) {
        return false;
    }
    connecting how;
    how_to_connect(&how, s->config.transport, s->config.version, s->way, &s->reach);
    how.options.request_hook = kmip_agility_hook;
    how.options.request_hook_user = guard;
    kmip_async_pool *pool = NULL;
    const kmip_status status = kmip_async_pool_new(&how.options, 2, NULL, &pool, &s->error);
    free(how.archive);
    if (!session_settle(s, "connect", status, NULL)) {
        return false;
    }
    keep_other(s, pool, release_async_pool);
    kmip_agility_step *done = new_step(s);
    return rotate_with(s, pool, guard, name, done) && replaced(s, guard, name, done);
}

static bool migrate(session *s, const kmip_agility_guard *guard, const char *step,
                    const char *name, const kmip_agility_step **migrated)
{
    if (session_client(s) == NULL) {
        return false;
    }
    kmip_agility_error *said = NULL;
    kmip_agility_step *done = new_step(s);
    *migrated = done;
    const kmip_status status =
        kmip_agility_migrate(s->client, guard, "dek", name, done, &said, &s->error);
    return agility_settle(s, step, status, said);
}

static bool migrated(session *s, kmip_agility_guard *guard, const void *argument)
{
    (void)argument;
    const char *name = new_name(s);
    const kmip_agility_created *old = NULL;
    kmip_agility_encrypted before = KMIP_AGILITY_ENCRYPTED_INIT;
    kmip_agility_policy *policy = NULL;
    if (!make_active(s, guard, "dek", name, &old) ||
        !encrypt_with(s, old->unique_identifier.text, &before) || !read_policy(s, 256, &policy)) {
        return false;
    }
    kmip_agility_error *said = NULL;
    const kmip_agility_step *done = NULL, *again = NULL;
    if (!agility_settle(s, "the policy", kmip_agility_guard_set_policy(guard, policy, &said), said) ||
        !migrate(s, guard, "the migration", name, &done) ||
        !ensure(s, done->unique_identifier.text != NULL, "the AES-128 key was not migrated") ||
        !replaced(s, guard, name, done) || !expect_length(s, done->unique_identifier.text, 256) ||
        !expect_decrypts(s, &before) ||
        !migrate(s, guard, "the migration, again", name, &again)) {
        return false;
    }
    track_new(s, again);
    return ensure(s, again->unique_identifier.text == NULL, "it was migrated twice");
}

/* `argument`: the options of the package (KMIP_AGILITY_OPTION_*). */
static bool encrypted_again(session *s, kmip_agility_guard *guard, const void *argument)
{
    const char *name = new_name(s);
    const kmip_agility_created *old = NULL;
    const kmip_agility_step *done = NULL;
    kmip_agility_encrypted before = KMIP_AGILITY_ENCRYPTED_INIT;
    if (!make_active(s, guard, "dek", name, &old) ||
        !encrypt_with(s, old->unique_identifier.text, &before) ||
        !rotate(s, guard, "Re-key by policy", "dek", name, &done)) {
        return false;
    }
    track_new(s, done);
    if (session_client(s) == NULL) {
        return false;
    }
    kmip_agility_error *said = NULL;
    kmip_agility_step *moved = new_step(s);
    const kmip_status status =
        kmip_agility_reencrypt(s->client, guard, "dek", name, &before, gcm_random_iv(s),
                               *(const uint32_t *)argument, moved, &said, &s->error);
    return agility_settle(s, "encrypting again", status, said) &&
           ensure(s, moved->encrypted != NULL, "the data was taken for encrypted already") &&
           ensure(s, strcmp(moved->encrypted->unique_identifier.text, done->unique_identifier.text) == 0,
                  "it is under %s, not %s", moved->encrypted->unique_identifier.text,
                  done->unique_identifier.text) &&
           expect_decrypts(s, moved->encrypted);
}

/* ---- Two signatures --------------------------------------------------------------- */

static bool two_signatures(session *s, kmip_agility_guard *guard, const void *argument)
{
    (void)argument;
    kmip_agility_sign_with keys[2] = {KMIP_AGILITY_SIGN_WITH_INIT, KMIP_AGILITY_SIGN_WITH_INIT};
    keys[0].recipe = "signing";
    keys[1].recipe = "signing-long";
    const kmip_item *parameters =
        kit_padded(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA, KMIP_PADDING_METHOD_PSS,
                   KMIP_HASHING_ALGORITHM_SHA_256);
    for (size_t i = 0; i < 2; i++) {
        const kmip_agility_created *made = NULL;
        keys[i].name = new_name(s);
        if (!in_ttlv(s, parameters, &keys[i].cryptographic_parameters) ||
            !make_active(s, guard, keys[i].recipe, keys[i].name, &made)) {
            return false;
        }
    }
    const kmip_bytes document = text_bytes(PLAINTEXT);
    kmip_agility_error *said = NULL;
    kmip_agility_step *signed_ = new_step(s);
    if (session_client(s) == NULL) {
        return false;
    }
    kmip_status status = kmip_agility_sign_dual(s->client, guard, &keys[0], &keys[1], document,
                                                signed_, &said, &s->error);
    if (!agility_settle(s, "two signatures", status, said)) {
        return false;
    }
    const kmip_agility_signature *const one = signed_->signatures[0];
    const kmip_agility_signature *const other = signed_->signatures[1];
    said = NULL;
    status = kmip_agility_verify_dual(s->client, guard, document, one, other, 0, new_step(s),
                                      &said, &s->error);
    if (!agility_settle(s, "verifying the two", status, said)) {
        return false;
    }

    kmip_agility_signature altered = *one;
    uint8_t *wrong = keep_new(s, one->signature.len);
    memcpy(wrong, one->signature.data, one->signature.len);
    wrong[0] ^= 1;
    altered.signature.data = wrong;
    said = NULL;
    status = kmip_agility_verify_dual(s->client, guard, document, &altered, other, 0, new_step(s),
                                      &said, &s->error);
    if (status != KMIP_AGILITY_STATUS_NOT_VERIFIED) {
        return agility_settle(s, "verifying one altered", status, said) &&
               fail_wrong(s, "an altered signature was taken for valid");
    }
    kmip_agility_error_free(said);
    said = NULL;
    kmip_agility_step *checked = new_step(s);
    status = kmip_agility_verify_dual(s->client, guard, document, &altered, other,
                                      KMIP_AGILITY_OPTION_ONE_IS_ENOUGH, checked, &said,
                                      &s->error);
    return agility_settle(s, "verifying one altered, if one is enough", status, said) &&
           ensure(s,
                  checked->checks[0] != KMIP_AGILITY_CHECK_VALID &&
                      checked->checks[1] == KMIP_AGILITY_CHECK_VALID,
                  "the checks are %u and %u", checked->checks[0], checked->checks[1]);
}

/* The recipe of a pair that a quantum computer does not help to forge. */
static const char POST_QUANTUM[] =
    "  signing-pq:\n"
    "    object_type: Key Pair\n"
    "    attributes: {Cryptographic Algorithm: ML-DSA-65}\n"
    "    private_key_attributes: {Cryptographic Usage Mask: [Sign]}\n"
    "    public_key_attributes: {Cryptographic Usage Mask: [Verify]}\n";

static bool one_post_quantum(session *s, kmip_agility_guard *guard, const void *argument)
{
    (void)argument;
    const char *text = policy_text(s, 256);
    const char *rules = strstr(text, "rules:");
    kmip_agility_policy *policy = NULL;
    kmip_agility_error *said = NULL;
    if (!policy_of(s, keep_format(s, "%.*s%s%s", (int)(rules - text), text, POST_QUANTUM, rules),
                   &policy) ||
        !agility_settle(s, "the policy", kmip_agility_guard_set_policy(guard, policy, &said),
                        said)) {
        return false;
    }
    kmip_agility_sign_with keys[2] = {KMIP_AGILITY_SIGN_WITH_INIT, KMIP_AGILITY_SIGN_WITH_INIT};
    keys[0].recipe = "signing";
    keys[1].recipe = "signing-pq";
    const kmip_item *parameters[] = {
        kit_padded(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA, KMIP_PADDING_METHOD_PSS,
                   KMIP_HASHING_ALGORITHM_SHA_256),
        kit_padded(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_ML_DSA_65, 0, 0),
    };
    for (size_t i = 0; i < 2; i++) {
        const kmip_agility_created *made = NULL;
        keys[i].name = new_name(s);
        if (!in_ttlv(s, parameters[i], &keys[i].cryptographic_parameters) ||
            !make_active(s, guard, keys[i].recipe, keys[i].name, &made)) {
            return false;
        }
    }
    const kmip_bytes document = text_bytes(PLAINTEXT);
    kmip_agility_step *signed_ = new_step(s);
    if (session_client(s) == NULL) {
        return false;
    }
    kmip_status status = kmip_agility_sign_dual(s->client, guard, &keys[0], &keys[1], document,
                                                signed_, &said, &s->error);
    if (!agility_settle(s, "two signatures", status, said) || session_client(s) == NULL) {
        return false;
    }
    status = kmip_agility_verify_dual(s->client, guard, document, signed_->signatures[0],
                                      signed_->signatures[1], 0, new_step(s), &said, &s->error);
    return agility_settle(s, "verifying the two", status, said);
}

static bool hybrid_signatures(session *s, const void *argument)
{
    if (session_version(s) < KMIP_VERSION_3_0) {
        return fail_not_in_version(s, keep_format(s, "ML-DSA-65 does not exist in KMIP %s",
                                                  version_label(session_version(s))));
    }
    return under_policy(s, argument);
}

/* ---- Certificates (docs/certificates.md): they need no policy ----------------------- */

static bool certificate_ends_soon(session *s, const void *argument)
{
    (void)argument;
    kmip_bytes der;
    const char *id = NULL;
    if (!local_ok(s, local_certificate(s, local_rsa(), new_name(s), &der)) ||
        !kit_register(s, certificate_object(s, der), NULL, &id) || session_client(s) == NULL) {
        return false;
    }
    char *list = NULL;
    kmip_agility_error *said = NULL;
    const kmip_status status =
        kmip_agility_certificates(s->client, 60 * 24 * 3600, NULL, &list, &said, &s->error);
    if (!agility_settle(s, "the certificates", status, said)) {
        return false;
    }
    keep_agility_string(s, list);
    if (!ensure(s, strcmp(json_text(s, json_member(list, "complete")), "true") == 0,
                "the list is not complete")) {
        return false;
    }
    const char *one = json_first(json_member(list, "certificates"));
    while (one != NULL &&
           strcmp(json_text(s, json_member(one, "unique_identifier")), id) != 0) {
        one = json_next(one);
    }
    if (!ensure(s, one != NULL, "%s is not in the list", id)) {
        return false;
    }
    const char *expiring = json_text(s, json_member(one, "expiring"));
    const char *not_after = json_text(s, json_member(one, "not_after"));
    return ensure(s, strcmp(expiring, "true") == 0 && strcmp(not_after, "null") != 0,
                  "whether it ends soon: %s, its date: %s, %s", expiring, not_after,
                  json_text(s, json_member(one, "error")));
}

static bool renew(session *s, const char *step, const kmip_agility_renewal *renewal,
                  kmip_agility_step *renewed)
{
    if (session_client(s) == NULL) {
        return false;
    }
    kmip_agility_error *said = NULL;
    const kmip_status status =
        kmip_agility_renew_certificate(s->client, renewal, renewed, &said, &s->error);
    return agility_settle(s, step, status, said);
}

static bool certificate_issued_again(session *s, const void *argument)
{
    (void)argument;
    const char *common_name = new_name(s);
    const char *old = NULL;
    if (!issued(s, common_name, &old)) {
        return false;
    }
    /* Whether the server activates certificates or not does not matter. */
    if (!kit_activate(s, old)) {
        forgive(s);
    }
    kmip_agility_renewal renewal = KMIP_AGILITY_RENEWAL_INIT;
    renewal.certificate.text = old;
    kmip_agility_step *renewed = new_step(s);
    if (!renew(s, "the renewal", &renewal, renewed)) {
        if (!was_refused(s)) {
            return false;
        }
        const outcome refusal = set_aside(s);
        kmip_bytes request;
        if (!local_ok(s, local_certificate_request(s, local_rsa(), common_name, &request))) {
            return false;
        }
        renewal.certificate_request = request;
        if (!renew(s, "the renewal with a certificate request", &renewal, renewed)) {
            forgive(s);
            return fail_again(s, refusal);
        }
        drop_aside(refusal);
        note(s, "the server renews the certificate with its request sent again");
    }
    track_new(s, renewed);
    note_problems(s, renewed);
    /* Issued one after the other, the two can end at the same time. */
    if (!ensure(s, (renewed->problems & ~KMIP_AGILITY_PROBLEM_DATES) == 0,
                "the new certificate was made, with problems: %s", renewed->json)) {
        return false;
    }
    const char *new_one = renewed->unique_identifier.text;
    const char *by =
        json_text(s, json_member(json_member(renewed->json, "replaced"), "replaced_by"));
    return ensure(s, strcmp(new_one, old) != 0 && strcmp(by, new_one) == 0,
                  "%s is replaced by %s, and the new one is %s", old, by, new_one);
}

/* A certificate of the authority the user says. KMIP has no field to choose
 * one: it is asked for as the parent of the new certificate, a Certificate Link
 * (KMIP 2.1, Link). */
static bool certificate_of_the_issuer(session *s, const void *argument)
{
    (void)argument;
    const char *issuer = option("issuer");
    kmip_bytes asked;
    if (!local_ok(s, local_certificate_request(s, local_rsa(), new_name(s), &asked))) {
        return false;
    }
    kmip_attributes *attributes = keep_attributes(s);
    kmip_attributes_add_item(attributes,
                             make_link_attribute(s, KMIP_LINK_TYPE_CERTIFICATE_LINK, issuer));
    kmip_certify_request request = KMIP_CERTIFY_REQUEST_INIT;
    request.certificate_request_type = KMIP_CERTIFICATE_REQUEST_TYPE_PKCS_10;
    request.certificate_request_value = asked;
    request.attributes = attributes;
    kmip_certify_response made = KMIP_CERTIFY_RESPONSE_INIT;
    if (!GO(s, "Certify", kmip_certify, &request, &made)) {
        return false;
    }
    track(s, made.unique_identifier.text);
    /* Read, and nothing else: it is the user's. */
    stored_certificate authority, one;
    return get_certificate(s, issuer, &authority) &&
           get_certificate(s, made.unique_identifier.text, &one) &&
           ensure(s, local_issued_by(one.parsed, authority.parsed),
                  "the certificate is not signed by the authority of --issuer");
}

/* ---- What is in the server, for a program without policies ------------------------------ */

static bool inventory_without_policies(session *s, const void *argument)
{
    (void)argument;
    const char *key = NULL, *certificate = NULL;
    kmip_bytes der;
    if (!kit_create_aes(s, 256, CIPHER_USAGE, &key) ||
        !local_ok(s, local_certificate(s, local_rsa(), new_name(s), &der)) ||
        !kit_register(s, certificate_object(s, der), NULL, &certificate) ||
        session_client(s) == NULL) {
        return false;
    }
    char *keys = NULL, *certificates = NULL, *cbom = NULL;
    kmip_agility_error *said = NULL;
    kmip_status status =
        kmip_agility_inventory_without_policies(s->client, 0, &keys, &said, &s->error);
    if (!agility_settle(s, "the inventory", status, said) || session_client(s) == NULL) {
        return false;
    }
    keep_agility_string(s, keys);
    status =
        kmip_agility_certificates(s->client, 60 * 24 * 3600, NULL, &certificates, &said, &s->error);
    if (!agility_settle(s, "the certificates", status, said)) {
        return false;
    }
    keep_agility_string(s, certificates);
    if (!ensure(s,
                strcmp(json_text(s, json_member(keys, "complete")), "true") == 0 &&
                    strcmp(json_text(s, json_member(certificates, "complete")), "true") == 0,
                "the inventory is not complete")) {
        return false;
    }
    const char *one = of_inventory(s, keys, key);
    if (one == NULL) {
        return false;
    }
    const char *length = json_text(s, json_member(one, "length"));
    const char *safe = json_text(s, json_member(one, "quantum_safe"));
    if (!ensure(s, strcmp(length, "256") == 0 && strcmp(safe, "true") == 0,
                "the key has %s bits, and whether it is quantum safe: %s", length, safe) ||
        !agility_settle(s, "the CBOM",
                        kmip_agility_inventory_cbom(keys, certificates, &cbom, &said), said)) {
        return false;
    }
    keep_agility_string(s, cbom);
    return ensure(
        s,
        strstr(cbom, keep_format(s, "\"bom-ref\": \"key:%s\"", key)) != NULL &&
            strstr(cbom, keep_format(s, "\"bom-ref\": \"certificate:%s\"", certificate)) != NULL,
        "the CBOM has not the key and the certificate");
}

/* ---- The policies of --policy -------------------------------------------------------------- */

/* The guard of the user's policies, which lives for all their checks. */
typedef struct their_policies {
    kmip_agility_store *store; /* of a folder */
    kmip_agility_guard *guard;
    kmip_agility_stored *policies;
} their_policies;

/* A check of theirs. */
typedef struct their_check {
    const their_policies *all;
    guarded_body *body;
    const kmip_agility_policy *policy;
    const char *recipe;
} their_check;

static bool under_theirs(session *s, const void *argument)
{
    const their_check *of = argument;
    return guarded(s, of->all->guard, of->body, of);
}

static bool their_kms(session *s, kmip_agility_guard *guard, const void *argument)
{
    const their_check *of = argument;
    for (size_t i = 0; i < kmip_agility_stored_count(of->all->policies); i++) {
        if (!foreseen(s, guard, kmip_agility_stored_policy(of->all->policies, i))) {
            return false;
        }
    }
    return true;
}

/* The key has the algorithm and the length its recipe says. */
static bool as_the_recipe_says(session *s, kmip_agility_guard *guard, const void *argument)
{
    const their_check *of = argument;
    const kmip_agility_created *made = NULL;
    if (!make_by_recipe(s, guard, of->recipe, new_name(s), &made)) {
        return false;
    }
    kmip_agility_key_request says = KMIP_AGILITY_KEY_REQUEST_INIT;
    kmip_agility_error *said = NULL;
    if (!agility_settle(s, "the recipe",
                        kmip_agility_policy_recipe(of->policy, of->recipe, &says, NULL, &said),
                        said)) {
        return false;
    }
    kmip_item *attributes = NULL;
    if (says.attributes_len > 0) {
        const kmip_status status = kmip_item_decode(KMIP_ENCODING_TTLV, says.attributes,
                                                    says.attributes_len, NULL, &attributes,
                                                    &s->error);
        kmip_agility_key_request_free(&says);
        if (!session_settle(s, "the recipe", status, NULL)) {
            return false;
        }
        keep_item(s, attributes);
    }
    for (size_t i = 0; i < kmip_item_count(attributes); i++) {
        const kmip_item *wanted = kmip_item_at(attributes, i), *has = NULL;
        const uint32_t tag = kmip_item_tag(wanted);
        if (tag != KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM && tag != KMIP_TAG_CRYPTOGRAPHIC_LENGTH) {
            continue;
        }
        if (!kit_attribute(s, made->unique_identifier.text, tag, &has) ||
            !ensure(s, item_equal(has, wanted), "the key has %s, and the recipe says %s",
                    item_line(s, has), item_line(s, wanted))) {
            return false;
        }
    }
    return true;
}

static bool rotated_as_theirs(session *s, kmip_agility_guard *guard, const void *argument)
{
    const their_check *of = argument;
    const char *name = new_name(s);
    const kmip_agility_created *made = NULL;
    const kmip_agility_step *done = NULL;
    if (!make_by_recipe(s, guard, of->recipe, name, &made)) {
        return false;
    }
    /* The recipe may activate it. */
    if (!kit_activate(s, made->unique_identifier.text)) {
        forgive(s);
    }
    if (made->public_key.text != NULL && !kit_activate(s, made->public_key.text)) {
        forgive(s);
    }
    return rotate(s, guard, "Re-key by policy", of->recipe, name, &done) &&
           replaced(s, guard, name, done);
}

static kmip_status read_theirs(const char *path, their_policies *all, kmip_agility_error **said)
{
    struct stat what;
    kmip_status status;
    if (stat(path, &what) == 0 && S_ISDIR(what.st_mode)) {
        /* Without every_ms it is read once. */
        kmip_agility_source *source = NULL;
        status = kmip_agility_source_folder(path, &source, said);
        if (status == KMIP_STATUS_OK) {
            status = kmip_agility_store_new(source, NULL, &all->store, said);
        }
        if (status == KMIP_STATUS_OK) {
            status = kmip_agility_store_guard(all->store, KMIP_AGILITY_MODE_ENFORCE, &all->guard,
                                              said);
        }
    } else {
        kmip_agility_policy *policy = NULL;
        status = kmip_agility_policy_from_file(path, &policy, said);
        if (status == KMIP_STATUS_OK) {
            status = kmip_agility_guard_new(policy, KMIP_AGILITY_MODE_ENFORCE, &all->guard, said);
        }
        kmip_agility_policy_free(policy);
    }
    return status == KMIP_STATUS_OK
               ? kmip_agility_guard_policies(all->guard, &all->policies, said)
               : status;
}

static bool cannot_be_read(session *s, const void *why)
{
    return fail_wrong(s, "the policies of --policy: %s", (const char *)why);
}

/* The rows of a recipe: a key, or a pair. Whether it is of that kind. */
static bool their_recipe(session *s, const their_policies *all, const kmip_agility_policy *policy,
                         const char *recipe, bool pairs)
{
    kmip_agility_key_request says = KMIP_AGILITY_KEY_REQUEST_INIT;
    const bool read =
        kmip_agility_policy_recipe(policy, recipe, &says, NULL, NULL) == KMIP_STATUS_OK;
    const bool of_kind = read && (says.kind == KMIP_AGILITY_KEY_PAIR) == pairs;
    kmip_agility_key_request_free(&says);
    if (!of_kind) {
        return false;
    }
    const their_check made = {all, as_the_recipe_says, policy, recipe};
    const their_check renewed = {all, rotated_as_theirs, policy, recipe};
    char *variant = format_text("the recipe %s of --policy", recipe);
    /* [agility-policies/of-the-option/recipe]
     * Each recipe of --policy makes its key, as it says.
     * No message here: it is what those policies say. */
    check(s, AREA_POLICIES, OF_THEIR_RECIPES[pairs ? PAIR_BY_RECIPE : BY_RECIPE].row, variant,
          "Create or Create Key Pair (as the recipe says); Get Attributes", under_theirs, &made);
    /* [agility-rotate/of-the-option]
     * A key of each recipe of --policy is rotated, and its name is that of the new one.
     * No message here: it is what those policies say. */
    check(s, AREA_ROTATE, OF_THEIR_RECIPES[pairs ? PAIR_ROTATED : ROTATED].row, variant,
          "Create or Create Key Pair (as the recipe says); Activate; Re-key or Re-key Key Pair; "
          "the key by its name",
          under_theirs, &renewed);
    free(variant);
    return true;
}

static void with_theirs(session *s, const their_policies *all)
{
    const their_check kms = {all, their_kms, NULL, NULL};
    /* [agility-policies/of-the-option/can-make]
     * With the policies of --policy, what the library says that the server can make is what the
     * server does.
     * No message here: it is what those policies say. */
    check(s, AREA_POLICIES, OF_THEIR_RECIPES[WHETHER_IT_CAN].row,
          "of --policy: what the check says, and what the server does",
          "Query; Create and Create Key Pair (as each recipe says)", under_theirs, &kms);
    for (int pairs = 0; pairs < 2; pairs++) {
        bool any = false;
        for (size_t i = 0; i < kmip_agility_stored_count(all->policies); i++) {
            const kmip_agility_policy *policy = kmip_agility_stored_policy(all->policies, i);
            for (size_t j = 0; j < kmip_agility_policy_recipe_count(policy); j++) {
                any = their_recipe(s, all, policy, kmip_agility_policy_recipe_name(policy, j),
                                   pairs == 1) ||
                      any;
            }
        }
        if (!any) {
            const char *why = pairs == 1 ? "no recipe of --policy makes a key pair"
                                         : "no recipe of --policy makes a key";
            not_run(s, AREA_POLICIES,
                    OF_THEIR_RECIPES[pairs == 1 ? PAIR_BY_RECIPE : BY_RECIPE].row, "of --policy",
                    "nothing", why);
            not_run(s, AREA_ROTATE, OF_THEIR_RECIPES[pairs == 1 ? PAIR_ROTATED : ROTATED].row,
                    "of --policy", "nothing", why);
        }
    }
}

/* Keys as the recipes of the user say, under the user's rules. */
static void theirs(session *s, const char *path)
{
    their_policies all = {NULL, NULL, NULL};
    kmip_agility_error *said = NULL;
    if (read_theirs(path, &all, &said) == KMIP_STATUS_OK) {
        with_theirs(s, &all);
    } else {
        check(s, AREA_POLICIES, OF_THEIR_RECIPES[WHETHER_IT_CAN].row, "of --policy", "nothing",
              cannot_be_read, kmip_agility_error_message(said));
        for (size_t i = 0; i < THEIR_ROWS; i++) {
            if (i != WHETHER_IT_CAN) {
                not_run(s, OF_THEIR_RECIPES[i].area, OF_THEIR_RECIPES[i].row, "of --policy",
                        "nothing", "the policies of --policy cannot be read");
            }
        }
    }
    kmip_agility_error_free(said);
    kmip_agility_stored_free(all.policies);
    kmip_agility_guard_free(all.guard);
    kmip_agility_store_free(all.store);
}

/* A check under the policy that asks for keys of 256 bits. */
static void check_policy(session *s, area a, const char *row, const char *variant,
                         const char *sent, guarded_body *body, const void *argument)
{
    const policy_check of = {body, 256, KMIP_AGILITY_MODE_ENFORCE, argument};
    ours(s, a, row, variant, sent, under_policy, &of);
}

void checks_policies(session *s)
{
    static const policy_check WARNED = {warned, 256, KMIP_AGILITY_MODE_WARN, NULL};
    static const policy_check MIGRATED = {migrated, 128, KMIP_AGILITY_MODE_ENFORCE, NULL};
    static const uint32_t INSIDE = 0;
    static const uint32_t THROUGH = KMIP_AGILITY_OPTION_THROUGH_THE_CLIENT;
    static const policy_check HYBRID = {one_post_quantum, 256, KMIP_AGILITY_MODE_ENFORCE, NULL};

    if (option("policy") != NULL) {
        theirs(s, option("policy"));
    }

    /* [agility-policies/a-key-by-recipe]
     * The program asks for the recipe and says no algorithm: the server has a key of the algorithm
     * and the length that the policy says, with the name of the program.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Create"/>
     *   <RequestPayload>
     *     <ObjectType type="Enumeration" value="SymmetricKey"/>
     *     <Attributes>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <CryptographicLength type="Integer" value="256"/>
     *       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
     *       <Name>
     *         <NameValue type="TextString" value="$NAME_0"/>
     *         <NameType type="Enumeration" value="UninterpretedTextString"/>
     *       </Name>
     *       <ApplicationSpecificInformation>
     *         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
     *         <ApplicationData type="TextString"
     *             value="{&quot;policies&quot;:[{&quot;name&quot;:&quot;int... (168 characters)"/>
     *       </ApplicationSpecificInformation>
     *       <ContactInformation type="TextString" value="kmipkit-interop@example.com"/>
     *     </Attributes>
     *   </RequestPayload> */
    check_policy(s, AREA_POLICIES, "Policy: a key by recipe", "AES-256, named by the program",
                 "Create (as the recipe says); Get Attributes (Cryptographic Algorithm, "
                 "Cryptographic Length); Locate (Name)",
                 key_by_recipe, NULL);
    /* [agility-policies/a-key-pair-by-recipe]
     * Both keys of the pair are as the recipe says, and each is found by its name.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="CreateKeyPair"/>
     *   <RequestPayload>
     *     <CommonAttributes>
     *       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
     *       <CryptographicLength type="Integer" value="2048"/>
     *       <ApplicationSpecificInformation>
     *         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
     *         <ApplicationData type="TextString"
     *             value="{&quot;policies&quot;:[{&quot;name&quot;:&quot;int... (172 characters)"/>
     *       </ApplicationSpecificInformation>
     *     </CommonAttributes>
     *     <PrivateKeyAttributes>
     *       <CryptographicUsageMask type="Integer" value="Sign"/>
     *       <Name>
     *         <NameValue type="TextString" value="$NAME_0"/>
     *         <NameType type="Enumeration" value="UninterpretedTextString"/>
     *       </Name>
     *     </PrivateKeyAttributes>
     *     <PublicKeyAttributes>
     *       <CryptographicUsageMask type="Integer" value="Verify"/>
     *       <Name>
     *         <NameValue type="TextString" value="$NAME_0-public"/>
     *         <NameType type="Enumeration" value="UninterpretedTextString"/>
     *       </Name>
     *     </PublicKeyAttributes>
     *   </RequestPayload> */
    check_policy(s, AREA_POLICIES, "Policy: a key pair by recipe", "RSA-2048, each key with its Name",
                 "Create Key Pair (as the recipe says); Activate both; the key by its name, of "
                 "each",
                 pair_by_recipe, NULL);
    /* [agility-policies/whether-the-server-can-make-its-keys]
     * What the library says that the server can make, before anything is made, is what the server
     * does.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Query"/>
     *   <RequestPayload>
     *     <QueryFunction type="Enumeration" value="QueryOperations"/>
     *     <QueryFunction type="Enumeration" value="QueryObjects"/>
     *     <QueryFunction type="Enumeration" value="QueryServerInformation"/>
     *   </RequestPayload> */
    check_policy(s, AREA_POLICIES, "Policy: whether the server can make its keys",
                 "what the check says, and what the server does",
                 "Query; Create and Create Key Pair (as each recipe says)", whether_it_can, NULL);
    /* [agility-policies/what-a-rule-refuses-is-not-sent]
     * The library refuses a key shorter than the policy says, with the reason, and the server never
     * has it.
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
    check_policy(s, AREA_POLICIES, "Policy: what a rule refuses is not sent",
                 "an AES-128 key, where the policy asks for 256 bits",
                 "Create (AES-128, refused before it is sent); Locate (Name)",
                 refused_before_sent, NULL);
    /* [agility-policies/a-field-a-rule-fills]
     * The rule adds an attribute that the program did not write, and the key has it.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Create"/>
     *   <RequestPayload>
     *     <ObjectType type="Enumeration" value="SymmetricKey"/>
     *     <Attributes>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <CryptographicLength type="Integer" value="256"/>
     *       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
     *       <Name>
     *         <NameValue type="TextString" value="$NAME_0"/>
     *         <NameType type="Enumeration" value="UninterpretedTextString"/>
     *       </Name>
     *       <ContactInformation type="TextString" value="kmipkit-interop@example.com"/>
     *       <ApplicationSpecificInformation>
     *         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
     *         <ApplicationData type="TextString"
     *             value="{&quot;policies&quot;:[{&quot;name&quot;:&quot;int... (133 characters)"/>
     *       </ApplicationSpecificInformation>
     *     </Attributes>
     *   </RequestPayload> */
    check_policy(s, AREA_POLICIES, "Policy: a field a rule fills in", "Contact Information",
                 "Create (AES-256, the rule adds the attribute); Get Attributes (Contact "
                 "Information)",
                 filled_in, NULL);
    /* [agility-policies/warn-mode-sends-and-reports]
     * In warn mode the request goes as the program wrote it, and the program is told what the rule
     * would have added.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Create"/>
     *   <RequestPayload>
     *     <ObjectType type="Enumeration" value="SymmetricKey"/>
     *     <Attributes>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <CryptographicLength type="Integer" value="256"/>
     *       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
     *       <Name>
     *         <NameValue type="TextString" value="$NAME_0"/>
     *         <NameType type="Enumeration" value="UninterpretedTextString"/>
     *       </Name>
     *     </Attributes>
     *   </RequestPayload> */
    ours(s, AREA_POLICIES, "Policy: warn mode sends and reports", "a field it would fill in",
          "Create (AES-256, sent as it is); Get Attributes (Contact Information)", under_policy,
          &WARNED);
    /* [agility-policies/the-mark-of-the-policies-in-a-key]
     * A key made by a recipe says which one, and is found by it.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Create"/>
     *   <RequestPayload>
     *     <ObjectType type="Enumeration" value="SymmetricKey"/>
     *     <Attributes>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <CryptographicLength type="Integer" value="256"/>
     *       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
     *       <Name>
     *         <NameValue type="TextString" value="$NAME_0"/>
     *         <NameType type="Enumeration" value="UninterpretedTextString"/>
     *       </Name>
     *       <ApplicationSpecificInformation>
     *         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
     *         <ApplicationData type="TextString"
     *             value="{&quot;policies&quot;:[{&quot;name&quot;:&quot;int... (168 characters)"/>
     *       </ApplicationSpecificInformation>
     *       <ContactInformation type="TextString" value="kmipkit-interop@example.com"/>
     *     </Attributes>
     *   </RequestPayload> */
    check_policy(s, AREA_POLICIES, "Policy: the mark of the policies in a key",
                 "Application Specific Information",
                 "Create (as the recipe says, marked); Get Attributes (Application Specific "
                 "Information); Locate (by it)",
                 mark, NULL);
    /* [agility-inventory/the-inventory]
     * The inventory has every key, and says which was made under the policy in force, which the
     * policy would refuse today and which resist a quantum computer. Both forms, CSV and CBOM, have
     * them.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Locate"/>
     *   <RequestPayload>
     *     <MaximumItems type="Integer" value="500"/>
     *     <Attributes>
     *       <ObjectType type="Enumeration" value="SymmetricKey"/>
     *     </Attributes>
     *   </RequestPayload> */
    ours(s, AREA_INVENTORY, "Policy: the inventory",
          "a key made under the policy, and one the policy would refuse today; whether each "
          "resists a quantum computer; the inventory as CSV and as a CBOM",
          "Create (as the recipe says); Create (AES-128, without the policy); Locate and Get "
          "Attributes of every key",
          inventory, NULL);
    /* [agility-store/a-new-version-while-the-program-runs]
     * When the file of the policy changes, the next key is made as the new version says, without
     * starting the program again.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Create"/>
     *   <RequestPayload>
     *     <ObjectType type="Enumeration" value="SymmetricKey"/>
     *     <Attributes>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <CryptographicLength type="Integer" value="256"/>
     *       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
     *       <Name>
     *         <NameValue type="TextString" value="$NAME_0"/>
     *         <NameType type="Enumeration" value="UninterpretedTextString"/>
     *       </Name>
     *       <ApplicationSpecificInformation>
     *         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
     *         <ApplicationData type="TextString"
     *             value="{&quot;policies&quot;:[{&quot;name&quot;:&quot;int... (168 characters)"/>
     *       </ApplicationSpecificInformation>
     *       <ContactInformation type="TextString" value="kmipkit-interop@example.com"/>
     *     </Attributes>
     *   </RequestPayload> */
    ours(s, AREA_STORE, "Policy: a new version while the program runs", "from a folder",
          "Create (as the recipe says: AES-128); the policy changes; Create (as the recipe "
          "says: AES-256); Get Attributes (Cryptographic Length)",
          from_folder, NULL);
    /* [agility-rotate/a-key-rotated-by-its-name]
     * The program goes on with the same name: it is now that of the new key. What the old one
     * encrypted can still be decrypted.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="ReKey"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *   </RequestPayload> */
    check_policy(s, AREA_ROTATE, "Policy: a key rotated by its name",
                 "AES-256, with what the old key encrypted",
                 "Create (as the recipe says); Activate; Encrypt; Re-key; the key by its name; "
                 "Decrypt with the old key; Encrypt and Decrypt with the new one",
                 rotated, NULL);
    /* [agility-rotate/a-key-pair-rotated-by-its-name]
     * The name is now that of the new pair.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="ReKeyKeyPair"/>
     *   <RequestPayload>
     *     <PrivateKeyUniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *   </RequestPayload> */
    check_policy(s, AREA_ROTATE, "Policy: a key pair rotated by its name", "RSA-2048",
                 "Create Key Pair (as the recipe says); Activate both; Re-key Key Pair; the key "
                 "by its name",
                 pair_rotated, NULL);
    /* [agility-rotate/a-key-that-is-not-due-is-not-rotated]
     * A key that was just made is not rotated when the policy says every 90 days.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="GetAttributes"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <AttributeReference type="Enumeration" value="Name"/>
     *     <AttributeReference type="Enumeration" value="State"/>
     *     <AttributeReference type="Enumeration" value="ObjectType"/>
     *     <AttributeReference type="Enumeration" value="CryptographicAlgorithm"/>
     *     <AttributeReference type="Enumeration" value="CryptographicLength"/>
     *     <AttributeReference type="Enumeration" value="CryptographicUsageMask"/>
     *     <AttributeReference type="Enumeration" value="Sensitive"/>
     *     <AttributeReference type="Enumeration" value="Extractable"/>
     *     <AttributeReference type="Enumeration" value="InitialDate"/>
     *     <AttributeReference type="Enumeration" value="ActivationDate"/>
     *     <AttributeReference type="Enumeration" value="ProtectStopDate"/>
     *     <AttributeReference type="Enumeration" value="DeactivationDate"/>
     *     <AttributeReference type="Enumeration" value="Link"/>
     *     <AttributeReference type="Enumeration" value="ApplicationSpecificInformation"/>
     *     <AttributeReference>
     *       <VendorIdentification type="TextString" value="kmipkit"/>
     *       <AttributeName type="TextString" value="agility-policy"/>
     *     </AttributeReference>
     *     <AttributeReference type="Enumeration" value="Description"/>
     *   </RequestPayload> */
    check_policy(s, AREA_ROTATE, "Policy: a key that is not due is not rotated",
                 "just made, with rotate_every 90 days",
                 "Create (as the recipe says); Activate; Get Attributes (its dates)", not_due,
                 NULL);
    /* [agility-rotate/a-key-rotated-over-the-asynchronous-pool]
     * The same rotation, with a client of the asynchronous pool: the name is now that of the new
     * key.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="ReKey"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *   </RequestPayload> */
    check_policy(s, AREA_ROTATE, "Policy: a key rotated over the asynchronous pool", "AES-256",
                 "Create (as the recipe says); Activate; Re-key, by a client of the asynchronous "
                 "pool; the key by its name",
                 rotated_over_the_pool, NULL);
    /* [agility-migrate/a-key-migrated-to-what-the-recipe-says]
     * When the recipe asks for another length, a new key takes the name and the links, the old one
     * still decrypts, and doing it again does nothing.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Create"/>
     *   <RequestPayload>
     *     <ObjectType type="Enumeration" value="SymmetricKey"/>
     *     <Attributes>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <CryptographicLength type="Integer" value="256"/>
     *       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
     *       <Name>
     *         <NameValue type="TextString" value="$NAME_0-migrating"/>
     *         <NameType type="Enumeration" value="UninterpretedTextString"/>
     *       </Name>
     *       <ApplicationSpecificInformation>
     *         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
     *         <ApplicationData type="TextString"
     *             value="{&quot;policies&quot;:[{&quot;name&quot;:&quot;int... (168 characters)"/>
     *       </ApplicationSpecificInformation>
     *       <ContactInformation type="TextString" value="kmipkit-interop@example.com"/>
     *     </Attributes>
     *   </RequestPayload> */
    ours(s, AREA_MIGRATE, "Policy: a key migrated to what the recipe says now",
          "AES-128 to AES-256, with what the old key encrypted",
          "Create (as the recipe says: AES-128); Activate; Encrypt; the policy changes; Create "
          "(AES-256); the links, the Name and Activate; the key by its name; Decrypt with the "
          "old key",
          under_policy, &MIGRATED);
    static const char AGAIN[] =
        "Create (as the recipe says); Activate; Encrypt; Re-key; Decrypt with the old key and "
        "Encrypt with the new one; Decrypt";
    /* [agility-migrate/data-encrypted-again]
     * What the old key encrypted is encrypted with the new one, in one message that does not give
     * the plaintext or through the program, and is decrypted with it.
     * It makes 2 checks: Policy: data encrypted again inside the server: in one batch, without
     * giving the plaintext | Policy: data encrypted again through the program: the plaintext comes
     * and goes back.
     * It sends, in KMIP 2.1, for Policy: data encrypted again inside the server: in one batch,
     * without giving the plaintext (in the others change Data, Ephemeral):
     *   <Operation type="Enumeration" value="Decrypt"/>
     *   <Ephemeral type="Boolean" value="true"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <CryptographicParameters>
     *       <BlockCipherMode type="Enumeration" value="GCM"/>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <RandomIV type="Boolean" value="true"/>
     *       <TagLength type="Integer" value="16"/>
     *     </CryptographicParameters>
     *     <Data type="ByteString" value="(32 bytes)"/>
     *     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
     *     <AuthenticatedEncryptionTag type="ByteString" value="(16 bytes)"/>
     *   </RequestPayload> */
    check_policy(s, AREA_MIGRATE, "Policy: data encrypted again inside the server",
                 "in one batch, without giving the plaintext", AGAIN, encrypted_again, &INSIDE);
    /* [agility-migrate/data-encrypted-again]
     * What the old key encrypted is encrypted with the new one, in one message that does not give
     * the plaintext or through the program, and is decrypted with it.
     * It makes 2 checks: Policy: data encrypted again inside the server: in one batch, without
     * giving the plaintext | Policy: data encrypted again through the program: the plaintext comes
     * and goes back.
     * It sends, in KMIP 2.1, for Policy: data encrypted again inside the server: in one batch,
     * without giving the plaintext (in the others change Data, Ephemeral):
     *   <Operation type="Enumeration" value="Decrypt"/>
     *   <Ephemeral type="Boolean" value="true"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <CryptographicParameters>
     *       <BlockCipherMode type="Enumeration" value="GCM"/>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <RandomIV type="Boolean" value="true"/>
     *       <TagLength type="Integer" value="16"/>
     *     </CryptographicParameters>
     *     <Data type="ByteString" value="(32 bytes)"/>
     *     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
     *     <AuthenticatedEncryptionTag type="ByteString" value="(16 bytes)"/>
     *   </RequestPayload> */
    check_policy(s, AREA_MIGRATE, "Policy: data encrypted again through the program",
                 "the plaintext comes and goes back", AGAIN, encrypted_again, &THROUGH);
    /* [agility-migrate/two-signatures-of-a-document]
     * The document has two signatures, of two keys. If one is altered, the two are not taken for
     * valid, and one is enough only if the policy says so.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Sign"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <CryptographicParameters>
     *       <PaddingMethod type="Enumeration" value="PSS"/>
     *       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
     *       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
     *       <SaltLength type="Integer" value="32"/>
     *       <MaskGenerator type="Enumeration" value="MGF1"/>
     *       <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
     *     </CryptographicParameters>
     *     <Data type="ByteString" value="(22 bytes)"/>
     *   </RequestPayload> */
    check_policy(s, AREA_MIGRATE, "Policy: two signatures of a document",
                 "RSA-2048 and RSA-3072, PSS with SHA-256",
                 "Create Key Pair (as two recipes say); Activate; Sign with both; Signature "
                 "Verify of both; the same with one altered",
                 two_signatures, NULL);
    /* [agility-migrate/two-signatures-one-of-them-post-quantum]
     * The document has a signature of today and a post-quantum one, and the server verifies both.
     * It sends, in KMIP 3.0:
     *   <Operation type="Enumeration" value="Sign"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
     *     <CryptographicParameters>
     *       <CryptographicAlgorithm type="Enumeration" value="ML_DSA_65"/>
     *     </CryptographicParameters>
     *     <Data type="ByteString" value="(22 bytes)"/>
     *   </RequestPayload> */
    ours(s, AREA_MIGRATE, "Policy: two signatures, one of them post-quantum",
         "RSA-2048 (PSS with SHA-256) and ML-DSA-65",
         "Create Key Pair (as two recipes say); Activate; Sign with both; Signature Verify of both",
         hybrid_signatures, &HYBRID);
    /* [agility-certificates/the-one-that-ends-soon]
     * Of the certificates of the server, the list says that the one of 30 days ends within 60, and
     * when.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Locate"/>
     *   <RequestPayload>
     *     <MaximumItems type="Integer" value="500"/>
     *     <Attributes>
     *       <ObjectType type="Enumeration" value="Certificate"/>
     *     </Attributes>
     *   </RequestPayload> */
    check(s, AREA_CERTIFICATES, "Certificates: the one that ends soon",
          "of 30 days, asked for those that end within 60",
          "Register (a self-signed certificate made here); Locate, and Get Attributes and Get of "
          "every certificate",
          certificate_ends_soon, NULL);
    /* [agility-certificates/one-issued-again]
     * The library asks for the certificate again: there is another one, and the two are linked.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="ReCertify"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *   </RequestPayload> */
    check(s, AREA_CERTIFICATES, "Certificates: one issued again", "a certificate the server issued",
          "Certify; Activate; Get and Get Attributes; Re-certify, with a PKCS#10 request if the "
          "server refuses without one; Get and Get Attributes of both; their links",
          certificate_issued_again, NULL);
    static const char *const listing[] = {"Create",         "Register", "Locate",
                                          "Get Attributes", "Get",      NULL};
    /* [agility-inventory/without-policies-with-the-certificates]
     * Without any policy, the inventory has a key and a certificate, and both are in one CBOM.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Locate"/>
     *   <RequestPayload>
     *     <MaximumItems type="Integer" value="500"/>
     *     <Attributes>
     *       <ObjectType type="Enumeration" value="SymmetricKey"/>
     *     </Attributes>
     *   </RequestPayload> */
    check_if(s, AREA_INVENTORY, "Inventory: without policies, with the certificates",
             "a key and a certificate, in one CBOM",
             "Create (AES-256); Register (a self-signed certificate made here); Locate, Get "
             "Attributes and Get of every key and certificate",
             listing, inventory_without_policies, NULL);
    static const char *const issuing[] = {"--issuer", "Certify", "Get", NULL};
    /* [agility-certificates/one-of-the-authority-of-issuer]
     * The authority of the server that --issuer names signs a certificate request made here.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Certify"/>
     *   <RequestPayload>
     *     <CertificateRequestType type="Enumeration" value="PKCS_10"/>
     *     <CertificateRequestValue type="ByteString" value="(bytes)"/>
     *     <Attributes>
     *       <Link>
     *         <LinkType type="Enumeration" value="CertificateLink"/>
     *         <LinkedObjectIdentifier type="TextString" value="authority"/>
     *       </Link>
     *     </Attributes>
     *   </RequestPayload> */
    check_if(s, AREA_CERTIFICATES, "Certificates: one of the authority of --issuer",
             "of a PKCS#10 request made here",
             "Get (the certificate of --issuer); Certify, with a Certificate Link to it; Get (the "
             "new certificate)",
             issuing, certificate_of_the_issuer, NULL);
}
