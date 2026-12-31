/*
 * The C ABI of kmipkit-agility used from C, with the core's library in the
 * same program: policies, signatures, the guard as a client's request hook,
 * findings, keys by recipe. tests/c.rs runs it against the fake server,
 * with the sanitizers, and then looks at what the server received.
 *
 * The environment: KMIP_TEST_PORT, KMIP_TEST_CA, KMIP_TEST_CERT,
 * KMIP_TEST_KEY, and KMIP_TEST_SIGNING_KEY and KMIP_TEST_TRUSTED_KEY (PEM
 * files of a key pair for policies).
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* The malloc of the header's inline functions, which can be made to fail. */
static int out_of_memory = 0;
/* How many more it gives before it fails; below 0: all. */
static int mallocs = -1;
static void *test_malloc(size_t size)
{
    if (mallocs > 0) {
        mallocs--;
    }
    return out_of_memory || mallocs == 0 ? NULL : malloc(size);
}
#define malloc(size) test_malloc(size)

#include "kmipkit_agility.h"

static int failures = 0;

#define CHECK(condition)                                                      \
    do {                                                                      \
        if (!(condition)) {                                                   \
            fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__,  \
                    #condition);                                              \
            failures++;                                                       \
        }                                                                     \
    } while (0)

static const char *POLICY =
    "format: 1\n"
    "name: payments\n"
    "serial: 7\n"
    "recipes:\n"
    "  payments-dek:\n"
    "    object_type: Symmetric Key\n"
    "    attributes:\n"
    "      Cryptographic Algorithm: AES\n"
    "      Cryptographic Length: 256\n"
    "    rotate_every: 90 days\n"
    "  payments-signing:\n"
    "    object_type: Key Pair\n"
    "    attributes:\n"
    "      Cryptographic Algorithm: RSA\n"
    "      Cryptographic Length: 3072\n"
    "    private_key_attributes:\n"
    "      Cryptographic Usage Mask: Sign\n"
    "    public_key_attributes:\n"
    "      Cryptographic Usage Mask: Verify\n"
    "rules:\n"
    "  - rule: no-short-aes\n"
    "    field: Cryptographic Length\n"
    "    deny: [128]\n";

/* The whole file at the path in the variable `name`, for the caller to free. */
static char *read_file(const char *name, size_t *len)
{
    const char *path = getenv(name);
    FILE *file = path != NULL ? fopen(path, "rb") : NULL;
    if (file == NULL) {
        return NULL;
    }
    char *data = malloc(65536);
    *len = data != NULL ? fread(data, 1, 65535, file) : 0;
    fclose(file);
    if (data != NULL) {
        data[*len] = 0;
    }
    return data;
}

static int findings[6];
static uint32_t last_operation;
static int last_enforced;
static char last_text[512]; /* its policy, rule and message */

static void count(void *user, const kmip_agility_finding *finding)
{
    (void)user;
    if (finding->kind < 6) {
        findings[finding->kind]++;
    }
    last_operation = finding->operation;
    last_enforced = finding->enforced;
    snprintf(last_text, sizeof last_text, "%s/%s: %s", finding->policy, finding->rule,
             finding->message);
}

static void policies(void)
{
    kmip_agility_policy *policy = NULL;
    kmip_agility_error *error = NULL;
    CHECK(kmip_agility_policy_from_yaml(POLICY, &policy, &error) == KMIP_STATUS_OK);
    CHECK(strcmp(kmip_agility_policy_name(policy), "payments") == 0);
    CHECK(strlen(kmip_agility_policy_version(policy)) == 16);
    CHECK(kmip_agility_policy_serial(policy) == 7);
    CHECK(!kmip_agility_policy_deprecated(policy));
    CHECK(kmip_agility_policy_recipe_count(policy) == 2);
    CHECK(strcmp(kmip_agility_policy_recipe_name(policy, 0), "payments-dek") == 0);
    CHECK(strcmp(kmip_agility_policy_recipe_name(policy, 1), "payments-signing") == 0);
    CHECK(kmip_agility_policy_recipe_name(policy, 2) == NULL);
    kmip_agility_policy_free(policy);

    /* An invalid policy says where. */
    kmip_status status = kmip_agility_policy_from_yaml(
        "format: 1\nname: bad\nrules:\n  - rule: x\n    field: Nothing\n    deny: [1]\n",
        &policy, &error);
    CHECK(status == KMIP_AGILITY_STATUS_INVALID_POLICY);
    CHECK(kmip_agility_error_status(error) == KMIP_AGILITY_STATUS_INVALID_POLICY);
    CHECK(kmip_agility_error_line(error) == 5);
    CHECK(kmip_agility_error_column(error) == 12);
    CHECK(strcmp(kmip_agility_error_key(error), "rules[0].field") == 0);
    CHECK(strstr(kmip_agility_error_message(error), "Nothing") != NULL);
    kmip_agility_error_free(error);
    error = NULL;

    /* A file: read, invalid, or not there, which has no place in it. */
    char path[4096];
    snprintf(path, sizeof path, "%s.yaml", getenv("KMIP_TEST_SIGNING_KEY"));
    FILE *file = fopen(path, "w");
    CHECK(file != NULL && fputs("format: 1\nname: filed\ndeprecated: true\n", file) >= 0);
    fclose(file);
    CHECK(kmip_agility_policy_from_file(path, &policy, &error) == KMIP_STATUS_OK);
    CHECK(strcmp(kmip_agility_policy_name(policy), "filed") == 0);
    CHECK(kmip_agility_policy_deprecated(policy));
    kmip_agility_policy_free(policy);
    CHECK(kmip_agility_policy_from_file("/nonexistent/policy.yaml", &policy, &error)
          == KMIP_AGILITY_STATUS_IO);
    CHECK(kmip_agility_error_line(error) == 0 && kmip_agility_error_column(error) == 0);
    CHECK(strcmp(kmip_agility_error_key(error), "") == 0);
    kmip_agility_error_free(error);
    error = NULL;

    /* Null where a pointer is required. */
    CHECK(kmip_agility_policy_from_yaml(NULL, &policy, &error) == KMIP_STATUS_INVALID_ARGUMENT);
    kmip_agility_error_free(error);
}

/* The integer or enumeration of the attribute `tag` of a list of a recipe. */
static int64_t attribute(const uint8_t *list, size_t len, uint32_t tag)
{
    kmip_item *item = NULL;
    CHECK(kmip_item_decode(KMIP_ENCODING_TTLV, list, len, NULL, &item, NULL) == KMIP_STATUS_OK);
    const kmip_item *found = kmip_item_find(item, tag);
    int64_t number = -1;
    uint32_t value = 0;
    int32_t integer = 0;
    if (found != NULL && kmip_item_get_enumeration(found, &value)) {
        number = value;
    } else if (found != NULL && kmip_item_get_integer(found, &integer)) {
        number = integer;
    }
    kmip_item_free(item);
    return number;
}

/* What is inside a recipe. */
static void recipes(void)
{
    kmip_agility_policy *policy = NULL;
    kmip_agility_error *error = NULL;
    CHECK(kmip_agility_policy_from_yaml(POLICY, &policy, &error) == KMIP_STATUS_OK);
    kmip_agility_key_request recipe = KMIP_AGILITY_KEY_REQUEST_INIT;
    uint64_t every = 1;
    CHECK(kmip_agility_policy_recipe(policy, "payments-dek", &recipe, &every, &error)
          == KMIP_STATUS_OK);
    CHECK(recipe.kind == KMIP_AGILITY_KEY_OBJECT);
    CHECK(recipe.object_type == KMIP_OBJECT_TYPE_SYMMETRIC_KEY);
    CHECK(every == 90 * 86400);
    CHECK(attribute(recipe.attributes, recipe.attributes_len, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM)
          == KMIP_CRYPTOGRAPHIC_ALGORITHM_AES);
    CHECK(attribute(recipe.attributes, recipe.attributes_len, KMIP_TAG_CRYPTOGRAPHIC_LENGTH)
          == 256);
    CHECK(recipe.private_key_attributes == NULL && recipe.public_key_attributes == NULL);
    kmip_agility_key_request_free(&recipe);

    CHECK(kmip_agility_policy_recipe(policy, "payments-signing", &recipe, &every, &error)
          == KMIP_STATUS_OK);
    CHECK(recipe.kind == KMIP_AGILITY_KEY_PAIR && every == 0);
    CHECK(attribute(recipe.private_key_attributes, recipe.private_key_attributes_len,
                    KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK) == KMIP_CRYPTOGRAPHIC_USAGE_MASK_SIGN);
    CHECK(attribute(recipe.public_key_attributes, recipe.public_key_attributes_len,
                    KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK) == KMIP_CRYPTOGRAPHIC_USAGE_MASK_VERIFY);
    kmip_agility_key_request_free(&recipe);

    CHECK(kmip_agility_policy_recipe(policy, "payments-dek", &recipe, NULL, &error)
          == KMIP_STATUS_OK);
    kmip_agility_key_request_free(&recipe);
    CHECK(kmip_agility_policy_recipe(policy, "other", &recipe, &every, &error)
          == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(recipe.attributes == NULL);
    CHECK(strstr(kmip_agility_error_message(error), "other") != NULL);
    kmip_agility_error_free(error);
    kmip_agility_policy_free(policy);
}

/* A policy under a floor: the floor's rules are applied to what is sent. */
static void floors(void)
{
    kmip_agility_policy *policy = NULL, *under = NULL;
    kmip_agility_policy *low = NULL, *high = NULL;
    kmip_agility_error *error = NULL;
    CHECK(kmip_agility_policy_from_yaml("format: 1\nname: open\n", &policy, &error)
          == KMIP_STATUS_OK);
    CHECK(kmip_agility_policy_from_yaml(POLICY, &low, &error) == KMIP_STATUS_OK);
    CHECK(kmip_agility_policy_from_yaml(
              "format: 1\nname: rsa-only\nrules:\n  - rule: rsa\n"
              "    field: Cryptographic Algorithm\n    allow: RSA\n",
              &high, &error) == KMIP_STATUS_OK);
    CHECK(kmip_agility_policy_under(policy, high, &under, &error) == KMIP_STATUS_OK);
    CHECK(strcmp(kmip_agility_policy_name(under), "open") == 0);
    /* The floor's rule is the policy's now: a policy with an AES recipe does
     * not go under it. */
    kmip_agility_policy *none = NULL;
    CHECK(kmip_agility_policy_under(low, under, &none, &error)
          == KMIP_AGILITY_STATUS_INVALID_POLICY);
    CHECK(none == NULL && strstr(kmip_agility_error_message(error), "floor") != NULL);
    kmip_agility_error_free(error);
    error = NULL;
    CHECK(kmip_agility_policy_under(policy, NULL, &none, &error) == KMIP_STATUS_INVALID_ARGUMENT);
    kmip_agility_error_free(error);
    kmip_agility_policy_free(under);
    kmip_agility_policy_free(high);
    kmip_agility_policy_free(low);
    kmip_agility_policy_free(policy);
}

static void signatures(void)
{
    size_t private_len = 0, public_len = 0;
    char *private_pem = read_file("KMIP_TEST_SIGNING_KEY", &private_len);
    char *public_pem = read_file("KMIP_TEST_TRUSTED_KEY", &public_len);
    CHECK(private_pem != NULL && public_pem != NULL);
    kmip_agility_signing_key *signer = NULL;
    kmip_agility_trusted_key *trusted = NULL;
    kmip_agility_error *error = NULL;
    CHECK(kmip_agility_signing_key_from_pem((const uint8_t *)private_pem, private_len, &signer,
                                            &error) == KMIP_STATUS_OK);
    CHECK(kmip_agility_trusted_key_from_pem((const uint8_t *)public_pem, public_len, &trusted,
                                            &error) == KMIP_STATUS_OK);
    char *signed_text = NULL;
    CHECK(kmip_agility_signing_key_sign(signer, POLICY, &signed_text, &error) == KMIP_STATUS_OK);

    const kmip_agility_trusted_key *keys[] = {trusted};
    kmip_agility_policy *policy = NULL;
    CHECK(kmip_agility_policy_from_signed_yaml(signed_text, keys, 1, &policy, &error)
          == KMIP_STATUS_OK);
    kmip_agility_policy_free(policy);
    /* With another digest, which the line names; not with one, or none, that
     * the key does not sign. */
    char *other = NULL;
    CHECK(kmip_agility_signing_key_sign_with(signer, POLICY, "sha384", &other, &error)
          == KMIP_STATUS_OK);
    CHECK(strstr(other, "# kmipkit-signature: sha384:") != NULL);
    CHECK(kmip_agility_policy_from_signed_yaml(other, keys, 1, &policy, &error)
          == KMIP_STATUS_OK);
    kmip_agility_policy_free(policy);
    kmip_agility_string_free(other);
    CHECK(kmip_agility_signing_key_sign_with(signer, POLICY, "sha1", &other, &error)
          == KMIP_AGILITY_STATUS_SIGNATURE);
    kmip_agility_error_free(error);
    error = NULL;
    /* Not signed: refused when a signature is required. */
    CHECK(kmip_agility_policy_from_signed_yaml(POLICY, keys, 1, &policy, &error)
          == KMIP_AGILITY_STATUS_INVALID_POLICY);
    kmip_agility_error_free(error);
    error = NULL;
    /* What is not a key. */
    kmip_agility_trusted_key *no_key = NULL;
    CHECK(kmip_agility_trusted_key_from_pem((const uint8_t *)"x", 1, &no_key, &error)
          == KMIP_AGILITY_STATUS_SIGNATURE);
    CHECK(no_key == NULL && kmip_agility_error_message(error)[0] != 0);
    kmip_agility_error_free(error);

    kmip_agility_string_free(signed_text);
    kmip_agility_signing_key_free(signer);
    kmip_agility_trusted_key_free(trusted);
    free(private_pem);
    free(public_pem);
}

static kmip_client *open_client(void)
{
    kmip_options options = KMIP_OPTIONS_INIT;
    options.host = "localhost";
    options.port = (uint16_t)atoi(getenv("KMIP_TEST_PORT"));
    options.ca_file = getenv("KMIP_TEST_CA");
    options.certificate_file = getenv("KMIP_TEST_CERT");
    options.key_file = getenv("KMIP_TEST_KEY");
    kmip_client *client = NULL;
    kmip_error *error = NULL;
    if (kmip_connect(&options, &client, &error) != KMIP_STATUS_OK) {
        fprintf(stderr, "connect: %s\n", kmip_error_message(error));
        kmip_error_free(error);
    }
    return client;
}

/* A Create of an AES key of `length` bits, as the program writes it. */
static kmip_status create_aes(kmip_client *client, int32_t length, kmip_error **error)
{
    kmip_attributes *attributes = kmip_attributes_new();
    kmip_create_request create = KMIP_CREATE_REQUEST_INIT;
    kmip_create_request_set_aes_key(&create, attributes, length, KMIP_KEY_PURPOSE_ENCRYPT, error);
    kmip_create_response created = KMIP_CREATE_RESPONSE_INIT;
    kmip_status status = kmip_create(client, &create, &created, error);
    kmip_response_free(&created);
    kmip_attributes_free(attributes);
    return status;
}

static void guard(void)
{
    kmip_agility_policy *policy = NULL;
    kmip_agility_guard *guard = NULL;
    CHECK(kmip_agility_policy_from_yaml(POLICY, &policy, NULL) == KMIP_STATUS_OK);
    CHECK(kmip_agility_guard_new(policy, KMIP_AGILITY_MODE_ENFORCE, &guard, NULL)
          == KMIP_STATUS_OK);
    kmip_agility_policy_free(policy); /* the guard has its own copy */
    CHECK(kmip_agility_guard_mode(guard) == KMIP_AGILITY_MODE_ENFORCE);
    CHECK(kmip_agility_guard_tag(guard) == KMIP_AGILITY_TAG_APPLICATION_SPECIFIC_INFORMATION);
    CHECK(kmip_agility_guard_policy_count(guard) == 1);
    kmip_agility_policy *in_force = NULL;
    CHECK(kmip_agility_guard_policy(guard, 0, &in_force, NULL) == KMIP_STATUS_OK);
    CHECK(strcmp(kmip_agility_policy_name(in_force), "payments") == 0);
    kmip_agility_policy_free(in_force);
    CHECK(kmip_agility_guard_on_finding(guard, count, NULL, NULL) == KMIP_STATUS_OK);

    kmip_client *client = open_client();
    CHECK(client != NULL);
    kmip_error *error = NULL;
    CHECK(kmip_client_set_request_hook(client, kmip_agility_hook, guard, &error)
          == KMIP_STATUS_OK);

    /* Allowed, and marked (tests/c.rs looks at what the server received). */
    CHECK(create_aes(client, 256, &error) == KMIP_STATUS_OK);
    /* Refused by the rule: nothing is sent. */
    CHECK(create_aes(client, 128, &error) == KMIP_STATUS_REFUSED);
    CHECK(strstr(kmip_error_message(error), "no-short-aes") != NULL);
    kmip_error_free(error);
    error = NULL;
    CHECK(findings[KMIP_AGILITY_FINDING_REFUSED] == 1);
    /* The operation's KMIP value, not its place in a list. */
    CHECK(last_operation == KMIP_OPERATION_CREATE);
    CHECK(last_enforced);
    CHECK(strcmp(last_text, "payments/no-short-aes: Cryptographic Length 128 is denied") == 0);

    /* Warn mode: sent as written, and reported. */
    CHECK(kmip_agility_guard_set_mode(guard, KMIP_AGILITY_MODE_WARN, NULL) == KMIP_STATUS_OK);
    CHECK(create_aes(client, 128, &error) == KMIP_STATUS_OK);
    CHECK(findings[KMIP_AGILITY_FINDING_REFUSED] == 2);
    CHECK(!last_enforced);
    /* Without a listener, nothing is counted. */
    CHECK(kmip_agility_guard_on_finding(guard, NULL, NULL, NULL) == KMIP_STATUS_OK);
    CHECK(create_aes(client, 128, &error) == KMIP_STATUS_OK);
    CHECK(findings[KMIP_AGILITY_FINDING_REFUSED] == 2);
    CHECK(kmip_agility_guard_on_finding(guard, count, NULL, NULL) == KMIP_STATUS_OK);
    CHECK(kmip_agility_guard_set_mode(guard, KMIP_AGILITY_MODE_ENFORCE, NULL) == KMIP_STATUS_OK);
    CHECK(kmip_agility_guard_set_mode(guard, 9, NULL) == KMIP_STATUS_INVALID_ARGUMENT);

    /* A key by recipe. */
    kmip_agility_created created = {0};
    kmip_agility_error *refused = NULL;
    CHECK(kmip_agility_create_key(client, guard, "payments-dek", "orders", &created, &refused,
                                  &error) == KMIP_STATUS_OK);
    CHECK(created.unique_identifier.text != NULL && created.public_key.text == NULL);
    kmip_agility_created_free(&created);

    /* Made, but its identifier cannot be copied: a failure, not a null. */
    out_of_memory = 1;
    CHECK(kmip_agility_create_key(client, guard, "payments-dek", "lost", &created, &refused,
                                  &error) == KMIP_STATUS_INTERNAL);
    out_of_memory = 0;
    CHECK(created.unique_identifier.text == NULL && refused == NULL && error == NULL);

    /* No memory for the Create, the sixth request, nor for the one after it: a
     * failure without an error is a failure. */
    kmip_agility_step none = KMIP_AGILITY_STEP_INIT;
    mallocs = 6;
    CHECK(kmip_agility_key_or_create(client, guard, "payments-dek", "nobody", &none, &refused,
                                     &error) == KMIP_STATUS_INTERNAL);
    CHECK(mallocs == 0);
    mallocs = -1;
    CHECK(none.unique_identifier.text == NULL && refused == NULL && error == NULL);
    kmip_agility_step_free(&none);

    /* The failure of what is sent once is kept, whatever fails after it. */
    kmip_options nowhere = KMIP_OPTIONS_INIT;
    kmip_client *nobody = NULL;
    CHECK(kmip_connect(&nowhere, &nobody, &error) != KMIP_STATUS_OK && error != NULL);
    kmip_agility_failures_ kept = {NULL, NULL, KMIP_STATUS_OK, KMIP_STATUS_OK, 0};
    kmip_status why = KMIP_STATUS_OK;
    kmip_agility_failed_(&kept, false, KMIP_STATUS_SERVER, kmip_error_clone(error));
    kmip_agility_failed_(&kept, true, KMIP_STATUS_CONNECTION, error);
    CHECK(kmip_agility_cause_(&kept, 1, &why) == error && why == KMIP_STATUS_CONNECTION);
    kmip_agility_failed_(&kept, false, KMIP_STATUS_SERVER, kmip_error_clone(error));
    kmip_agility_failed_(&kept, false, KMIP_STATUS_TIMEOUT, NULL);
    CHECK(kmip_agility_cause_(&kept, 3, &why) == error && why == KMIP_STATUS_CONNECTION);
    CHECK(kmip_agility_cause_(&kept, 2, &why) == NULL && why == KMIP_STATUS_INTERNAL);
    CHECK(kmip_agility_cause_(&kept, 1, &why) == NULL && why == KMIP_STATUS_TIMEOUT);
    CHECK(kmip_agility_cause_(&kept, 0, &why) == NULL && why != KMIP_STATUS_OK);
    kmip_agility_forget_(&kept);
    error = NULL;

    /* A recipe no policy has: refused before anything is sent. */
    CHECK(kmip_agility_create_key(client, guard, "nothing", "x", &created, &refused, &error)
          == KMIP_STATUS_REFUSED);
    CHECK(refused != NULL && error == NULL);
    CHECK(strstr(kmip_agility_error_message(refused), "nothing") != NULL);
    kmip_agility_error_free(refused);

    /* A pair: the request, with its three lists. */
    kmip_agility_key_request pair = KMIP_AGILITY_KEY_REQUEST_INIT;
    CHECK(kmip_agility_guard_key_request(guard, "payments-signing", "signer",
                                         kmip_client_version(client), &pair, NULL)
          == KMIP_STATUS_OK);
    CHECK(pair.kind == KMIP_AGILITY_KEY_PAIR);
    CHECK(pair.attributes != NULL && pair.private_key_attributes != NULL
          && pair.public_key_attributes != NULL);
    kmip_agility_key_request_free(&pair);
    CHECK(pair.attributes == NULL);
    CHECK(kmip_agility_guard_key_request(guard, "payments-dek", "k", KMIP_VERSION_2_1, &pair, NULL)
          == KMIP_STATUS_OK);
    CHECK(pair.kind == KMIP_AGILITY_KEY_OBJECT);
    CHECK(pair.object_type == KMIP_OBJECT_TYPE_SYMMETRIC_KEY);
    CHECK(pair.attributes != NULL && pair.private_key_attributes == NULL
          && pair.public_key_attributes == NULL);
    kmip_agility_key_request_free(&pair);

    /* The decision itself, for a message that is not one. */
    kmip_agility_decision decision = KMIP_AGILITY_DECISION_INIT;
    const uint8_t junk[] = {1, 2, 3};
    CHECK(kmip_agility_guard_decide(guard, junk, sizeof junk, &decision, NULL)
          == KMIP_STATUS_INVALID_ARGUMENT);
    kmip_agility_decision_free(&decision);

    kmip_client_free(client);
    kmip_agility_guard_free(guard);
}

/* What the guard was last asked of: a whole request message. */
static uint8_t asked[4096];
static size_t asked_len;

static void keep(void *user, const uint8_t *message, size_t len, kmip_verdict *verdict)
{
    (void)user;
    CHECK(len <= sizeof asked);
    asked_len = len <= sizeof asked ? len : 0;
    memcpy(asked, message, asked_len);
    kmip_verdict_refuse(verdict, "kept", NULL);
}

/* Whether `data` has `text` in it. */
static int has(const uint8_t *data, size_t len, const char *text)
{
    size_t size = strlen(text);
    for (size_t at = 0; at + size <= len; at++) {
        if (memcmp(data + at, text, size) == 0) {
            return 1;
        }
    }
    return 0;
}

/* Each verdict, finding and place of the mark, for a Create of an AES key
 * that is not sent. */
static void decisions(void)
{
    static const char *rules =
        "format: 1\nname: each\nrules:\n"
        "  - {rule: warns, field: Cryptographic Length, warn: 256}\n"
        "  - {rule: fills, field: Object Group, fill: payments}\n"
        "  - {rule: denies, field: Cryptographic Length, deny: 128}\n";
    kmip_agility_policy *policy = NULL;
    kmip_agility_guard *guard = NULL;
    CHECK(kmip_agility_policy_from_yaml(rules, &policy, NULL) == KMIP_STATUS_OK);
    CHECK(kmip_agility_guard_new(policy, KMIP_AGILITY_MODE_ENFORCE, &guard, NULL)
          == KMIP_STATUS_OK);
    CHECK(kmip_agility_guard_on_finding(guard, count, NULL, NULL) == KMIP_STATUS_OK);
    kmip_client *client = open_client();
    CHECK(client != NULL);
    CHECK(kmip_client_set_request_hook(client, keep, NULL, NULL) == KMIP_STATUS_OK);

    kmip_agility_decision decision = KMIP_AGILITY_DECISION_INIT;
    memset(findings, 0, sizeof findings);
    CHECK(create_aes(client, 128, NULL) == KMIP_STATUS_REFUSED);
    CHECK(kmip_agility_guard_decide(guard, asked, asked_len, &decision, NULL) == KMIP_STATUS_OK);
    CHECK(decision.verdict == KMIP_AGILITY_VERDICT_REFUSE);
    CHECK(decision.reason != NULL && strstr(decision.reason, "\"denies\"") != NULL);
    CHECK(decision.message == NULL);
    kmip_agility_decision_free(&decision);

    CHECK(create_aes(client, 256, NULL) == KMIP_STATUS_REFUSED);
    memset(findings, 0, sizeof findings);
    static const struct {
        uint32_t tag;
        const char *written[2];
    } places[] = {
        {KMIP_AGILITY_TAG_APPLICATION_SPECIFIC_INFORMATION,
         {KMIP_AGILITY_TAG_NAMESPACE, "\"name\":\"each\""}},
        {KMIP_AGILITY_TAG_VENDOR_ATTRIBUTE, {KMIP_AGILITY_TAG_ATTRIBUTE, "\"name\":\"each\""}},
        {KMIP_AGILITY_TAG_DESCRIPTION, {"\"name\":\"each\"", "\"name\":\"each\""}},
    };
    for (size_t index = 0; index < 3; index++) {
        CHECK(kmip_agility_guard_set_tag(guard, places[index].tag, NULL) == KMIP_STATUS_OK);
        CHECK(kmip_agility_guard_tag(guard) == places[index].tag);
        CHECK(kmip_agility_guard_decide(guard, asked, asked_len, &decision, NULL)
              == KMIP_STATUS_OK);
        CHECK(decision.verdict == KMIP_AGILITY_VERDICT_FILL && decision.reason == NULL);
        CHECK(has(decision.message, decision.message_len, "payments"));
        CHECK(has(decision.message, decision.message_len, places[index].written[0]));
        CHECK(has(decision.message, decision.message_len, places[index].written[1]));
        /* In that place only. */
        CHECK(has(decision.message, decision.message_len, KMIP_AGILITY_TAG_ATTRIBUTE)
              == (places[index].tag == KMIP_AGILITY_TAG_VENDOR_ATTRIBUTE));
        CHECK(has(decision.message, decision.message_len, KMIP_AGILITY_TAG_NAMESPACE)
              == (places[index].tag == KMIP_AGILITY_TAG_APPLICATION_SPECIFIC_INFORMATION));
        kmip_agility_decision_free(&decision);
    }
    CHECK(findings[KMIP_AGILITY_FINDING_WARNED] == 3);
    CHECK(findings[KMIP_AGILITY_FINDING_FILLED] == 3);
    CHECK(findings[KMIP_AGILITY_FINDING_REFUSED] == 0);
    CHECK(kmip_agility_guard_set_tag(guard, KMIP_AGILITY_TAG_OFF, NULL) == KMIP_STATUS_OK);
    CHECK(kmip_agility_guard_decide(guard, asked, asked_len, &decision, NULL) == KMIP_STATUS_OK);
    CHECK(!has(decision.message, decision.message_len, "each"));
    kmip_agility_decision_free(&decision);
    CHECK(kmip_agility_guard_set_tag(guard, 9, NULL) == KMIP_STATUS_INVALID_ARGUMENT);

    /* Off: sent as it is, and nothing is told. */
    memset(findings, 0, sizeof findings);
    CHECK(kmip_agility_guard_set_mode(guard, KMIP_AGILITY_MODE_OFF, NULL) == KMIP_STATUS_OK);
    CHECK(kmip_agility_guard_mode(guard) == KMIP_AGILITY_MODE_OFF);
    CHECK(kmip_agility_guard_decide(guard, asked, asked_len, &decision, NULL) == KMIP_STATUS_OK);
    CHECK(decision.verdict == KMIP_AGILITY_VERDICT_SEND && decision.message == NULL);
    for (size_t kind = 0; kind < 6; kind++) {
        CHECK(findings[kind] == 0);
    }

    /* Another policy in the same guard, and the list of them. */
    kmip_agility_policy_free(policy);
    CHECK(kmip_agility_policy_from_yaml("format: 1\nname: open\n", &policy, NULL)
          == KMIP_STATUS_OK);
    CHECK(kmip_agility_guard_set_policy(guard, policy, NULL) == KMIP_STATUS_OK);
    kmip_agility_stored *list = NULL;
    CHECK(kmip_agility_guard_policies(guard, &list, NULL) == KMIP_STATUS_OK);
    CHECK(kmip_agility_stored_count(list) == 1);
    CHECK(strcmp(kmip_agility_policy_name(kmip_agility_stored_policy(list, 0)), "open") == 0);
    kmip_agility_stored_free(list);

    kmip_agility_policy_free(policy);
    kmip_client_free(client);
    kmip_agility_guard_free(guard);
}

int main(void)
{
    CHECK(kmip_agility_abi_version() == KMIP_AGILITY_ABI_VERSION);
    policies();
    recipes();
    floors();
    signatures();
    guard();
    decisions();
    if (failures != 0) {
        fprintf(stderr, "%d checks failed\n", failures);
        return 1;
    }
    printf("agility: ok\n");
    return 0;
}
