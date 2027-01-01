/*
 * The common tests of the agility functions: one for each case of
 * tests/common/cases.txt, under the same name in every language
 * (docs/testing.md#the-common-tests). tests/c.rs says the environment:
 * KMIP_TEST_CASES is the list, KMIP_TEST_PORT a server,
 * KMIP_TEST_REFERENCES_PORT one of KMIP 3.0 that names by reference, and
 * KMIP_TEST_ONCE_PORTS those of the servers of the lines of
 * agility_new_key_is_asked_for_once, KMIP_TEST_KEY_PORTS those of
 * agility_key_or_create_after_a_lost_answer, KMIP_TEST_REPEATS_PORT one that repeats
 * names, and KMIP_TEST_ENDLESS_PORT one whose Locate has always another page.
 */

/* setenv */
#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "../../../kmipkit-ffi/tests/c/cases.h"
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

#define DEK                                                                   \
    "format: 1\nname: orders\nrecipes:\n  dek:\n    object_type: Symmetric Key\n" \
    "    attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 256}\n"

static kmip_agility_policy *policy(const char *text)
{
    kmip_agility_policy *read = NULL;
    CHECK(kmip_agility_policy_from_yaml(text, &read, NULL) == KMIP_STATUS_OK);
    return read;
}

static void put_in_force(const kmip_agility_guard *guard, const char *text)
{
    kmip_agility_policy *next = policy(text);
    CHECK(kmip_agility_guard_set_policy(guard, next, NULL) == KMIP_STATUS_OK);
    kmip_agility_policy_free(next);
}

/* A guard with the policy `text`, and a client whose requests ask it. */
struct connected {
    kmip_agility_guard *guard;
    kmip_client *client;
};

static struct connected connected(const char *port, uint32_t version, const char *text,
                                  kmip_request_hook hook)
{
    struct connected on = {NULL, NULL};
    kmip_agility_policy *first = policy(text);
    CHECK(kmip_agility_guard_new(first, KMIP_AGILITY_MODE_ENFORCE, &on.guard, NULL)
          == KMIP_STATUS_OK);
    kmip_agility_policy_free(first);
    kmip_options options = KMIP_OPTIONS_INIT;
    options.host = "localhost";
    options.port = (uint16_t)atoi(getenv(port));
    options.version = version;
    options.ca_file = getenv("KMIP_TEST_CA");
    options.certificate_file = getenv("KMIP_TEST_CERT");
    options.key_file = getenv("KMIP_TEST_KEY");
    options.request_hook = hook;
    options.request_hook_user = on.guard;
    if (kmip_connect(&options, &on.client, NULL) != KMIP_STATUS_OK) {
        fprintf(stderr, "cannot connect\n");
        exit(1);
    }
    return on;
}

static void disconnect(struct connected on)
{
    kmip_client_free(on.client);
    kmip_agility_guard_free(on.guard);
}

static void activate(kmip_client *client, kmip_id id)
{
    kmip_activate_request request = KMIP_ACTIVATE_REQUEST_INIT;
    request.unique_identifier = id;
    kmip_activate_response response = KMIP_ACTIVATE_RESPONSE_INIT;
    CHECK(kmip_activate(client, &request, &response, NULL) == KMIP_STATUS_OK);
    kmip_response_free(&response);
}

/* An Active key, or a pair, of `recipe` named `name`. */
static kmip_agility_created make(struct connected on, const char *recipe, const char *name)
{
    kmip_agility_created created = {0};
    CHECK(kmip_agility_create_key(on.client, on.guard, recipe, name, &created, NULL, NULL)
          == KMIP_STATUS_OK);
    activate(on.client, created.unique_identifier);
    if (created.public_key.text != NULL) {
        activate(on.client, created.public_key);
    }
    return created;
}

/* `key` in the JSON of an inventory is the name of its only key: the program
 * writes another there, and no other. */
static const char *inventory_of_one = NULL;

static void as_it_is_now(const row *row)
{
    char name[FIELD], line[FIELD], json[4 * FIELD];
    unhex(row->field[0], (uint8_t *)name);
    unhex(row->field[1], (uint8_t *)line);
    size_t len = 0;
    static const char known[] = "c-common-inventory";
    for (const char *at = inventory_of_one; *at != '\0' && len < sizeof json - FIELD;) {
        if (strncmp(at, known, sizeof known - 1) == 0) {
            for (const char *each = name; *each != '\0'; each++) {
                if (*each == '"' || *each == '\\') {
                    json[len++] = '\\';
                }
                json[len++] = *each;
            }
            at += sizeof known - 1;
        } else {
            json[len++] = *at++;
        }
    }
    json[len] = '\0';
    char *csv = NULL;
    CHECK(kmip_agility_inventory_export(json, KMIP_AGILITY_EXPORT_CSV, &csv, NULL)
          == KMIP_STATUS_OK);
    const char *second = csv == NULL ? NULL : strchr(csv, '\n');
    CHECK(second != NULL && strstr(second, line) != NULL && strstr(csv, known) == NULL);
    int lines = 0;
    for (const char *at = csv; at != NULL && (at = strchr(at, '\n')) != NULL; at++) {
        lines++;
    }
    CHECK(lines == 2);
    kmip_agility_string_free(csv);
}

static void common_agility_inventory_as_it_is_now(struct connected on)
{
    kmip_agility_created key = make(on, "dek", "c-common-inventory");
    char *json = NULL;
    CHECK(kmip_agility_inventory(on.client, on.guard, NULL, &json, NULL, NULL) == KMIP_STATUS_OK);
    inventory_of_one = json == NULL ? "" : json;
    rows("agility_inventory_as_it_is_now", as_it_is_now);
    kmip_agility_string_free(json);
    kmip_agility_created_free(&key);
}

static int by_byte(const void *one, const void *other)
{
    return *(const char *)one - *(const char *)other;
}

/* C gives the JSON alone. The order of its keys says nothing, so that what is
 * compared is which characters it has: a value of its own has others. */
static void written_as_json(const row *row)
{
    char yaml[FIELD], expected[FIELD];
    uint8_t payload[FIELD];
    unhex(row->field[1], (uint8_t *)yaml);
    const size_t len = unhex(row->field[2], payload);
    const size_t length = unhex(row->field[3], (uint8_t *)expected);
    kmip_agility_policy *asked = policy(yaml);
    char *json = NULL;
    CHECK(kmip_agility_policy_report(
              asked, strcmp(row->field[0], "2.1") == 0 ? KMIP_VERSION_2_1 : KMIP_VERSION_3_0,
              payload, len, &json, NULL) == KMIP_STATUS_OK);
    CHECK(json != NULL && strlen(json) == length);
    if (json != NULL && strlen(json) == length) {
        qsort(json, length, 1, by_byte);
        qsort(expected, length, 1, by_byte);
        CHECK(memcmp(json, expected, length) == 0);
    }
    kmip_agility_string_free(json);
    kmip_agility_policy_free(asked);
}

static void common_agility_reports_as_json(void)
{
    rows("agility_reports_as_json", written_as_json);
}

static void needs_a_person(const row *row)
{
    char json[FIELD];
    unhex(row->field[1], (uint8_t *)json);
    const bool is_refused = strcmp(row->field[0], "refused") == 0;
    bool trouble = false;
    CHECK(kmip_agility_status_has_trouble(json, &trouble, NULL)
          == (is_refused ? KMIP_STATUS_INVALID_ARGUMENT : KMIP_STATUS_OK));
    CHECK(trouble == (strcmp(row->field[0], "true") == 0));
}

static void common_agility_status_that_needs_a_person(void)
{
    rows("agility_status_that_needs_a_person", needs_a_person);
}

static void common_agility_name_with_a_zero(void)
{
    kmip_agility_policy *read = NULL;
    kmip_agility_error *error = NULL;
    CHECK(kmip_agility_policy_from_yaml("format: 1\nname: \"a\\0b\"\n", &read, &error)
          == KMIP_AGILITY_STATUS_INVALID_POLICY);
    CHECK(read == NULL && strstr(kmip_agility_error_message(error), "zero character") != NULL);
    kmip_agility_error_free(error);
}

static void values_of_a_rule(const row *row)
{
    char yaml[FIELD];
    unhex(row->field[1], (uint8_t *)yaml);
    kmip_agility_policy *read = NULL;
    const bool is_taken = strcmp(row->field[0], "taken") == 0;
    CHECK(kmip_agility_policy_from_yaml(yaml, &read, NULL)
          == (is_taken ? KMIP_STATUS_OK : KMIP_AGILITY_STATUS_INVALID_POLICY));
    CHECK((read != NULL) == is_taken);
    kmip_agility_policy_free(read);
}

static void common_agility_values_of_a_rule(void)
{
    rows("agility_values_of_a_rule", values_of_a_rule);
}

static void interval(const row *row)
{
    char text[sizeof DEK + FIELD + 64];
    snprintf(text, sizeof text, "%s    rotate_every: %s days\n", DEK, row->field[0]);
    kmip_agility_policy *read = policy(text);
    kmip_agility_key_request recipe = KMIP_AGILITY_KEY_REQUEST_INIT;
    uint64_t every = 0;
    CHECK(kmip_agility_policy_recipe(read, "dek", &recipe, &every, NULL) == KMIP_STATUS_OK);
    CHECK(every == strtoull(row->field[1], NULL, 10));
    kmip_agility_key_request_free(&recipe);
    kmip_agility_policy_free(read);
}

static void common_agility_interval_of_a_recipe(void)
{
    rows("agility_interval_of_a_recipe", interval);
}

#define PAIR(recipe)                                                          \
    "  " recipe ":\n    object_type: Key Pair\n"                              \
    "    attributes: {Cryptographic Algorithm: ECDSA, Cryptographic Length: 256}\n"
#define ONLY(recipe) "format: 1\nname: payments\nrecipes:\n" PAIR(recipe)

static bool changes = false;
static int signs = 0;

/* The hook of the guard, over which the policy changes at a request. */
static void changing(void *user, const uint8_t *message, size_t len, kmip_verdict *verdict)
{
    static const uint8_t sign[] = {0x42, 0, 0x5C, 5, 0, 0, 0, 4, 0, 0, 0, KMIP_OPERATION_SIGN};
    for (size_t at = 0; at + sizeof sign <= len; at++) {
        signs += memcmp(message + at, sign, sizeof sign) == 0;
    }
    if (changes) {
        changes = false;
        put_in_force(user, ONLY("classic"));
    }
    kmip_agility_hook(user, message, len, verdict);
}

static void common_agility_two_policies_do_not_sign_together(void)
{
    struct connected on =
        connected("KMIP_TEST_PORT", KMIP_VERSION_2_1,
                  ONLY("signing") PAIR("classic"), changing);
    kmip_agility_created one = make(on, "signing", "c-versions-one");
    kmip_agility_created two = make(on, "classic", "c-versions-two");
    put_in_force(on.guard, ONLY("signing"));
    kmip_agility_sign_with first = KMIP_AGILITY_SIGN_WITH_INIT;
    kmip_agility_sign_with second = KMIP_AGILITY_SIGN_WITH_INIT;
    first.recipe = "signing";
    first.name = "c-versions-one";
    second.recipe = "classic";
    second.name = "c-versions-two";
    kmip_agility_step done = KMIP_AGILITY_STEP_INIT;
    kmip_agility_error *why = NULL;
    kmip_error *error = NULL;
    changes = true;
    const kmip_status status =
        kmip_agility_sign_dual(on.client, on.guard, &first, &second,
                               (kmip_bytes){(const uint8_t *)"1", 1}, &done, &why, &error);
    CHECK(status == KMIP_STATUS_REFUSED && error == NULL);
    CHECK(strstr(kmip_agility_error_message(why), "\"classic\"") != NULL);
    kmip_agility_error_free(why);
    kmip_error_free(error);
    CHECK(!changes && signs == 0 && done.signatures[0] == NULL);
    kmip_agility_step_free(&done);
    kmip_agility_created_free(&one);
    kmip_agility_created_free(&two);
    disconnect(on);
}

static void common_agility_reference_stays_one(void)
{
    struct connected on =
        connected("KMIP_TEST_REFERENCES_PORT", KMIP_VERSION_3_0, DEK, kmip_agility_hook);
    kmip_agility_created one = make(on, "dek", "orders"), two = make(on, "dek", "others");
    static const char *const says[2] = {"given as a reference", "of one kind"};
    for (size_t reference = 0; reference < 2; reference++) {
        kmip_agility_signature first = KMIP_AGILITY_SIGNATURE_INIT;
        first.public_key = one.unique_identifier;
        first.public_key.kind = reference == 1 ? KMIP_ID_REFERENCE : KMIP_ID_TEXT;
        first.signature = (kmip_bytes){(const uint8_t *)"1", 1};
        kmip_agility_signature second = first;
        second.public_key = two.unique_identifier;
        second.signature.data = (const uint8_t *)"2";
        kmip_agility_step done = KMIP_AGILITY_STEP_INIT;
        kmip_agility_error *why = NULL;
        CHECK(kmip_agility_verify_dual(on.client, on.guard, first.signature, &first, &second, 0,
                                       &done, &why, NULL) == KMIP_AGILITY_STATUS_NOT_VERIFIED);
        CHECK(why != NULL && strstr(kmip_agility_error_message(why), says[reference]) != NULL);
        kmip_agility_error_free(why);
        kmip_agility_step_free(&done);
    }
    kmip_agility_created_free(&one);
    kmip_agility_created_free(&two);
    disconnect(on);
}

static void common_agility_link_by_name(void)
{
    struct connected on =
        connected("KMIP_TEST_LINKS_PORT", KMIP_VERSION_3_0, DEK, kmip_agility_hook);
    kmip_attributes *web = kmip_attributes_new();
    kmip_attributes_add_name(web, "web", KMIP_NAME_TYPE_UNINTERPRETED_TEXT_STRING);
    kmip_locate_request request = KMIP_LOCATE_REQUEST_INIT;
    request.attributes = web;
    kmip_locate_response found = KMIP_LOCATE_RESPONSE_INIT;
    CHECK(kmip_locate(on.client, &request, &found, NULL) == KMIP_STATUS_OK);
    CHECK(found.unique_identifiers.count == 1);
    kmip_agility_step made[2] = {KMIP_AGILITY_STEP_INIT, KMIP_AGILITY_STEP_INIT};
    for (size_t turn = 0; turn < 2 && found.unique_identifiers.count == 1; turn++) {
        kmip_agility_renewal renewal = KMIP_AGILITY_RENEWAL_INIT;
        renewal.certificate = found.unique_identifiers.items[0];
        CHECK(kmip_agility_renew_certificate(on.client, &renewal, &made[turn], NULL, NULL)
              == KMIP_STATUS_OK);
        CHECK(made[turn].problems == 0 && made[turn].unique_identifier.text != NULL);
    }
    if (made[0].unique_identifier.text != NULL && made[1].unique_identifier.text != NULL) {
        CHECK(strcmp(made[0].unique_identifier.text, made[1].unique_identifier.text) == 0);
        /* What replaces the old one, as its link says. */
        char replaced_by[128];
        snprintf(replaced_by, sizeof replaced_by, "\"replaced_by\":\"%s\"",
                 made[0].unique_identifier.text);
        CHECK(strstr(made[1].json, replaced_by) != NULL);
    }
    kmip_agility_step_free(&made[0]);
    kmip_agility_step_free(&made[1]);
    kmip_response_free(&found);
    kmip_attributes_free(web);
    disconnect(on);
}

static void common_agility_renewal_of_a_reference(void)
{
    struct connected on =
        connected("KMIP_TEST_LINKS_PORT", KMIP_VERSION_3_0, DEK, kmip_agility_hook);
    kmip_attributes *web = kmip_attributes_new();
    kmip_attributes_add_name(web, "web", KMIP_NAME_TYPE_UNINTERPRETED_TEXT_STRING);
    kmip_locate_request request = KMIP_LOCATE_REQUEST_INIT;
    request.attributes = web;
    kmip_locate_response found = KMIP_LOCATE_RESPONSE_INIT;
    CHECK(kmip_locate(on.client, &request, &found, NULL) == KMIP_STATUS_OK);
    CHECK(found.unique_identifiers.count == 1);
    kmip_attributes *common = kmip_attributes_new();
    kmip_attributes_add_enumeration(common, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                    KMIP_CRYPTOGRAPHIC_ALGORITHM_EC);
    kmip_attributes_add_integer(common, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256);
    kmip_create_key_pair_request pair = KMIP_CREATE_KEY_PAIR_REQUEST_INIT;
    pair.common_attributes = common;
    kmip_create_key_pair_response keys = KMIP_CREATE_KEY_PAIR_RESPONSE_INIT;
    CHECK(kmip_create_key_pair(on.client, &pair, &keys, NULL) == KMIP_STATUS_OK);
    kmip_activate_request use = KMIP_ACTIVATE_REQUEST_INIT;
    use.unique_identifier = keys.public_key_unique_identifier;
    kmip_activate_response used = KMIP_ACTIVATE_RESPONSE_INIT;
    CHECK(kmip_activate(on.client, &use, &used, NULL) == KMIP_STATUS_OK);
    kmip_response_free(&used);
    kmip_agility_renewal renewal = KMIP_AGILITY_RENEWAL_INIT;
    renewal.certificate = found.unique_identifiers.items[0];
    renewal.public_key = keys.public_key_unique_identifier;
    CHECK(renewal.public_key.kind == KMIP_ID_REFERENCE);
    char written[192];
    snprintf(written, sizeof written, "\"public_key\":\"%s\",\"public_key_kind\":1",
             renewal.public_key.text);
    for (int reference = 0; reference < 2; reference++) {
        renewal.public_key.kind = reference ? KMIP_ID_REFERENCE : KMIP_ID_TEXT;
        kmip_agility_step made = KMIP_AGILITY_STEP_INIT;
        kmip_error *error = NULL;
        kmip_status status = kmip_agility_renew_certificate(on.client, &renewal, &made, NULL, &error);
        CHECK((status == KMIP_STATUS_OK) == (reference == 1));
        if (reference == 1) {
            CHECK(made.json != NULL && strstr(made.json, written) != NULL);
            /* The case before this one renewed it: the new one ends no later. */
            CHECK(made.problems == 0 || made.problems == KMIP_AGILITY_PROBLEM_DATES);
        } else {
            CHECK(error != NULL && strstr(kmip_error_message(error), "reference") != NULL);
        }
        kmip_error_free(error);
        kmip_agility_step_free(&made);
    }
    kmip_response_free(&keys);
    kmip_attributes_free(common);
    kmip_response_free(&found);
    kmip_attributes_free(web);
    disconnect(on);
}

static void common_agility_page_of_size_zero(struct connected on)
{
    kmip_agility_created key = make(on, "dek", "c-common-page");
    char *json = NULL;
    CHECK(kmip_agility_inventory(on.client, on.guard, NULL, &json, NULL, NULL) == KMIP_STATUS_OK);
    CHECK(json != NULL && strstr(json, key.unique_identifier.text) != NULL);
    kmip_agility_string_free(json);
    kmip_agility_created_free(&key);
}

/* Refuses every Re-key, or every request if `user` is not null. */
static void not_now(void *user, const uint8_t *message, size_t length, kmip_verdict *verdict)
{
    kmip_item *read = NULL;
    uint32_t operation = 0;
    CHECK(kmip_item_decode(KMIP_ENCODING_TTLV, message, length, NULL, &read, NULL) == KMIP_STATUS_OK);
    CHECK(kmip_item_get_enumeration(kmip_item_find(read, KMIP_TAG_OPERATION), &operation));
    if (user != NULL || operation == KMIP_OPERATION_RE_KEY) {
        kmip_verdict_refuse(verdict, "not now", NULL);
    }
    kmip_item_free(read);
}

static void common_agility_later_request_refused(struct connected on)
{
    static const char name[] = "c-common-refused";
    kmip_agility_created made = make(on, "dek", name);
    for (int every = 0; every < 2; every++) {
        kmip_agility_step rotated = KMIP_AGILITY_STEP_INIT;
        kmip_agility_error *other = NULL;
        kmip_error *why = NULL;
        CHECK(kmip_client_set_request_hook(on.client, not_now, every ? &failures : NULL, NULL)
              == KMIP_STATUS_OK);
        CHECK(kmip_agility_rotate(on.client, on.guard, "dek", name, NULL, &rotated, &other, &why)
              == KMIP_STATUS_REFUSED);
        CHECK(other == NULL && why != NULL && strstr(kmip_error_message(why), "not now") != NULL);
        CHECK(kmip_error_nothing_was_sent(why) == (every == 1));
        kmip_error_free(why);
        kmip_agility_step_free(&rotated);
    }
    CHECK(kmip_client_set_request_hook(on.client, kmip_agility_hook, on.guard, NULL)
          == KMIP_STATUS_OK);
    kmip_agility_step key = KMIP_AGILITY_STEP_INIT;
    CHECK(kmip_agility_key(on.client, on.guard, name, &key, NULL, NULL) == KMIP_STATUS_OK);
    CHECK(key.unique_identifier.text != NULL
          && strcmp(key.unique_identifier.text, made.unique_identifier.text) == 0);
    kmip_agility_step_free(&key);
    kmip_agility_created_free(&made);
}

/* That `status` is of a list that did not end in 100 ms. */
static void ends_in_time(kmip_status status, char *json, kmip_agility_error *error)
{
    CHECK(status == KMIP_STATUS_INVALID_RESPONSE && json == NULL);
    const char *message = error != NULL ? kmip_agility_error_message(error) : NULL;
    CHECK(message != NULL && strstr(message, "the time limit of 100ms") != NULL);
    kmip_agility_error_free(error);
}

/* The server of KMIP_TEST_ENDLESS_PORT has another page, always. */
static void common_agility_inventory_ends_in_time(void)
{
    struct connected on = connected("KMIP_TEST_ENDLESS_PORT", KMIP_VERSION_2_1, DEK, kmip_agility_hook);
    kmip_agility_inventory_options options = KMIP_AGILITY_INVENTORY_OPTIONS_INIT;
    options.time_limit_ms = 100;
    const kmip_agility_guard *guards[] = {NULL, on.guard};
    for (size_t index = 0; index < 2; index++) {
        char *json = NULL;
        kmip_agility_error *error = NULL;
        kmip_status status =
            kmip_agility_inventory(on.client, guards[index], &options, &json, &error, NULL);
        ends_in_time(status, json, error);
    }
    char *json = NULL;
    kmip_agility_error *error = NULL;
    kmip_status status = kmip_agility_certificates(on.client, 0, &options, &json, &error, NULL);
    ends_in_time(status, json, error);
    disconnect(on);

    /* The defaults, and as long as it takes: the server of the others ends. */
    on = connected("KMIP_TEST_PORT", KMIP_VERSION_2_1, DEK, kmip_agility_hook);
    options.time_limit_ms = -1;
    const kmip_agility_inventory_options *given[] = {NULL, &options};
    for (size_t index = 0; index < 2; index++) {
        CHECK(kmip_agility_inventory(on.client, NULL, given[index], &json, NULL, NULL)
              == KMIP_STATUS_OK);
        CHECK(json != NULL && strstr(json, "\"complete\":true") != NULL);
        kmip_agility_string_free(json);
        json = NULL;
    }
    CHECK(kmip_agility_inventory(on.client, NULL, NULL, NULL, NULL, NULL)
          == KMIP_STATUS_INVALID_ARGUMENT);
    disconnect(on);
}

/* How a task over the pool ended. */
struct ended {
    kmip_status status;
    kmip_agility_step done;
    kmip_status agility_status, sending;
    bool nothing_was_sent;
    _Atomic bool stop, over;
    /* Stops once the Re-key was sent: how many requests go before it. */
    int before;
};

static void on_end(void *user, kmip_status status, kmip_agility_step *done,
                   const kmip_agility_error *agility_error, const kmip_error *error)
{
    struct ended *to = user;
    const kmip_agility_step none = KMIP_AGILITY_STEP_INIT;
    to->status = status;
    to->done = *done;
    *done = none; /* it is kept */
    to->agility_status = agility_error != NULL ? kmip_agility_error_status(agility_error) : KMIP_STATUS_OK;
    to->sending = error != NULL ? kmip_error_status(error) : KMIP_STATUS_OK;
    to->nothing_was_sent = kmip_error_nothing_was_sent(error);
    to->over = true;
}

static bool to_stop(void *user)
{
    return ((struct ended *)user)->stop;
}

/* Waits for the end of a task that began with `status`. */
static void wait_for(kmip_status status, const struct ended *to)
{
    CHECK(status == KMIP_STATUS_OK);
    while (status == KMIP_STATUS_OK && !to->over) {
    }
}

/* A transport that never answers: it keeps what it was asked. */
static void keep(void *user, const uint8_t *request, size_t len, kmip_async_reply *reply)
{
    (void)request, (void)len;
    *(kmip_async_reply *_Atomic *)user = reply;
}

static kmip_async_pool *pool_of_the_server(const char *port)
{
    kmip_options options = KMIP_OPTIONS_INIT;
    options.host = "localhost";
    options.port = (uint16_t)atoi(getenv(port));
    options.version = KMIP_VERSION_2_1;
    options.ca_file = getenv("KMIP_TEST_CA");
    options.certificate_file = getenv("KMIP_TEST_CERT");
    options.key_file = getenv("KMIP_TEST_KEY");
    kmip_async_pool *pool = NULL;
    CHECK(kmip_async_pool_new(&options, 1, NULL, &pool, NULL) == KMIP_STATUS_OK);
    return pool;
}

/* Of no case, as in the others the suites of the pool do it: an inventory, the
 * certificates, a rotation and a renewal over the asynchronous pool say the same as
 * with the client. */
static void tasks_over_the_asynchronous_pool(struct connected on)
{
    kmip_agility_created old = make(on, "dek", "c-common-pool");
    kmip_async_pool *pool = pool_of_the_server("KMIP_TEST_PORT");

    struct ended to = {0};
    kmip_agility_async async = {.completion = on_end, .user = &to, .stopped = to_stop};
    char *json = NULL;
    CHECK(kmip_agility_inventory_without_policies(on.client, 0, &json, NULL, NULL) == KMIP_STATUS_OK);
    wait_for(kmip_agility_inventory_async(pool, NULL, NULL, &async, NULL), &to);
    CHECK(to.status == KMIP_STATUS_OK && to.done.json != NULL && json != NULL &&
          strcmp(to.done.json, json) == 0);
    kmip_agility_string_free(json);
    json = NULL;
    kmip_agility_step_free(&to.done);

    to.over = false;
    CHECK(kmip_agility_certificates(on.client, 0, NULL, &json, NULL, NULL) == KMIP_STATUS_OK);
    wait_for(kmip_agility_certificates_async(pool, 0, NULL, &async, NULL), &to);
    CHECK(to.status == KMIP_STATUS_OK && to.done.json != NULL && json != NULL &&
          strcmp(to.done.json, json) == 0);
    kmip_agility_string_free(json);
    kmip_agility_step_free(&to.done);

    to.over = false;
    kmip_agility_task task = KMIP_AGILITY_TASK_INIT;
    task.kind = KMIP_AGILITY_TASK_ROTATE;
    task.recipe = "dek";
    task.name = "c-common-pool";
    wait_for(kmip_agility_run_async(pool, on.guard, &task, &async, NULL), &to);
    CHECK(to.status == KMIP_STATUS_OK && to.done.problems == 0 && to.done.unique_identifier.text != NULL &&
          strcmp(to.done.unique_identifier.text, old.unique_identifier.text) != 0);
    kmip_agility_step found = KMIP_AGILITY_STEP_INIT;
    CHECK(kmip_agility_key(on.client, on.guard, "c-common-pool", &found, NULL, NULL) == KMIP_STATUS_OK);
    CHECK(strcmp(found.unique_identifier.text, to.done.unique_identifier.text) == 0);
    kmip_agility_step_free(&found);
    kmip_agility_step_free(&to.done);

    /* What the library refuses, and what the server does. */
    to.over = false;
    task.kind = KMIP_AGILITY_TASK_KEY;
    task.name = "c-common-not-there";
    wait_for(kmip_agility_run_async(pool, on.guard, &task, &async, NULL), &to);
    CHECK(to.status == KMIP_AGILITY_STATUS_NOT_FOUND && to.agility_status == to.status &&
          to.sending == KMIP_STATUS_OK);
    kmip_agility_step_free(&to.done);
    to.over = false;
    kmip_agility_renewal renewal = KMIP_AGILITY_RENEWAL_INIT;
    renewal.certificate.text = "not-there";
    kmip_error *error = NULL;
    kmip_agility_error *agility_error = NULL;
    kmip_agility_step renewed = KMIP_AGILITY_STEP_INIT;
    const kmip_status with_the_client =
        kmip_agility_renew_certificate(on.client, &renewal, &renewed, &agility_error, &error);
    kmip_agility_step_free(&renewed);
    wait_for(kmip_agility_renew_certificate_async(pool, &renewal, &async, NULL), &to);
    CHECK(to.status == with_the_client && to.status != KMIP_STATUS_OK);
    CHECK((to.agility_status == KMIP_STATUS_OK) == (agility_error == NULL));
    CHECK((to.sending == KMIP_STATUS_OK) == (error == NULL));
    kmip_error_free(error);
    kmip_agility_error_free(agility_error);

    /* Mistakes: nothing is called. */
    to.over = false;
    CHECK(kmip_agility_run_async(NULL, on.guard, &task, &async, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(kmip_agility_run_async(pool, on.guard, NULL, &async, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
    kmip_agility_async mute = {0};
    CHECK(kmip_agility_run_async(pool, on.guard, &task, &mute, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
    task.name = NULL;
    CHECK(kmip_agility_run_async(pool, on.guard, &task, &async, &agility_error) != KMIP_STATUS_OK);
    kmip_agility_error_free(agility_error);
    CHECK(!to.over);
    kmip_agility_created_free(&old);
    kmip_async_pool_free(pool);
}

/* Stops as soon as there is a request after the Re-key. */
static bool after_the_re_key(void *user)
{
    return --((struct ended *)user)->before < 0;
}

static void common_agility_cancelled_rotation_keeps_the_new_key(struct connected on)
{
    kmip_agility_created old = make(on, "dek", "c-common-stop");
    kmip_agility_task task = KMIP_AGILITY_TASK_INIT;
    task.kind = KMIP_AGILITY_TASK_ROTATE;
    task.recipe = "dek";
    task.name = "c-common-stop";
    /* How many requests there are until the Re-key, which is one. */
    kmip_agility_steps *steps = NULL;
    kmip_agility_step step = KMIP_AGILITY_STEP_INIT;
    struct ended to = {0};
    CHECK(kmip_agility_guard_start(on.guard, &task, KMIP_VERSION_2_1, &steps, NULL) == KMIP_STATUS_OK);
    CHECK(kmip_agility_steps_next(steps, &step, NULL) == KMIP_STATUS_OK);
    while (step.operation != 0 && step.operation != KMIP_OPERATION_RE_KEY && to.before < 10) {
        kmip_error *error = NULL;
        CHECK(kmip_agility_exchange_(on.client, steps, &step, &error) == KMIP_STATUS_OK);
        kmip_error_free(error);
        kmip_agility_step_free(&step);
        CHECK(kmip_agility_steps_next(steps, &step, NULL) == KMIP_STATUS_OK);
        to.before++;
    }
    CHECK(step.operation == KMIP_OPERATION_RE_KEY);
    kmip_agility_step_free(&step);
    kmip_agility_steps_free(steps);

    to.before++;
    kmip_async_pool *pool = pool_of_the_server("KMIP_TEST_PORT");
    kmip_agility_async async = {.completion = on_end, .user = &to, .stopped = after_the_re_key};
    wait_for(kmip_agility_run_async(pool, on.guard, &task, &async, NULL), &to);
    CHECK(to.status == KMIP_STATUS_OK && to.done.problems > 0);
    CHECK(to.done.unique_identifier.text != NULL &&
          strcmp(to.done.unique_identifier.text, old.unique_identifier.text) != 0);
    CHECK(to.done.json != NULL && strstr(to.done.json, "the task was cancelled") != NULL);
    kmip_agility_step_free(&to.done);
    kmip_async_pool_free(pool);
    kmip_agility_created_free(&old);
}

/* The recipe of a pair that signs, of `algorithm`. */
#define SIGNS_WITH(algorithm)                                                 \
    "format: 1\nname: orders\nrecipes:\n  signing:\n    object_type: Key Pair\n" \
    "    attributes: {Cryptographic Algorithm: " algorithm ", Cryptographic Length: 256}\n" \
    "    private_key_attributes: {Cryptographic Usage Mask: [Sign]}\n"           \
    "    public_key_attributes: {Cryptographic Usage Mask: [Verify]}\n"

/* A pair of ECDSA, whose recipe says Ed25519 since. */
static kmip_agility_created of_before(struct connected on, const char *name)
{
    put_in_force(on.guard, SIGNS_WITH("ECDSA"));
    const kmip_agility_created old = make(on, "signing", name);
    put_in_force(on.guard, SIGNS_WITH("Ed25519"));
    return old;
}

static bool leads_to(struct connected on, const char *name, kmip_id id)
{
    kmip_agility_step key = KMIP_AGILITY_STEP_INIT;
    CHECK(kmip_agility_key(on.client, on.guard, name, &key, NULL, NULL) == KMIP_STATUS_OK);
    const bool same = key.unique_identifier.text != NULL && strcmp(key.unique_identifier.text, id.text) == 0;
    kmip_agility_step_free(&key);
    return same;
}

static void common_agility_migration_plan_changes_nothing(struct connected on)
{
    const char *const name = "c-common-plan";
    kmip_agility_created old = of_before(on, name);
    kmip_agility_task task = KMIP_AGILITY_TASK_INIT;
    task.kind = KMIP_AGILITY_TASK_PLAN_MIGRATION;
    task.recipe = "signing";
    task.name = name;
    kmip_agility_steps *steps = NULL;
    kmip_agility_step step = KMIP_AGILITY_STEP_INIT;
    CHECK(kmip_agility_guard_start(on.guard, &task, KMIP_VERSION_2_1, &steps, NULL) == KMIP_STATUS_OK);
    int requests = 0;
    kmip_status status = kmip_agility_steps_next(steps, &step, NULL);
    while (status == KMIP_STATUS_OK && step.operation != 0) {
        requests++;
        CHECK(step.operation == KMIP_OPERATION_LOCATE ||
              step.operation == KMIP_OPERATION_GET_ATTRIBUTES);
        kmip_error *error = NULL;
        CHECK(kmip_agility_exchange_(on.client, steps, &step, &error) == KMIP_STATUS_OK);
        kmip_error_free(error);
        kmip_agility_step_free(&step);
        status = kmip_agility_steps_next(steps, &step, NULL);
    }
    CHECK(status == KMIP_STATUS_OK && step.json != NULL && step.unique_identifier.text == NULL);
    char replaced[256];
    snprintf(replaced, sizeof replaced,
             "\"replaced\":{\"algorithm\":6,\"length\":256,\"state\":2,"
             "\"unique_identifier\":\"%s\",\"unique_identifier_kind\":0,\"usage\":1}",
             old.unique_identifier.text);
    const char *const says[] = {
        replaced,
        "\"replacement\":{\"algorithm\":55,\"length\":256,\"state\":null,"
        "\"unique_identifier\":null,\"unique_identifier_kind\":null,\"usage\":1}",
        "\"replaced_public\":{",
        "\"goes_on\":false",
        "\"certificates\":[]",
        "\"other_operation\":0",
        "\"trial\":true",
        "the key named \\\"c-common-plan\\\" would be replaced",
    };
    for (size_t index = 0; step.json != NULL && index < sizeof says / sizeof says[0]; index++) {
        if (strstr(step.json, says[index]) == NULL) {
            fprintf(stderr, "%s is not in %s\n", says[index], step.json);
            failures++;
        }
    }
    kmip_agility_step_free(&step);
    kmip_agility_steps_free(steps);
    /* Again, and the last request fails. */
    CHECK(kmip_agility_guard_start(on.guard, &task, KMIP_VERSION_2_1, &steps, NULL) == KMIP_STATUS_OK);
    status = kmip_agility_steps_next(steps, &step, NULL);
    while (status == KMIP_STATUS_OK && step.operation != 0) {
        kmip_error *error = NULL;
        if (--requests == 0) {
            kmip_agility_failure why = KMIP_AGILITY_FAILURE_INIT;
            why.message = "no object";
            kmip_agility_steps_answer(steps, NULL, 0, &why);
        } else {
            CHECK(kmip_agility_exchange_(on.client, steps, &step, &error) == KMIP_STATUS_OK);
        }
        kmip_error_free(error);
        kmip_agility_step_free(&step);
        status = kmip_agility_steps_next(steps, &step, NULL);
    }
    CHECK(status == KMIP_STATUS_OK && step.json != NULL);
    CHECK(strstr(step.json, "\"certificates\":null") != NULL && strstr(step.json, replaced) != NULL);
    CHECK(strstr(step.json, "\"trial\":true") != NULL);
    kmip_agility_step_free(&step);
    kmip_agility_steps_free(steps);
    CHECK(leads_to(on, name, old.unique_identifier));
    CHECK(kmip_agility_migrate(on.client, on.guard, "signing", name, &step, NULL, NULL) == KMIP_STATUS_OK);
    CHECK(step.unique_identifier.text != NULL && step.problems == 0);
    kmip_agility_step_free(&step);
    CHECK(kmip_agility_plan_migration(on.client, on.guard, "signing", name, &step, NULL, NULL)
          == KMIP_STATUS_OK);
    CHECK(step.json == NULL);
    kmip_agility_step_free(&step);
    kmip_agility_created_free(&old);
    put_in_force(on.guard, DEK);
}

static struct connected trial_on;

static void trial_of_the_new_pair(const row *row)
{
    const struct connected on = trial_on;
    const char *const how = row->field[0];
    char name[FIELD + 32];
    snprintf(name, sizeof name, "c-common-trial-%s", how);
    kmip_agility_created old = of_before(on, name);
    kmip_agility_task task = KMIP_AGILITY_TASK_INIT;
    task.kind = KMIP_AGILITY_TASK_MIGRATE;
    task.recipe = "signing";
    task.name = name;
    task.options = strcmp(how, "off") == 0 ? KMIP_AGILITY_OPTION_WITHOUT_TRIAL : 0;
    kmip_agility_steps *steps = NULL;
    kmip_agility_step step = KMIP_AGILITY_STEP_INIT;
    kmip_agility_step first = KMIP_AGILITY_STEP_INIT;
    int tried = 0;
    CHECK(kmip_agility_guard_start(on.guard, &task, KMIP_VERSION_2_1, &steps, NULL) == KMIP_STATUS_OK);
    kmip_status status = kmip_agility_steps_next(steps, &step, NULL);
    while (status == KMIP_STATUS_OK && step.operation != 0) {
        const bool verifies = step.operation == KMIP_OPERATION_SIGNATURE_VERIFY;
        tried += verifies || step.operation == KMIP_OPERATION_SIGN;
        if (step.operation == KMIP_OPERATION_SIGN && strcmp(how, "fails") == 0) {
            kmip_agility_failure why = KMIP_AGILITY_FAILURE_INIT;
            why.message = "not today";
            kmip_agility_steps_answer(steps, NULL, 0, &why);
        } else {
            /* The same request has the same answer. */
            const bool again = verifies && first.operation != 0 && strcmp(how, "same") == 0;
            kmip_error *error = NULL;
            CHECK(kmip_agility_exchange_(on.client, steps, again ? &first : &step, &error)
                  == KMIP_STATUS_OK);
            kmip_error_free(error);
        }
        if (verifies && first.operation == 0) {
            first = step;
        } else {
            kmip_agility_step_free(&step);
        }
        status = kmip_agility_steps_next(steps, &step, NULL);
    }
    CHECK(status == KMIP_STATUS_OK && tried == atoi(row->field[2]));
    const bool well = strcmp(row->field[1], "none") == 0;
    const uint32_t trial = strcmp(row->field[1], "not-tried") == 0 ? KMIP_AGILITY_PROBLEM_NOT_TRIED
                                                                  : KMIP_AGILITY_PROBLEM_WRONG_ANSWER;
    CHECK(step.problems == (well ? 0 : trial | KMIP_AGILITY_PROBLEM_NAME_NOT_MOVED));
    CHECK(leads_to(on, name, old.unique_identifier) == !well);
    kmip_agility_step_free(&first);
    kmip_agility_step_free(&step);
    kmip_agility_steps_free(steps);
    kmip_agility_created_free(&old);
}

static void common_agility_migration_tries_the_new_pair(struct connected on)
{
    trial_on = on;
    rows("agility_migration_tries_the_new_pair", trial_of_the_new_pair);
    kmip_agility_step migrated = KMIP_AGILITY_STEP_INIT;
    CHECK(kmip_agility_migrate_with(on.client, on.guard, "signing", "nobody", 1, &migrated, NULL, NULL)
          == KMIP_STATUS_INVALID_ARGUMENT);
    kmip_agility_step_free(&migrated);
    put_in_force(on.guard, DEK);
}

static void common_agility_step_that_is_sent_once(struct connected on)
{
    kmip_agility_created old = make(on, "dek", "c-common-sent-once");
    kmip_agility_task task = KMIP_AGILITY_TASK_INIT;
    task.kind = KMIP_AGILITY_TASK_ROTATE;
    task.recipe = "dek";
    task.name = "c-common-sent-once";
    kmip_agility_steps *steps = NULL;
    kmip_agility_step step = KMIP_AGILITY_STEP_INIT;
    int rekeys = 0;
    CHECK(kmip_agility_guard_start(on.guard, &task, KMIP_VERSION_2_1, &steps, NULL) == KMIP_STATUS_OK);
    kmip_status status = kmip_agility_steps_next(steps, &step, NULL);
    while (status == KMIP_STATUS_OK && step.operation != 0) {
        const bool reads = step.operation == KMIP_OPERATION_LOCATE ||
                           step.operation == KMIP_OPERATION_GET_ATTRIBUTES;
        CHECK(step.send_once == !reads);
        rekeys += step.operation == KMIP_OPERATION_RE_KEY;
        kmip_error *error = NULL;
        CHECK(kmip_agility_exchange_(on.client, steps, &step, &error) == KMIP_STATUS_OK);
        kmip_error_free(error);
        kmip_agility_step_free(&step);
        status = kmip_agility_steps_next(steps, &step, NULL);
    }
    CHECK(status == KMIP_STATUS_OK && rekeys == 1);
    kmip_agility_step_free(&step);
    kmip_agility_steps_free(steps);
    kmip_agility_created_free(&old);
}

static void common_agility_cancelled_check_ends_its_request(void)
{
    kmip_async_reply *_Atomic kept = NULL;
    kmip_async_transport transport = KMIP_ASYNC_TRANSPORT_INIT;
    transport.user = &kept;
    transport.exchange = keep;
    kmip_async_pool *pool = NULL;
    CHECK(kmip_async_pool_over(&transport, KMIP_VERSION_2_1, &pool, NULL) == KMIP_STATUS_OK);
    struct ended to = {0};
    kmip_agility_async async = {.completion = on_end, .user = &to, .stopped = to_stop};
    const kmip_status began = kmip_agility_inventory_async(pool, NULL, NULL, &async, NULL);
    CHECK(began == KMIP_STATUS_OK);
    while (began == KMIP_STATUS_OK && kept == NULL) {
    }
    CHECK(kmip_async_pool_cancel(pool, &async) == 1);
    wait_for(began, &to);
    CHECK(to.status == KMIP_STATUS_CANCELLED && to.sending == KMIP_STATUS_CANCELLED &&
          !to.nothing_was_sent && to.done.json == NULL);
    /* Stopped before its first request, nothing is sent. */
    kmip_async_reply *const first = kept;
    kept = NULL;
    to.over = false;
    to.stop = true;
    wait_for(kmip_agility_inventory_async(pool, NULL, NULL, &async, NULL), &to);
    CHECK(to.status == KMIP_STATUS_CANCELLED && to.sending == KMIP_STATUS_OK && kept == NULL);
    kmip_async_pool_free(pool);
    kmip_async_reply_fail(first, "too late");
}

/* An array of signers with none in it is refused; null asks for no signature. */
static void common_agility_empty_list_of_signers(void)
{
    const kmip_agility_trusted_key *const none[] = {NULL};
    for (int given = 0; given < 2; given++) {
        const kmip_agility_trusted_key *const *keys = given ? none : NULL;
        kmip_status expected = given ? KMIP_STATUS_INVALID_ARGUMENT : KMIP_STATUS_OK;
        kmip_agility_error *error = NULL;

        kmip_agility_store_options how = KMIP_AGILITY_STORE_OPTIONS_INIT;
        how.signed_by = keys;
        kmip_agility_source *source = NULL;
        kmip_agility_store *store = NULL;
        CHECK(kmip_agility_source_folder(".", &source, NULL) == KMIP_STATUS_OK);
        CHECK(kmip_agility_store_new(source, &how, &store, &error) == expected);
        CHECK((store == NULL) == (given == 1));
        CHECK(!given || strstr(kmip_agility_error_message(error), "trusted keys has none") != NULL);
        kmip_agility_error_free(error);
        kmip_agility_store_free(store);

        kmip_agility_strings *found = NULL;
        CHECK(kmip_agility_validate(".", NULL, keys, 0, NULL, &found, NULL) == expected);
        kmip_agility_strings_free(found);

        /* Without a certificate it does not start either: it is the reason that counts. */
        kmip_agility_central_options options = KMIP_AGILITY_CENTRAL_OPTIONS_INIT;
        options.folder = ".";
        options.signed_by = keys;
        kmip_agility_central *central = NULL;
        error = NULL;
        CHECK(kmip_agility_central_start(&options, &central, &error)
              == KMIP_STATUS_INVALID_ARGUMENT);
        CHECK(central == NULL);
        const char *why = kmip_agility_error_message(error);
        CHECK((strstr(why, "trusted keys has none") != NULL) == (given == 1));
        kmip_agility_error_free(error);
    }
}

/* The text of the file the variable `name` names, in `into`. */
static void text_of(const char *name, char into[FIELD * 2])
{
    FILE *file = fopen(getenv(name), "rb");
    CHECK(file != NULL);
    into[file == NULL ? 0 : fread(into, 1, FIELD * 2 - 1, file)] = '\0';
    if (file != NULL) {
        fclose(file);
    }
}

/* The keys `one` and `two`. */
static kmip_agility_signing_key *signers[2];
static const kmip_agility_trusted_key *trusted_keys[2];

/* Whether a new store that trusted_keys `one` or not, and `two`, takes the policy of
 * `serial` that the key `signer` signed. */
static bool takes(bool both, int signer, const char *serial)
{
    char path[FIELD], serials[FIELD], text[FIELD];
    snprintf(path, sizeof path, "%s/orders.yaml", getenv("KMIP_TEST_FOLDER"));
    snprintf(serials, sizeof serials, "%s/serials.json", getenv("KMIP_TEST_FOLDER"));
    snprintf(text, sizeof text, "format: 1\nname: orders\nserial: %s\n", serial);
    char *written = NULL;
    CHECK(kmip_agility_signing_key_sign(signers[signer], text, &written, NULL) == KMIP_STATUS_OK);
    FILE *file = fopen(path, "wb");
    CHECK(file != NULL && written != NULL);
    if (file == NULL || written == NULL) {
        return false;
    }
    fputs(written, file);
    fclose(file);
    kmip_agility_string_free(written);

    kmip_agility_store_options options = KMIP_AGILITY_STORE_OPTIONS_INIT;
    options.signed_by = both ? trusted_keys : trusted_keys + 1;
    options.signed_by_count = both ? 2 : 1;
    options.remember_serials = serials;
    kmip_agility_source *source = NULL;
    kmip_agility_store *store = NULL;
    kmip_agility_guard *guard = NULL;
    kmip_agility_error *error = NULL;
    CHECK(kmip_agility_source_folder(getenv("KMIP_TEST_FOLDER"), &source, NULL) == KMIP_STATUS_OK);
    CHECK(kmip_agility_store_new(source, &options, &store, NULL) == KMIP_STATUS_OK);
    const kmip_status status =
        kmip_agility_store_guard(store, KMIP_AGILITY_MODE_ENFORCE, &guard, &error);
    if (status != KMIP_STATUS_OK) {
        CHECK(status == KMIP_AGILITY_STATUS_INVALID_POLICY);
        CHECK(strstr(kmip_agility_error_message(error), "older than the version") != NULL);
    }
    kmip_agility_error_free(error);
    kmip_agility_guard_free(guard);
    kmip_agility_store_free(store);
    return status == KMIP_STATUS_OK;
}

static void after_the_first(const row *row)
{
    const bool both = strcmp(row->field[0], "both") == 0;
    const int signer = strcmp(row->field[1], "two") == 0;
    CHECK(takes(both, signer, row->field[2]) == (strcmp(row->field[3], "taken") == 0));
}

static void signed_by_an_older_version(const row *row)
{
    uint8_t pem[FIELD], text[FIELD];
    const size_t len = unhex(row->field[0], pem);
    unhex(row->field[1], text);
    kmip_agility_trusted_key *trusted = NULL;
    kmip_agility_policy *policy = NULL;
    CHECK(kmip_agility_trusted_key_from_pem(pem, len, &trusted, NULL) == KMIP_STATUS_OK);
    CHECK(kmip_agility_policy_from_signed_yaml(
              (const char *)text, (const kmip_agility_trusted_key *const *)&trusted, 1, &policy,
              NULL) == KMIP_STATUS_OK);
    CHECK(policy != NULL && strcmp(kmip_agility_policy_name(policy), "payments") == 0);
    kmip_agility_policy_free(policy);
    kmip_agility_trusted_key_free(trusted);
}

static void common_agility_policy_signed_by_an_older_version(void)
{
    rows("agility_policy_signed_by_an_older_version", signed_by_an_older_version);
}

static void common_agility_serials_of_each_key(void)
{
    static const char *const names[2][2] = {
        {"KMIP_TEST_SIGNING_KEY", "KMIP_TEST_TRUSTED_KEY"},
        {"KMIP_TEST_OTHER_SIGNING_KEY", "KMIP_TEST_OTHER_TRUSTED_KEY"},
    };
    kmip_agility_trusted_key *trusted[2] = {NULL, NULL};
    for (int key = 0; key < 2; key++) {
        char pem[FIELD * 2];
        text_of(names[key][0], pem);
        CHECK(kmip_agility_signing_key_from_pem((const uint8_t *)pem, strlen(pem), &signers[key], NULL)
              == KMIP_STATUS_OK);
        text_of(names[key][1], pem);
        CHECK(kmip_agility_trusted_key_from_pem((const uint8_t *)pem, strlen(pem), &trusted[key],
                                                NULL) == KMIP_STATUS_OK);
        trusted_keys[key] = trusted[key];
    }
    CHECK(takes(true, 1, "2"));
    CHECK(takes(true, 0, "9"));
    rows("agility_serials_of_each_key", after_the_first);
    for (int key = 0; key < 2; key++) {
        kmip_agility_signing_key_free(signers[key]);
        kmip_agility_trusted_key_free(trusted[key]);
    }
}

/* A structure of Cryptographic Parameters of `mode`, in TTLV. */
static kmip_buffer parameters_of(uint32_t mode)
{
    static const int32_t tag_length = 16;
    static const bool random_iv = true;
    kmip_cryptographic_parameters fields = KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT;
    fields.block_cipher_mode = mode;
    fields.tag_length = mode == KMIP_BLOCK_CIPHER_MODE_GCM ? &tag_length : NULL;
    fields.random_iv = &random_iv;
    kmip_item *item = kmip_item_cryptographic_parameters(&fields);
    kmip_buffer encoded = KMIP_BUFFER_INIT;
    CHECK(kmip_item_encode(item, KMIP_ENCODING_TTLV, NULL, &encoded, NULL) == KMIP_STATUS_OK);
    kmip_item_free(item);
    return encoded;
}

static struct connected old_keys_on;
static kmip_agility_encrypted encrypted_by_the_old;
static kmip_id another_key;
static const kmip_item *with_gcm;

static void encrypted_again(const row *row)
{
    const bool other = strcmp(row->field[0], "other") == 0;
    const bool ctr = strcmp(row->field[1], "ctr") == 0;
    const kmip_bytes none = {NULL, 0};
    kmip_buffer stream = parameters_of(KMIP_BLOCK_CIPHER_MODE_CTR);
    kmip_agility_encrypted data = encrypted_by_the_old;
    if (other) {
        data.unique_identifier = another_key;
    }
    if (ctr) {
        data.cryptographic_parameters = (kmip_bytes){stream.data, stream.len};
        data.authenticated_encryption_tag = none;
    }
    if (strcmp(row->field[1], "cut") == 0) {
        data.authenticated_encryption_tag.len = 12;
    }
    kmip_agility_old_key key = KMIP_AGILITY_OLD_KEY_INIT;
    key.unique_identifier = strcmp(row->field[2], "other") == 0
        ? another_key
        : encrypted_by_the_old.unique_identifier;
    key.cryptographic_parameters = encrypted_by_the_old.cryptographic_parameters;
    const kmip_agility_old_key *const keys[] = {&key};
    const size_t count = strcmp(row->field[2], "none") != 0;
    kmip_agility_step moved = KMIP_AGILITY_STEP_INIT;
    kmip_agility_error *why = NULL;
    kmip_error *error = NULL;
    const kmip_status status = kmip_agility_reencrypt_with_old_keys(
        old_keys_on.client, old_keys_on.guard, "dek", "c-common-old-keys", &data, with_gcm, 0,
        count != 0 ? keys : NULL, count, &moved, &why, &error);
    if (strcmp(row->field[3], "done") == 0) {
        CHECK(status == KMIP_STATUS_OK && moved.encrypted != NULL);
    } else {
        CHECK(status == KMIP_STATUS_REFUSED && moved.encrypted == NULL);
        CHECK(strstr(kmip_agility_error_message(why), "the data is not decrypted") != NULL);
    }
    kmip_agility_error_free(why);
    kmip_error_free(error);
    kmip_agility_step_free(&moved);
    kmip_buffer_free(&stream);
}

/* The ports of the servers of the lines of a case, and the next of them. */
static const char *once_ports;

static void next_port(char port[FIELD])
{
    char *rest = NULL;
    snprintf(port, FIELD, "%lu", strtoul(once_ports, &rest, 10));
    once_ports = rest;
    CHECK(setenv("KMIP_TEST_ONCE_PORT", port, 1) == 0);
}

static kmip_async_pool *pool_that_retries(const char *port)
{
    kmip_options options = KMIP_OPTIONS_INIT;
    options.host = "localhost";
    options.port = (uint16_t)atoi(port);
    options.version = KMIP_VERSION_2_1;
    options.ca_file = getenv("KMIP_TEST_CA");
    options.certificate_file = getenv("KMIP_TEST_CERT");
    options.key_file = getenv("KMIP_TEST_KEY");
    const uint32_t also[] = {KMIP_OPERATION_RE_KEY, KMIP_OPERATION_DECRYPT, KMIP_OPERATION_ENCRYPT,
                             KMIP_OPERATION_CREATE};
    kmip_retry retry = KMIP_RETRY_INIT;
    retry.attempts = 2;
    retry.delay_ms = 1;
    retry.also = (kmip_u32_list){also, 4};
    options.retry = &retry;
    kmip_async_pool *pool = NULL;
    CHECK(kmip_async_pool_new(&options, 1, NULL, &pool, NULL) == KMIP_STATUS_OK);
    return pool;
}

static void asked_for_once(const row *row)
{
    char port[FIELD];
    next_port(port);
    struct connected on = connected("KMIP_TEST_ONCE_PORT", KMIP_VERSION_2_1, DEK, kmip_agility_hook);
    kmip_agility_created old = make(on, "dek", "c-common-once");
    kmip_async_pool *pool = pool_that_retries(port);
    kmip_agility_task task = KMIP_AGILITY_TASK_INIT;
    task.kind = KMIP_AGILITY_TASK_ROTATE;
    task.recipe = "dek";
    task.name = "c-common-once";
    struct ended to = {0};
    kmip_agility_async async = {.completion = on_end, .user = &to};
    wait_for(kmip_agility_run_async(pool, on.guard, &task, &async, NULL), &to);
    kmip_agility_step_free(&to.done);
    if (strcmp(row->field[1], "Decrypt") == 0) {
        CHECK(to.status == KMIP_STATUS_OK);
        const uint8_t iv[16] = {0};
        kmip_buffer ctr = parameters_of(KMIP_BLOCK_CIPHER_MODE_CTR);
        kmip_agility_encrypted kept = KMIP_AGILITY_ENCRYPTED_INIT;
        kept.unique_identifier = old.unique_identifier;
        kept.data = (kmip_bytes){(const uint8_t *)"a text", 6};
        kept.iv_counter_nonce = (kmip_bytes){iv, sizeof iv};
        kept.cryptographic_parameters = (kmip_bytes){ctr.data, ctr.len};
        kmip_agility_old_key key = KMIP_AGILITY_OLD_KEY_INIT;
        key.unique_identifier = old.unique_identifier;
        key.cryptographic_parameters = kept.cryptographic_parameters;
        const kmip_agility_old_key *const keys[] = {&key};
        task.kind = KMIP_AGILITY_TASK_REENCRYPT;
        task.encrypted = &kept;
        task.cryptographic_parameters = kept.cryptographic_parameters;
        task.old_keys = keys;
        task.old_keys_count = 1;
        to.over = false;
        wait_for(kmip_agility_run_async(pool, on.guard, &task, &async, NULL), &to);
        kmip_agility_step_free(&to.done);
        kmip_buffer_free(&ctr);
    }
    /* How many it was sent: tests/c.rs counts them. */
    CHECK(to.status == KMIP_STATUS_CONNECTION && to.sending == KMIP_STATUS_CONNECTION);
    kmip_async_pool_free(pool);
    kmip_agility_created_free(&old);
    disconnect(on);
}

static void common_agility_new_key_is_asked_for_once(void)
{
    once_ports = getenv("KMIP_TEST_ONCE_PORTS");
    rows("agility_new_key_is_asked_for_once", asked_for_once);
}

static kmip_status by_hand(kmip_client *client, kmip_agility_steps *steps, kmip_agility_step *step);

/* What a task gave, which is a key with nothing else left. */
static void is_key(const kmip_agility_step *found, kmip_id key, bool created)
{
    CHECK(found->unique_identifier.text != NULL &&
          (key.text == NULL || strcmp(found->unique_identifier.text, key.text) == 0));
    CHECK(found->created == created && found->left == NULL && found->left_count == 0);
}

static void common_agility_key_or_create_finds(struct connected on)
{
    kmip_agility_created key = make(on, "dek", "c-common-finds");
    kmip_agility_step found = KMIP_AGILITY_STEP_INIT;
    CHECK(kmip_agility_key_or_create(on.client, on.guard, "dek", "c-common-finds", &found, NULL,
                                     NULL) == KMIP_STATUS_OK);
    is_key(&found, key.unique_identifier, false);
    kmip_agility_step_free(&found);

    kmip_async_pool *pool = pool_of_the_server("KMIP_TEST_PORT");
    kmip_agility_task task = KMIP_AGILITY_TASK_INIT;
    task.kind = KMIP_AGILITY_TASK_KEY_OR_CREATE;
    task.recipe = "dek";
    task.name = "c-common-finds";
    struct ended to = {0};
    kmip_agility_async async = {.completion = on_end, .user = &to};
    wait_for(kmip_agility_run_async(pool, on.guard, &task, &async, NULL), &to);
    CHECK(to.status == KMIP_STATUS_OK);
    is_key(&to.done, key.unique_identifier, false);
    kmip_agility_step_free(&to.done);
    kmip_async_pool_free(pool);

    kmip_agility_steps *steps = NULL;
    CHECK(kmip_agility_guard_start(on.guard, &task, KMIP_VERSION_2_1, &steps, NULL) == KMIP_STATUS_OK);
    CHECK(kmip_agility_steps_next(steps, &found, NULL) == KMIP_STATUS_OK);
    CHECK(by_hand(on.client, steps, &found) == KMIP_STATUS_OK);
    is_key(&found, key.unique_identifier, false);
    kmip_agility_step_free(&found);
    kmip_agility_created_free(&key);
}

static void common_agility_key_or_create_makes(struct connected on)
{
    kmip_agility_step made = KMIP_AGILITY_STEP_INIT;
    kmip_agility_step found = KMIP_AGILITY_STEP_INIT;
    CHECK(kmip_agility_key_or_create(on.client, on.guard, "dek", "c-common-makes", &made, NULL,
                                     NULL) == KMIP_STATUS_OK);
    is_key(&made, (kmip_id){0}, true);
    /* By its name an Active one is found. */
    CHECK(kmip_agility_key(on.client, on.guard, "c-common-makes", &found, NULL, NULL)
          == KMIP_STATUS_OK);
    is_key(&found, made.unique_identifier, false);
    kmip_agility_step_free(&found);
    CHECK(kmip_agility_key_or_create(on.client, on.guard, "dek", "c-common-makes", &found, NULL,
                                     NULL) == KMIP_STATUS_OK);
    is_key(&found, made.unique_identifier, false);
    kmip_agility_step_free(&found);
    kmip_agility_step_free(&made);
}

static void common_agility_key_or_create_several(void)
{
    struct connected on = connected("KMIP_TEST_REPEATS_PORT", KMIP_VERSION_2_1, DEK, kmip_agility_hook);
    kmip_agility_created one = make(on, "dek", "c-common-several");
    kmip_agility_created two = make(on, "dek", "c-common-several");
    kmip_agility_step found = KMIP_AGILITY_STEP_INIT;
    kmip_agility_error *why = NULL;
    kmip_error *error = NULL;
    CHECK(kmip_agility_key_or_create(on.client, on.guard, "dek", "c-common-several", &found, &why,
                                     &error) == KMIP_AGILITY_STATUS_SEVERAL);
    const kmip_id *const first = kmip_agility_error_several(why, 0);
    const kmip_id *const second = kmip_agility_error_several(why, 1);
    CHECK(first != NULL && second != NULL && kmip_agility_error_several(why, 2) == NULL);
    if (first != NULL && second != NULL) {
        const bool in_order = strcmp(first->text, one.unique_identifier.text) == 0;
        CHECK(in_order || strcmp(first->text, two.unique_identifier.text) == 0);
        CHECK(strcmp(second->text, in_order ? two.unique_identifier.text
                                            : one.unique_identifier.text) == 0);
    }
    CHECK(kmip_agility_error_left(why, 0) == NULL && error == NULL);
    CHECK(kmip_agility_error_during(why) == 0 && kmip_agility_error_cause(why) == 0);
    kmip_agility_error_free(why);
    kmip_agility_created_free(&one);
    kmip_agility_created_free(&two);
    disconnect(on);
}

static void common_agility_key_or_create_during_a_migration(struct connected on)
{
    kmip_agility_created waits = make(on, "dek", "c-common-half-migrating");
    kmip_agility_step found = KMIP_AGILITY_STEP_INIT;
    kmip_agility_error *why = NULL;
    CHECK(kmip_agility_key_or_create(on.client, on.guard, "dek", "c-common-half", &found, &why, NULL)
          == KMIP_AGILITY_STATUS_UNFINISHED);
    const kmip_id *const waiting = kmip_agility_error_waiting(why, 0);
    CHECK(kmip_agility_error_named(why) == NULL && waiting != NULL &&
          strcmp(waiting->text, waits.unique_identifier.text) == 0);
    kmip_agility_error_free(why);
    CHECK(kmip_agility_key(on.client, on.guard, "c-common-half", &found, NULL, NULL)
          == KMIP_AGILITY_STATUS_NOT_FOUND);
    kmip_agility_created_free(&waits);
}

/* What an error had, which lives only while the task ends. */
struct stopped {
    struct ended ended;
    uint32_t during;
    bool may_repeat;
    size_t left;
    bool sure, has_object, is_named;
    uint32_t object_type;
};

static bool is_its_name(const kmip_left *left)
{
    return left->name != NULL && strcmp(left->name, "c-common-lost") == 0;
}

static void on_stop(void *user, kmip_status status, kmip_agility_step *done,
                    const kmip_agility_error *agility_error, const kmip_error *error)
{
    struct stopped *to = user;
    to->during = kmip_agility_error_during(agility_error);
    to->may_repeat = kmip_agility_error_may_repeat(agility_error);
    const kmip_left *const left = kmip_agility_error_left(agility_error, 0);
    if (left != NULL) {
        to->left = kmip_agility_error_left(agility_error, 1) == NULL ? 1 : 2;
        to->sure = left->sure;
        to->has_object = left->has_object && left->object.text != NULL;
        to->is_named = is_its_name(left);
        to->object_type = left->object_type;
    }
    on_end(&to->ended, status, done, agility_error, error);
}

static void common_agility_key_or_create_stopped(struct connected on)
{
    kmip_agility_task task = KMIP_AGILITY_TASK_INIT;
    task.kind = KMIP_AGILITY_TASK_KEY_OR_CREATE;
    task.recipe = "dek";
    task.name = "c-common-lost";
    struct stopped to = {0};
    to.ended.before = 6; /* five that look for the name, and the Create */
    kmip_async_pool *pool = pool_of_the_server("KMIP_TEST_PORT");
    kmip_agility_async async = {.completion = on_stop, .user = &to, .stopped = after_the_re_key};
    wait_for(kmip_agility_run_async(pool, on.guard, &task, &async, NULL), &to.ended);
    CHECK(to.ended.status == KMIP_AGILITY_STATUS_INTERRUPTED && to.ended.sending == KMIP_STATUS_OK);
    CHECK(to.may_repeat && to.left == 1 && to.sure && to.has_object && to.is_named);
    kmip_agility_step_free(&to.ended.done);
    kmip_async_pool_free(pool);
    kmip_agility_step found = KMIP_AGILITY_STEP_INIT;
    CHECK(kmip_agility_key_or_create(on.client, on.guard, "dek", "c-common-lost", &found, NULL, NULL)
          == KMIP_STATUS_OK);
    is_key(&found, (kmip_id){0}, false);
    kmip_agility_step_free(&found);
}

static void at_once(const row *row)
{
    const bool once = strcmp(row->field[0], "once") == 0;
    struct connected on = connected(once ? "KMIP_TEST_PORT" : "KMIP_TEST_REPEATS_PORT",
                                    KMIP_VERSION_2_1, DEK, kmip_agility_hook);
    kmip_agility_task task = KMIP_AGILITY_TASK_INIT;
    task.kind = KMIP_AGILITY_TASK_KEY_OR_CREATE;
    task.recipe = "dek";
    task.name = "c-common-at-once";
    kmip_agility_steps *steps[2] = {NULL, NULL};
    kmip_agility_step step[2] = {KMIP_AGILITY_STEP_INIT, KMIP_AGILITY_STEP_INIT};
    kmip_agility_error *why[2] = {NULL, NULL};
    kmip_status status[2];
    for (int at = 0; at < 2; at++) {
        CHECK(kmip_agility_guard_start(on.guard, &task, KMIP_VERSION_2_1, &steps[at], NULL)
              == KMIP_STATUS_OK);
        status[at] = kmip_agility_steps_next(steps[at], &step[at], &why[at]);
    }
    for (bool going = true; going;) {
        going = false;
        for (int at = 0; at < 2; at++) {
            if (status[at] != KMIP_STATUS_OK || step[at].operation == 0) {
                continue;
            }
            kmip_error *error = NULL; /* the name that the other gave first */
            kmip_agility_exchange_(on.client, steps[at], &step[at], &error);
            kmip_error_free(error);
            kmip_agility_step_free(&step[at]);
            status[at] = kmip_agility_steps_next(steps[at], &step[at], &why[at]);
            going = true;
        }
    }
    if (once) {
        CHECK(status[0] == KMIP_STATUS_OK && status[1] == KMIP_STATUS_OK);
        is_key(&step[0], step[1].unique_identifier, !step[1].created);
        is_key(&step[1], step[0].unique_identifier, step[1].created);
    } else {
        const kmip_left *const one = kmip_agility_error_left(why[0], 0);
        const kmip_left *const other = kmip_agility_error_left(why[1], 0);
        CHECK(one != NULL && one->sure && other != NULL && other->sure);
        for (int at = 0; one != NULL && other != NULL && at < 2; at++) {
            CHECK(status[at] == KMIP_AGILITY_STATUS_SEVERAL);
            const kmip_id *const first = kmip_agility_error_several(why[at], 0);
            const kmip_id *const second = kmip_agility_error_several(why[at], 1);
            CHECK(first != NULL && second != NULL && kmip_agility_error_several(why[at], 2) == NULL);
            CHECK(kmip_agility_error_left(why[at], 1) == NULL);
            if (first != NULL && second != NULL) {
                const bool in_order = strcmp(first->text, one->object.text) == 0;
                CHECK(strcmp(first->text, (in_order ? one : other)->object.text) == 0);
                CHECK(strcmp(second->text, (in_order ? other : one)->object.text) == 0);
                CHECK(strcmp(first->text, second->text) != 0);
            }
        }
    }
    for (int at = 0; at < 2; at++) {
        kmip_agility_error_free(why[at]);
        kmip_agility_step_free(&step[at]);
        kmip_agility_steps_free(steps[at]);
    }
    disconnect(on);
}

static void common_agility_key_or_create_at_once(void)
{
    rows("agility_key_or_create_at_once", at_once);
}

/* The hook of the guard, once the server had time to close the connection. */
static void late_hook(void *guard, const uint8_t *message, size_t len, kmip_verdict *verdict)
{
    nanosleep(&(struct timespec){.tv_nsec = 50000000}, NULL);
    kmip_agility_hook(guard, message, len, verdict);
}

/* Of no case: the connection is closed after the key was read, and it is read again on the
 * next one before it is replaced. tests/c.rs looks at what was sent. */
static void a_key_is_read_again_where_it_is_replaced(void)
{
    struct connected on = connected("KMIP_TEST_LOOKS_PORT", KMIP_VERSION_2_1, DEK, late_hook);
    kmip_agility_created old = make(on, "dek", "c-looks");
    kmip_agility_step done = KMIP_AGILITY_STEP_INIT;
    CHECK(kmip_agility_rotate(on.client, on.guard, "dek", "c-looks", NULL, &done, NULL, NULL)
          == KMIP_STATUS_OK);
    CHECK(done.problems == 0);
    kmip_agility_step_free(&done);
    kmip_agility_created_free(&old);
    disconnect(on);
}

/* Whether it is done with the client, and not over the pool. */
static bool with_the_client;

static void after_a_lost_answer(const row *row)
{
    char port[FIELD];
    next_port(port);
    struct connected on = connected("KMIP_TEST_ONCE_PORT", KMIP_VERSION_2_1, DEK, kmip_agility_hook);
    kmip_async_pool *pool = pool_that_retries(port);
    kmip_agility_task task = KMIP_AGILITY_TASK_INIT;
    task.kind = KMIP_AGILITY_TASK_KEY_OR_CREATE;
    task.recipe = "dek";
    task.name = "c-common-lost";
    struct stopped to = {0};
    kmip_agility_async async = {.completion = on_stop, .user = &to};
    if (with_the_client) {
        kmip_agility_step found = KMIP_AGILITY_STEP_INIT;
        kmip_agility_error *why = NULL;
        kmip_error *error = NULL;
        const kmip_status status =
            kmip_agility_run(on.client, on.guard, &task, &found, &why, &error);
        on_stop(&to, status, &found, why, error);
        kmip_agility_error_free(why);
        kmip_error_free(error);
    } else {
        wait_for(kmip_agility_run_async(pool, on.guard, &task, &async, NULL), &to.ended);
    }
    const kmip_agility_step *const done = &to.ended.done;
    if (strcmp(row->field[1], "found") == 0) {
        CHECK(to.ended.status == KMIP_STATUS_OK && done->unique_identifier.text != NULL);
        CHECK(!done->created && done->left_count == 1);
        CHECK(done->left != NULL && is_its_name(done->left) && !done->left->has_object &&
              !done->left->sure);
    } else if (strcmp(row->field[1], "refused") == 0) {
        CHECK(to.ended.status == KMIP_STATUS_SERVER && to.ended.sending == KMIP_STATUS_SERVER);
        CHECK(to.left == 0 && to.ended.agility_status == KMIP_STATUS_OK);
    } else {
        CHECK(to.ended.status == KMIP_AGILITY_STATUS_INTERRUPTED);
        CHECK(to.ended.sending == KMIP_STATUS_CONNECTION);
        CHECK(to.during == (uint32_t)atoi(row->field[2]) && to.left == 1);
        CHECK(to.sure == (strcmp(row->field[3], "yes") == 0) && to.has_object == to.sure);
        CHECK(to.may_repeat == (strcmp(row->field[4], "yes") == 0));
        CHECK(to.is_named && to.object_type == KMIP_OBJECT_TYPE_SYMMETRIC_KEY);
    }
    kmip_agility_step_free(&to.ended.done);
    kmip_async_pool_free(pool);
    disconnect(on);
}

static void common_agility_key_or_create_after_a_lost_answer(void)
{
    once_ports = getenv("KMIP_TEST_KEY_PORTS");
    rows("agility_key_or_create_after_a_lost_answer", after_a_lost_answer);
    with_the_client = true;
    rows("agility_key_or_create_after_a_lost_answer", after_a_lost_answer);
}

static void common_agility_old_keys_of_a_reencryption(struct connected on)
{
    kmip_agility_created old = make(on, "dek", "c-common-old-keys");
    kmip_agility_created other = make(on, "dek", "c-common-another");
    kmip_buffer gcm = parameters_of(KMIP_BLOCK_CIPHER_MODE_GCM);
    kmip_item *parameters = NULL;
    CHECK(kmip_item_decode(KMIP_ENCODING_TTLV, gcm.data, gcm.len, NULL, &parameters, NULL)
          == KMIP_STATUS_OK);
    kmip_encrypt_request encrypt = KMIP_ENCRYPT_REQUEST_INIT;
    encrypt.unique_identifier = old.unique_identifier;
    encrypt.data.data = (const uint8_t *)"a text";
    encrypt.data.len = 6;
    encrypt.cryptographic_parameters = parameters;
    encrypt.iv_counter_nonce = (kmip_bytes){(const uint8_t *)"twelve bytes", 12};
    kmip_encrypt_response response = KMIP_ENCRYPT_RESPONSE_INIT;
    CHECK(kmip_encrypt(on.client, &encrypt, &response, NULL) == KMIP_STATUS_OK);
    kmip_agility_encrypted kept = KMIP_AGILITY_ENCRYPTED_INIT;
    kept.unique_identifier = old.unique_identifier;
    kept.data = response.data;
    kept.iv_counter_nonce = response.iv_counter_nonce;
    kept.authenticated_encryption_tag = response.authenticated_encryption_tag;
    kept.cryptographic_parameters = (kmip_bytes){gcm.data, gcm.len};

    static const char longer[] =
        "format: 1\nname: orders\nrecipes:\n  dek:\n    object_type: Symmetric Key\n"
        "    attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 192}\n";
    put_in_force(on.guard, longer);
    kmip_agility_step migrated = KMIP_AGILITY_STEP_INIT;
    CHECK(kmip_agility_migrate(on.client, on.guard, "dek", "c-common-old-keys", &migrated, NULL,
                               NULL) == KMIP_STATUS_OK);
    CHECK(migrated.problems == 0 && migrated.unique_identifier.text != NULL);
    kmip_agility_step_free(&migrated);
    old_keys_on = on;
    encrypted_by_the_old = kept;
    another_key = other.unique_identifier;
    with_gcm = parameters;
    rows("agility_old_keys_of_a_reencryption", encrypted_again);

    /* Over the pool too, where the two requests go in one message. */
    kmip_async_pool *pool = pool_of_the_server("KMIP_TEST_PORT");
    kmip_agility_task task = KMIP_AGILITY_TASK_INIT;
    task.kind = KMIP_AGILITY_TASK_REENCRYPT;
    task.recipe = "dek";
    task.name = "c-common-old-keys";
    task.encrypted = &kept;
    task.cryptographic_parameters = kept.cryptographic_parameters;
    struct ended to = {0};
    kmip_agility_async async = {.completion = on_end, .user = &to};
    wait_for(kmip_agility_run_async(pool, on.guard, &task, &async, NULL), &to);
    CHECK(to.status == KMIP_STATUS_OK && to.done.encrypted != NULL &&
          to.done.encrypted->data.len == 6);
    kmip_agility_step_free(&to.done);
    kmip_async_pool_free(pool);
    put_in_force(on.guard, DEK);
    kmip_response_free(&response);
    kmip_item_free(parameters);
    kmip_buffer_free(&gcm);
    kmip_agility_created_free(&old);
    kmip_agility_created_free(&other);
}

/* The value of the constant of `name`, in `into`. */
static void default_of(const char *name, char into[FIELD])
{
    static const struct {
        const char *name;
        unsigned value;
    } numbers[] = {
        {"every", KMIP_AGILITY_DEFAULT_EVERY_MS},
        {"ping", KMIP_AGILITY_DEFAULT_PING_MS},
        {"handshakes", KMIP_AGILITY_DEFAULT_HANDSHAKES},
        {"handshakes_per_address", KMIP_AGILITY_DEFAULT_HANDSHAKES_PER_ADDRESS},
        {"handshake_timeout", KMIP_AGILITY_DEFAULT_HANDSHAKE_TIMEOUT_MS},
        {"max_connections", KMIP_AGILITY_DEFAULT_MAX_CONNECTIONS},
        {"max_connections_per_client", KMIP_AGILITY_DEFAULT_MAX_CONNECTIONS_PER_CLIENT},
        {"max_message_size", KMIP_AGILITY_DEFAULT_MAX_MESSAGE_SIZE},
        {"reconnect_shortest", KMIP_AGILITY_DEFAULT_RECONNECT_SHORTEST_MS},
        {"reconnect_longest", KMIP_AGILITY_DEFAULT_RECONNECT_LONGEST_MS},
        {"shortest_interval", KMIP_AGILITY_SHORTEST_INTERVAL_MS},
    };
    static const char *const texts[][2] = {
        {"clients_file", KMIP_AGILITY_CLIENTS_FILE},
        {"state_folder", KMIP_AGILITY_STATE_FOLDER},
        {"status_file", KMIP_AGILITY_STATUS_FILE},
    };
    snprintf(into, FIELD, "no constant");
    for (size_t index = 0; index < sizeof numbers / sizeof *numbers; index++) {
        if (strcmp(numbers[index].name, name) == 0) {
            snprintf(into, FIELD, "%u", numbers[index].value);
        }
    }
    for (size_t index = 0; index < sizeof texts / sizeof *texts; index++) {
        if (strcmp(texts[index][0], name) == 0) {
            snprintf(into, FIELD, "%s", texts[index][1]);
        }
    }
}

static void is_the_default(const row *row)
{
    char value[FIELD];
    default_of(row->field[0], value);
    CHECK(strcmp(value, row->field[1]) == 0);
}

static void common_agility_defaults_by_name(void)
{
    rows("agility_defaults_by_name", is_the_default);
}

/* Does `steps` to its end with the client, from its request `step`. */
static kmip_status by_hand(kmip_client *client, kmip_agility_steps *steps, kmip_agility_step *step)
{
    kmip_status status = KMIP_STATUS_OK;
    while (status == KMIP_STATUS_OK && step->operation != 0) {
        kmip_error *error = NULL; /* one may have to be refused: it is told all the same */
        kmip_agility_exchange_(client, steps, step, &error);
        kmip_error_free(error);
        kmip_agility_step_free(step);
        status = kmip_agility_steps_next(steps, step, NULL);
    }
    kmip_agility_steps_free(steps);
    return status;
}

static void common_agility_task_a_request_at_a_time(struct connected on)
{
    static const char name[] = "c-common-steps";
    kmip_agility_created old = make(on, "dek", name);
    kmip_buffer gcm = parameters_of(KMIP_BLOCK_CIPHER_MODE_GCM);
    kmip_item *parameters = NULL;
    CHECK(kmip_item_decode(KMIP_ENCODING_TTLV, gcm.data, gcm.len, NULL, &parameters, NULL)
          == KMIP_STATUS_OK);
    kmip_encrypt_request encrypt = KMIP_ENCRYPT_REQUEST_INIT;
    encrypt.unique_identifier = old.unique_identifier;
    encrypt.data.data = (const uint8_t *)"a text";
    encrypt.data.len = 6;
    encrypt.cryptographic_parameters = parameters;
    encrypt.iv_counter_nonce = (kmip_bytes){(const uint8_t *)"twelve bytes", 12};
    kmip_encrypt_response response = KMIP_ENCRYPT_RESPONSE_INIT;
    CHECK(kmip_encrypt(on.client, &encrypt, &response, NULL) == KMIP_STATUS_OK);
    kmip_agility_encrypted kept = KMIP_AGILITY_ENCRYPTED_INIT;
    kept.unique_identifier = old.unique_identifier;
    kept.data = response.data;
    kept.iv_counter_nonce = response.iv_counter_nonce;
    kept.authenticated_encryption_tag = response.authenticated_encryption_tag;
    kept.cryptographic_parameters = (kmip_bytes){gcm.data, gcm.len};

    kmip_agility_task task = KMIP_AGILITY_TASK_INIT;
    task.kind = KMIP_AGILITY_TASK_ROTATE;
    task.recipe = "dek";
    task.name = name;
    kmip_agility_steps *steps = NULL;
    kmip_agility_step step = KMIP_AGILITY_STEP_INIT, again = KMIP_AGILITY_STEP_INIT;
    CHECK(kmip_agility_guard_start(on.guard, &task, KMIP_VERSION_2_1, &steps, NULL) == KMIP_STATUS_OK);
    CHECK(kmip_agility_steps_next(steps, &step, NULL) == KMIP_STATUS_OK && step.operation != 0);
    CHECK(kmip_agility_steps_next(steps, &again, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(by_hand(on.client, steps, &step) == KMIP_STATUS_OK);
    kmip_agility_step newer = KMIP_AGILITY_STEP_INIT;
    CHECK(kmip_agility_key(on.client, on.guard, name, &newer, NULL, NULL) == KMIP_STATUS_OK);
    CHECK(step.problems == 0 && step.unique_identifier.text != NULL &&
          strcmp(step.unique_identifier.text, newer.unique_identifier.text) == 0 &&
          strcmp(step.unique_identifier.text, old.unique_identifier.text) != 0);
    kmip_agility_step_free(&step);

    task.kind = KMIP_AGILITY_TASK_REENCRYPT;
    task.encrypted = &kept;
    task.cryptographic_parameters = kept.cryptographic_parameters;
    CHECK(kmip_agility_guard_start(on.guard, &task, KMIP_VERSION_2_1, &steps, NULL) == KMIP_STATUS_OK);
    CHECK(kmip_agility_steps_next(steps, &step, NULL) == KMIP_STATUS_OK);
    CHECK(by_hand(on.client, steps, &step) == KMIP_STATUS_OK);
    CHECK(step.encrypted != NULL && step.encrypted->data.len == 6 &&
          strcmp(step.encrypted->unique_identifier.text, newer.unique_identifier.text) == 0);
    kmip_agility_step_free(&step);

    kmip_agility_failure not_today = KMIP_AGILITY_FAILURE_INIT;
    not_today.message = "not today";
    CHECK(kmip_agility_inventory_start(NULL, NULL, KMIP_VERSION_2_1, &steps, NULL) == KMIP_STATUS_OK);
    CHECK(kmip_agility_steps_next(steps, &step, NULL) == KMIP_STATUS_OK);
    while (step.operation != 0 && step.operation != KMIP_OPERATION_GET_ATTRIBUTES) {
        kmip_error *error = NULL;
        CHECK(kmip_agility_exchange_(on.client, steps, &step, &error) == KMIP_STATUS_OK);
        kmip_error_free(error);
        kmip_agility_step_free(&step);
        CHECK(kmip_agility_steps_next(steps, &step, NULL) == KMIP_STATUS_OK);
    }
    kmip_agility_step_free(&step);
    kmip_agility_steps_answer(steps, NULL, 0, &not_today);
    CHECK(kmip_agility_steps_next(steps, &step, NULL) == KMIP_STATUS_OK);
    CHECK(by_hand(on.client, steps, &step) == KMIP_STATUS_OK);
    const char *said = step.json == NULL ? NULL : strstr(step.json, "\"error\":\"not today\"");
    CHECK(said != NULL && strstr(said + 1, "\"error\":\"") == NULL);
    CHECK(step.json != NULL && strstr(step.json, "\"complete\":true") != NULL);
    kmip_agility_step_free(&step);

    task.kind = KMIP_AGILITY_TASK_ROTATE;
    CHECK(kmip_agility_guard_start(on.guard, &task, KMIP_VERSION_2_1, &steps, NULL) == KMIP_STATUS_OK);
    CHECK(kmip_agility_steps_next(steps, &step, NULL) == KMIP_STATUS_OK);
    kmip_agility_step_free(&step);
    kmip_agility_steps_answer(steps, NULL, 0, &not_today);
    CHECK(kmip_agility_steps_next(steps, &step, NULL) == KMIP_AGILITY_STATUS_SENDING);
    kmip_agility_steps_free(steps);
    kmip_agility_step same = KMIP_AGILITY_STEP_INIT;
    CHECK(kmip_agility_key(on.client, on.guard, name, &same, NULL, NULL) == KMIP_STATUS_OK);
    CHECK(strcmp(same.unique_identifier.text, newer.unique_identifier.text) == 0);
    kmip_agility_step_free(&same);

    kmip_agility_policy *policy = NULL;
    kmip_agility_guard *closed = NULL;
    CHECK(kmip_agility_policy_from_yaml("format: 1\nname: orders\n", &policy, NULL) == KMIP_STATUS_OK);
    CHECK(kmip_agility_guard_new(policy, KMIP_AGILITY_MODE_ENFORCE, &closed, NULL) == KMIP_STATUS_OK);
    kmip_agility_policy_free(policy);
    task.kind = KMIP_AGILITY_TASK_KEY;
    CHECK(kmip_agility_guard_start(closed, &task, KMIP_VERSION_2_1, &steps, NULL) == KMIP_STATUS_OK);
    kmip_agility_guard_free(closed);
    CHECK(kmip_agility_steps_next(steps, &step, NULL) == KMIP_STATUS_OK);
    CHECK(by_hand(on.client, steps, &step) == KMIP_STATUS_OK);
    CHECK(strcmp(step.unique_identifier.text, newer.unique_identifier.text) == 0);
    kmip_agility_step_free(&step);
    kmip_agility_step_free(&newer);
    kmip_response_free(&response);
    kmip_item_free(parameters);
    kmip_buffer_free(&gcm);
    kmip_agility_created_free(&old);
}

int main(void)
{
    struct connected on = connected("KMIP_TEST_PORT", KMIP_VERSION_2_1, DEK, kmip_agility_hook);
    common_agility_inventory_as_it_is_now(on); /* first: its key is the only one */
    common_agility_page_of_size_zero(on);
    common_agility_later_request_refused(on);
    common_agility_cancelled_rotation_keeps_the_new_key(on);
    common_agility_step_that_is_sent_once(on);
    common_agility_migration_plan_changes_nothing(on);
    common_agility_migration_tries_the_new_pair(on);
    common_agility_old_keys_of_a_reencryption(on);
    common_agility_task_a_request_at_a_time(on);
    common_agility_key_or_create_finds(on);
    common_agility_key_or_create_makes(on);
    common_agility_key_or_create_during_a_migration(on);
    common_agility_key_or_create_stopped(on);
    tasks_over_the_asynchronous_pool(on);
    disconnect(on);
    common_agility_cancelled_check_ends_its_request();
    common_agility_new_key_is_asked_for_once();
    common_agility_key_or_create_several();
    a_key_is_read_again_where_it_is_replaced();
    common_agility_key_or_create_at_once();
    common_agility_key_or_create_after_a_lost_answer();
    common_agility_inventory_ends_in_time();
    common_agility_status_that_needs_a_person();
    common_agility_reports_as_json();
    common_agility_name_with_a_zero();
    common_agility_values_of_a_rule();
    common_agility_interval_of_a_recipe();
    common_agility_two_policies_do_not_sign_together();
    common_agility_reference_stays_one();
    common_agility_empty_list_of_signers();
    common_agility_policy_signed_by_an_older_version();
    common_agility_serials_of_each_key();
    common_agility_link_by_name();
    common_agility_defaults_by_name();
    common_agility_renewal_of_a_reference();
    if (failures != 0) {
        fprintf(stderr, "%d checks failed\n", failures);
        return 1;
    }
    printf("ok\n");
    return 0;
}
