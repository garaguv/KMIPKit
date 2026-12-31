/*
 * Keys by name, rotation and the inventory from C, with the client of the
 * core's library: run by tests/c.rs, which counts what the server received.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* The malloc of the header's inline functions, which can be made to fail. */
static int out_of_memory = 0;
static void *test_malloc(size_t size)
{
    return out_of_memory ? NULL : malloc(size);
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
    "recipes:\n"
    "  dek:\n"
    "    object_type: Symmetric Key\n"
    "    rotate_every: 90 days\n"
    "    attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 256}\n"
    "  short:\n"
    "    object_type: Symmetric Key\n"
    "    attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 128}\n"
    "  signing:\n"
    "    object_type: Key Pair\n"
    "    attributes: {Cryptographic Algorithm: ECDSA, Cryptographic Length: 256}\n";

/* The guard's hook, counted, which refuses from a request on. */
static int requests = 0;
static int refuse_from = -1;

static void hook(void *user, const uint8_t *message, size_t len, kmip_verdict *verdict)
{
    if (refuse_from >= 0 && requests >= refuse_from) {
        kmip_verdict_refuse(verdict, "stopped by the program", NULL);
        return;
    }
    requests++;
    kmip_agility_hook(user, message, len, verdict);
}

static void activate(kmip_client *client, const char *id)
{
    kmip_activate_request request = KMIP_ACTIVATE_REQUEST_INIT;
    request.unique_identifier.text = id;
    kmip_activate_response response = KMIP_ACTIVATE_RESPONSE_INIT;
    CHECK(kmip_activate(client, &request, &response, NULL) == KMIP_STATUS_OK);
    kmip_response_free(&response);
}

/* An Active key, or a pair, of `recipe` named `name`. */
static void make(kmip_client *client, const kmip_agility_guard *guard, const char *recipe,
                 const char *name)
{
    kmip_agility_created created = {0};
    CHECK(kmip_agility_create_key(client, guard, recipe, name, &created, NULL, NULL)
          == KMIP_STATUS_OK);
    activate(client, created.unique_identifier.text);
    if (created.public_key.text != NULL) {
        activate(client, created.public_key.text);
    }
    kmip_agility_created_free(&created);
}

/* Fails as the procedure does: its error, and none of the client. */
static void refused(kmip_status status, kmip_status expected, kmip_agility_error *why,
                    kmip_error *error)
{
    CHECK(status == expected);
    CHECK(kmip_agility_error_status(why) == expected);
    CHECK(error == NULL);
    kmip_agility_error_free(why);
    kmip_error_free(error);
}

/* Another version of the policy in force: the mark is written again. */
static void next_version(const kmip_agility_guard *guard)
{
    static int serial = 1;
    char text[1024];
    kmip_agility_policy *policy = NULL;
    snprintf(text, sizeof text, "%sserial: %d\n", POLICY, ++serial);
    CHECK(kmip_agility_policy_from_yaml(text, &policy, NULL) == KMIP_STATUS_OK);
    CHECK(kmip_agility_guard_set_policy(guard, policy, NULL) == KMIP_STATUS_OK);
    kmip_agility_policy_free(policy);
}

/* The keys of the inventory marked with the version in force. */
static int in_force(kmip_client *client, const kmip_agility_guard *guard)
{
    char *json = NULL;
    CHECK(kmip_agility_inventory(client, guard, NULL, &json, NULL, NULL) == KMIP_STATUS_OK);
    int found = 0;
    for (const char *at = json; at != NULL && (at = strstr(at, "\"in force\"")) != NULL; at++) {
        found++;
    }
    kmip_agility_string_free(json);
    return found;
}

static void keys(kmip_client *client, const kmip_agility_guard *guard)
{
    kmip_agility_step before = KMIP_AGILITY_STEP_INIT, after = KMIP_AGILITY_STEP_INIT;
    kmip_agility_error *why = NULL;
    kmip_error *error = NULL;
    make(client, guard, "dek", "orders");
    CHECK(kmip_agility_key(client, guard, "orders", &before, &why, &error) == KMIP_STATUS_OK);

    /* Just made, it is not due. */
    kmip_agility_step rotated = KMIP_AGILITY_STEP_INIT;
    CHECK(kmip_agility_rotate_if_due(client, guard, "dek", "orders", NULL, &rotated, &why, &error)
          == KMIP_STATUS_OK);
    CHECK(rotated.unique_identifier.text == NULL && rotated.json == NULL);
    kmip_agility_step_free(&rotated);

    next_version(guard);
    CHECK(in_force(client, guard) == 0);
    CHECK(kmip_agility_rotate(client, guard, "dek", "orders", NULL, &rotated, &why, &error)
          == KMIP_STATUS_OK);
    CHECK(in_force(client, guard) == 1);
    CHECK(rotated.problems == 0 && rotated.public_key.text == NULL);
    CHECK(strcmp(rotated.unique_identifier.text, before.unique_identifier.text) != 0);
    CHECK(strstr(rotated.json, before.unique_identifier.text) != NULL);
    CHECK(strstr(rotated.json, "\"problems\":[]") != NULL);
    CHECK(kmip_agility_key(client, guard, "orders", &after, &why, &error) == KMIP_STATUS_OK);
    CHECK(strcmp(rotated.unique_identifier.text, after.unique_identifier.text) == 0);
    kmip_agility_step_free(&rotated);
    CHECK(rotated.json == NULL && rotated.size == sizeof rotated);

    /* With an Offset the new key waits: that is no problem. */
    const uint32_t later = 3600;
    CHECK(kmip_agility_rotate(client, guard, "dek", "orders", &later, &rotated, &why, &error)
          == KMIP_STATUS_OK);
    CHECK(rotated.unique_identifier.text != NULL);
    CHECK(strstr(rotated.json, "\"state\":1") != NULL);
    kmip_agility_step_free(&rotated);
    kmip_agility_step_free(&before);
    kmip_agility_step_free(&after);

    /* A pair: both keys, made without a mark, which is added. */
    CHECK(kmip_agility_guard_set_tag(guard, KMIP_AGILITY_TAG_OFF, NULL) == KMIP_STATUS_OK);
    make(client, guard, "signing", "signer");
    CHECK(kmip_agility_guard_set_tag(guard, KMIP_AGILITY_TAG_APPLICATION_SPECIFIC_INFORMATION,
                                     NULL) == KMIP_STATUS_OK);
    const int marked = in_force(client, guard);
    CHECK(kmip_agility_rotate(client, guard, "signing", "signer", NULL, &rotated, &why, &error)
          == KMIP_STATUS_OK);
    CHECK(rotated.unique_identifier.text != NULL && rotated.public_key.text != NULL);
    CHECK(rotated.problems == 0);
    CHECK(in_force(client, guard) == marked + 2);
    kmip_agility_step_free(&rotated);
}

static void errors(kmip_client *client, const kmip_agility_guard *guard)
{
    kmip_agility_step id = KMIP_AGILITY_STEP_INIT;
    kmip_agility_error *why = NULL;
    kmip_error *error = NULL;
    kmip_status status = kmip_agility_key(client, guard, "nobody", &id, &why, &error);
    refused(status, KMIP_AGILITY_STATUS_NOT_FOUND, why, error);
    CHECK(id.unique_identifier.text == NULL);
    make(client, guard, "dek", "twice");
    make(client, guard, "dek", "twice");
    status = kmip_agility_key(client, guard, "twice", &id, &why, &error);
    refused(status, KMIP_AGILITY_STATUS_SEVERAL, why, error);

    kmip_agility_step rotated = KMIP_AGILITY_STEP_INIT;
    make(client, guard, "short", "small");
    status = kmip_agility_rotate(client, guard, "dek", "small", NULL, &rotated, &why, &error);
    refused(status, KMIP_AGILITY_STATUS_NOT_AS_RECIPE, why, error);
    status = kmip_agility_rotate(client, guard, "nothing", "small", NULL, &rotated, &why, &error);
    refused(status, KMIP_STATUS_REFUSED, why, error);
    CHECK(rotated.unique_identifier.text == NULL);

    /* No memory for a request before the Re-key: neither error, no key. */
    out_of_memory = 1;
    CHECK(kmip_agility_rotate(client, guard, "short", "small", NULL, &rotated, &why, &error)
          == KMIP_STATUS_INTERNAL);
    out_of_memory = 0;
    CHECK(rotated.unique_identifier.text == NULL && why == NULL && error == NULL);

    /* What the caller got wrong. */
    CHECK(kmip_agility_key(client, guard, "small", NULL, NULL, NULL)
          == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(kmip_agility_key(client, guard, NULL, &id, NULL, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(kmip_agility_key(NULL, guard, "small", &id, NULL, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(kmip_agility_rotate(client, guard, "short", "small", NULL, NULL, NULL, NULL)
          == KMIP_STATUS_INVALID_ARGUMENT);
    kmip_agility_task task = KMIP_AGILITY_TASK_INIT;
    CHECK(kmip_agility_run(client, guard, &task, &rotated, NULL, NULL)
          == KMIP_STATUS_INVALID_ARGUMENT);
}

/*
 * The program stops its requests from each one of a rotation on: before the
 * Re-key is answered its own error comes back, and after it the new key.
 */
static void stopped(kmip_client *client, const kmip_agility_guard *guard, const char *recipe)
{
    int before = 0;
    int after = 0;
    for (int at = 0;; at++) {
        char name[32];
        snprintf(name, sizeof name, "%s-%d", recipe, at);
        make(client, guard, recipe, name);
        kmip_agility_step rotated = KMIP_AGILITY_STEP_INIT;
        kmip_agility_error *why = NULL;
        kmip_error *error = NULL;
        refuse_from = requests + at;
        kmip_status status =
            kmip_agility_rotate(client, guard, recipe, name, NULL, &rotated, &why, &error);
        refuse_from = -1;
        CHECK(why == NULL);
        if (status != KMIP_STATUS_OK) {
            before++;
            CHECK(status == KMIP_STATUS_REFUSED && kmip_error_status(error) == status);
            CHECK(error != NULL && strstr(kmip_error_message(error), "stopped by") != NULL);
            CHECK(rotated.unique_identifier.text == NULL);
            kmip_error_free(error);
            continue;
        }
        CHECK(error == NULL && rotated.unique_identifier.text != NULL);
        const uint32_t problems = rotated.problems;
        if (problems != 0) {
            after++;
            CHECK((problems & KMIP_AGILITY_PROBLEM_UNREAD) != 0);
            CHECK(strstr(rotated.json, "stopped by the program") != NULL);
        }
        kmip_agility_step_free(&rotated);
        if (problems == 0) {
            break;
        }
    }
    CHECK(before >= 3 && after >= 2);
}

static void inventory(kmip_client *client, const kmip_agility_guard *guard)
{
    char *whole = NULL;
    char *paged = NULL;
    kmip_agility_error *why = NULL;
    kmip_error *error = NULL;
    const int begun = requests;
    CHECK(kmip_agility_inventory(client, guard, NULL, &whole, &why, &error) == KMIP_STATUS_OK);
    const int at_once = requests - begun;
    kmip_agility_inventory_options two = KMIP_AGILITY_INVENTORY_OPTIONS_INIT;
    two.page_size = 2;
    CHECK(kmip_agility_inventory(client, guard, &two, &paged, &why, &error) == KMIP_STATUS_OK);
    CHECK(requests - begun - at_once > at_once); /* more pages */
    CHECK(strstr(whole, "\"complete\":true") != NULL);
    CHECK(strstr(whole, "\"made_under\":\"in force\"") != NULL);
    CHECK(strstr(whole, "\"rules\":\"allowed\"") != NULL);
    CHECK(strlen(whole) == strlen(paged));
    CHECK(strstr(whole, "\"quantum_safe\":true") != NULL);
    char *csv = NULL;
    char *cbom = NULL;
    CHECK(kmip_agility_inventory_export(whole, KMIP_AGILITY_EXPORT_CSV, &csv, &why) == KMIP_STATUS_OK);
    CHECK(strncmp(csv, "unique_identifier,", 18) == 0 && strstr(csv, ",AES,256,yes,") != NULL);
    CHECK(kmip_agility_inventory_export(whole, KMIP_AGILITY_EXPORT_CBOM, &cbom, &why) == KMIP_STATUS_OK);
    CHECK(strstr(cbom, "\"specVersion\": \"1.6\"") != NULL);
    CHECK(strstr(cbom, "\"cryptographic-asset\"") != NULL);
    kmip_agility_string_free(csv);
    kmip_agility_string_free(cbom);
    CHECK(kmip_agility_inventory_export("nope", KMIP_AGILITY_EXPORT_CSV, &csv, &why) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(why != NULL);
    kmip_agility_error_free(why);
    why = NULL;
    CHECK(kmip_agility_inventory_export(whole, 9, &csv, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
    kmip_agility_string_free(whole);
    kmip_agility_string_free(paged);

    refuse_from = requests;
    CHECK(kmip_agility_inventory(client, guard, NULL, &whole, &why, &error) == KMIP_STATUS_REFUSED);
    refuse_from = -1;
    CHECK(whole == NULL && why == NULL && error != NULL);
    kmip_error_free(error);
}

/* The steps by themselves: the guard freed under way, and what is misused. */
static void steps(void)
{
    kmip_agility_policy *policy = NULL;
    kmip_agility_guard *guard = NULL;
    CHECK(kmip_agility_policy_from_yaml(POLICY, &policy, NULL) == KMIP_STATUS_OK);
    CHECK(kmip_agility_guard_new(policy, KMIP_AGILITY_MODE_ENFORCE, &guard, NULL)
          == KMIP_STATUS_OK);
    kmip_agility_policy_free(policy);
    kmip_agility_task task = KMIP_AGILITY_TASK_INIT;
    task.kind = KMIP_AGILITY_TASK_ROTATE;
    task.recipe = "dek";
    task.name = "k";
    kmip_agility_steps *rotation = NULL;
    CHECK(kmip_agility_guard_start(guard, &task, KMIP_VERSION_2_1, &rotation, NULL)
          == KMIP_STATUS_OK);
    kmip_agility_guard_free(guard);
    kmip_agility_step step = KMIP_AGILITY_STEP_INIT;
    CHECK(kmip_agility_steps_next(rotation, &step, NULL) == KMIP_STATUS_OK);
    CHECK(step.operation == KMIP_OPERATION_LOCATE && step.items != NULL && step.json == NULL);
    kmip_agility_step_free(&step);
    /* Without its answer it still waits. */
    CHECK(kmip_agility_steps_next(rotation, &step, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
    /* A step without its size drops the answer too: it is given again. */
    kmip_agility_step unset = {0};
    kmip_agility_failure why = KMIP_AGILITY_FAILURE_INIT;
    why.message = "no";
    kmip_agility_steps_answer(rotation, NULL, 0, &why);
    CHECK(kmip_agility_steps_next(rotation, &unset, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
    why.message = "no\xff";
    kmip_agility_steps_answer(rotation, NULL, 0, &why);
    CHECK(kmip_agility_steps_next(rotation, &step, NULL) == KMIP_AGILITY_STATUS_SENDING);
    kmip_agility_steps_answer(rotation, NULL, 0, NULL);
    CHECK(kmip_agility_steps_next(rotation, &step, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(step.operation == 0 && step.unique_identifier.text == NULL);
    kmip_agility_steps_free(rotation);
    kmip_agility_steps_free(NULL);
    kmip_agility_step_free(NULL);
    kmip_agility_steps_answer(NULL, NULL, 0, &why);
    CHECK(kmip_agility_steps_next(NULL, &step, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
}

/* A new key whose identifier has a zero byte, which C text cannot hold: the
 * answer of a Re-key that is not sent. It is not given as another text. */
static void zero_byte(kmip_client *client, const kmip_agility_guard *guard)
{
    static const uint8_t answer[] = {
        0x42, 0x00, 0x7C, 0x01, 0, 0, 0, 16, /* Response Payload */
        0x42, 0x00, 0x94, 0x07, 0, 0, 0, 3, 'n', 0, 'w', 0, 0, 0, 0, 0,
    };
    make(client, guard, "dek", "zero");
    kmip_agility_task task = KMIP_AGILITY_TASK_INIT;
    task.kind = KMIP_AGILITY_TASK_ROTATE;
    task.recipe = "dek";
    task.name = "zero";
    kmip_agility_steps *rotation = NULL;
    CHECK(kmip_agility_guard_start(guard, &task, kmip_client_version(client), &rotation, NULL)
          == KMIP_STATUS_OK);
    kmip_agility_step step = KMIP_AGILITY_STEP_INIT;
    kmip_agility_error *why = NULL;
    bool answered = false;
    kmip_status status = kmip_agility_steps_next(rotation, &step, &why);
    while (status == KMIP_STATUS_OK && step.operation != 0) {
        if (step.operation == KMIP_OPERATION_RE_KEY) {
            answered = true;
            kmip_agility_steps_answer(rotation, answer, sizeof answer, NULL);
        } else {
            kmip_error *error = NULL;
            CHECK(kmip_agility_exchange_(client, rotation, &step, &error) == KMIP_STATUS_OK);
            kmip_error_free(error);
        }
        kmip_agility_step_free(&step);
        status = kmip_agility_steps_next(rotation, &step, &why);
    }
    CHECK(answered && status == KMIP_STATUS_INVALID_RESPONSE);
    CHECK(step.unique_identifier.text == NULL);
    CHECK(strstr(kmip_agility_error_message(why), "n\\0w") != NULL);
    kmip_agility_error_free(why);
    kmip_agility_steps_free(rotation);
}

/* The identifier of a Locate that a server of KMIP 3.0 wrote as a reference:
 * the next step says so, and it is what the program sends. */
static void by_reference(kmip_client *client, const kmip_agility_guard *guard)
{
    static const uint8_t answer[] = {
        0x42, 0x00, 0x7C, 0x01, 0, 0, 0, 32, /* Response Payload */
        0x42, 0x00, 0xD5, 0x02, 0, 0, 0, 4, 0, 0, 0, 1, 0, 0, 0, 0, /* Located Items */
        0x42, 0x00, 0x94, 0x0D, 0, 0, 0, 1, '7', 0, 0, 0, 0, 0, 0, 0,
    };
    kmip_agility_task task = KMIP_AGILITY_TASK_INIT;
    task.kind = KMIP_AGILITY_TASK_KEY;
    task.name = "k";
    kmip_agility_steps *key = NULL;
    CHECK(kmip_agility_guard_start(guard, &task, KMIP_VERSION_3_0, &key, NULL) == KMIP_STATUS_OK);
    kmip_agility_step step = KMIP_AGILITY_STEP_INIT;
    CHECK(kmip_agility_steps_next(key, &step, NULL) == KMIP_STATUS_OK);
    CHECK(step.operation == KMIP_OPERATION_LOCATE);
    kmip_agility_step_free(&step);
    kmip_agility_steps_answer(key, answer, sizeof answer, NULL);
    CHECK(kmip_agility_steps_next(key, &step, NULL) == KMIP_STATUS_OK);
    CHECK(step.operation == KMIP_OPERATION_GET_ATTRIBUTES);
    CHECK(step.unique_identifier.text != NULL && strcmp(step.unique_identifier.text, "7") == 0);
    CHECK(step.unique_identifier.kind == KMIP_ID_REFERENCE);
    /* This client speaks 2.1, which has none: it is not sent as an identifier. */
    kmip_error *why = NULL;
    kmip_agility_way_ way = {client, NULL, 0, NULL};
    const int before = requests;
    CHECK(kmip_agility_send_(&way, &step, NULL, NULL, &why) == KMIP_STATUS_INVALID_REQUEST);
    CHECK(requests == before);
    kmip_error_free(why);
    kmip_agility_step_free(&step);
    CHECK(step.unique_identifier.kind == KMIP_ID_TEXT);
    kmip_agility_steps_free(key);
}

int main(void)
{
    kmip_agility_policy *policy = NULL;
    kmip_agility_guard *guard = NULL;
    CHECK(kmip_agility_policy_from_yaml(POLICY, &policy, NULL) == KMIP_STATUS_OK);
    CHECK(kmip_agility_guard_new(policy, KMIP_AGILITY_MODE_ENFORCE, &guard, NULL)
          == KMIP_STATUS_OK);
    kmip_agility_policy_free(policy);
    kmip_options options = KMIP_OPTIONS_INIT;
    options.host = "localhost";
    options.port = (uint16_t)atoi(getenv("KMIP_TEST_PORT"));
    options.ca_file = getenv("KMIP_TEST_CA");
    options.certificate_file = getenv("KMIP_TEST_CERT");
    options.key_file = getenv("KMIP_TEST_KEY");
    options.request_hook = hook;
    options.request_hook_user = guard;
    kmip_client *client = NULL;
    if (kmip_connect(&options, &client, NULL) != KMIP_STATUS_OK) {
        fprintf(stderr, "cannot connect\n");
        return 1;
    }
    requests = 0; /* those of the connection itself */
    steps();
    keys(client, guard);
    errors(client, guard);
    stopped(client, guard, "short");
    stopped(client, guard, "signing");
    inventory(client, guard);
    zero_byte(client, guard);
    by_reference(client, guard);
    kmip_client_free(client);
    kmip_agility_guard_free(guard);
    if (failures != 0) {
        fprintf(stderr, "%d checks failed\n", failures);
        return 1;
    }
    printf("%d requests\n", requests);
    return 0;
}
