/*
 * The common tests (common_cases.c) of destroying an object and all trace of it: a
 * plan, and a purge that does what it says, with a client and with an asynchronous
 * pool. tests/c.rs says the environment: beside that of abi.c, KMIP_TEST_CASES is
 * the list, and KMIP_TEST_SCRIPTS the servers of its scripts, `script=port` each, two
 * of each line.
 */

/* nanosleep */
#define _POSIX_C_SOURCE 200809L

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "cases.h"
#include "kmipkit.h"

static int failures = 0;

#define CHECK(condition)                                                      \
    do {                                                                      \
        if (!(condition)) {                                                   \
            fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__,  \
                    #condition);                                              \
            failures++;                                                       \
        }                                                                     \
    } while (0)

/* What a call ended in: what is kept of its plan, of what it did, or of its error. */
struct ended {
    _Atomic int done;
    kmip_status status;
    uint8_t plan[4096];
    size_t plan_len;
    uint32_t state;
    bool named, identified, confirmed, gone, interrupted, may_repeat, left;
    char text[4096], version[8], steps[128], hint[1024];
    uint32_t during;
    bool nothing_was_sent;
};

/* The server of one way, its key and what reaches it. */
struct way {
    kmip_client *client;
    kmip_async_pool *pool; /* null: with the client */
    kmip_create_response key;
};

static void add(char *list, uint32_t operation, const char *more)
{
    const size_t at = strlen(list);
    snprintf(list + at, 128 - at, "%s%u%s", at == 0 ? "" : ",", operation, more);
}

static void keep_plan(struct ended *ended, const kmip_purge_plan *plan)
{
    CHECK(plan->plan.len <= sizeof ended->plan);
    memcpy(ended->plan, plan->plan.data, plan->plan.len);
    ended->plan_len = plan->plan.len;
    ended->state = plan->state;
    ended->named = plan->names.count == 1 && strcmp(plan->names.items[0], "purged") == 0;
    ended->identified = strstr(plan->text, plan->unique_identifier.text) != NULL;
    snprintf(ended->version, sizeof ended->version, "%s", plan->kmip_version);
    for (size_t step = 0; step < plan->steps.count; step++) {
        add(ended->steps, plan->steps.items[step], "");
    }
    CHECK(plan->initial_date > 0 && plan->links.count == 0 && plan->reason_code == 0);
    CHECK(plan->object_type == KMIP_OBJECT_TYPE_SYMMETRIC_KEY);
    CHECK(plan->cryptographic_length == 256 && plan->reason_message == NULL);
    CHECK(plan->cryptographic_algorithm == KMIP_CRYPTOGRAPHIC_ALGORITHM_AES);
}

static void keep_purged(struct ended *ended, const kmip_purged *purged)
{
    ended->confirmed = purged->confirmed;
    for (size_t each = 0; each < purged->done.count; each++) {
        const kmip_done *done = &purged->done.items[each];
        CHECK(done->sure && done->has_object && done->size == sizeof *done);
        CHECK(strcmp(done->object.text, purged->unique_identifier.text) == 0);
        add(ended->steps, done->operation, "");
    }
}

static void keep_error(struct ended *ended, const kmip_error *error)
{
    snprintf(ended->text, sizeof ended->text, "%s", kmip_error_message(error));
    const char *hint = kmip_error_hint(error);
    snprintf(ended->hint, sizeof ended->hint, "%s", hint == NULL ? "" : hint);
    ended->nothing_was_sent = kmip_error_nothing_was_sent(error);
    const kmip_error_values *values = kmip_error_get_values(error);
    if (values == NULL) {
        return;
    }
    ended->interrupted = values->interrupted;
    ended->may_repeat = values->may_repeat;
    ended->left = values->left.count != 0;
    ended->during = values->during;
    ended->gone = values->step != NULL &&
                  strncmp(values->step, "the object is destroyed; its record stays", 41) == 0;
    for (size_t each = 0; each < values->done.count; each++) {
        const kmip_done *done = &values->done.items[each];
        add(ended->steps, done->operation, done->sure ? ":yes" : ":no");
    }
}

static void planned(void *user, kmip_status status, const void *response, const kmip_error *error)
{
    struct ended *ended = user;
    if (status == KMIP_STATUS_OK) {
        keep_plan(ended, response);
    } else {
        keep_error(ended, error);
    }
    ended->status = status;
    ended->done = 1;
}

static void purged(void *user, kmip_status status, const void *response, const kmip_error *error)
{
    struct ended *ended = user;
    if (status == KMIP_STATUS_OK) {
        keep_purged(ended, response);
    } else {
        keep_error(ended, error);
    }
    ended->status = status;
    ended->done = 1;
}

static void wait_for_it(struct ended *ended)
{
    for (int left = 1000; !ended->done && left > 0; left--) {
        nanosleep(&(struct timespec){.tv_nsec = 10000000}, NULL);
    }
    CHECK(ended->done);
}

static struct ended plan_with(kmip_client *client, kmip_async_pool *pool, const kmip_id *id,
                              const kmip_item *reason)
{
    struct ended ended = {0};
    if (pool != NULL) {
        CHECK(kmip_async_plan_purge(pool, id, reason, NULL, planned, &ended, NULL) ==
              KMIP_STATUS_OK);
        wait_for_it(&ended);
        return ended;
    }
    kmip_purge_plan plan = KMIP_PURGE_PLAN_INIT;
    kmip_error *error = NULL;
    const kmip_status status = kmip_plan_purge(client, id, reason, NULL, &plan, &error);
    planned(&ended, status, &plan, error);
    kmip_error_free(error);
    kmip_response_free(&plan);
    return ended;
}

static struct ended plan_of(const struct way *way)
{
    return plan_with(way->client, way->pool, &way->key.unique_identifier, NULL);
}

/* Of a plan the library reads its bytes alone. */
static kmip_purge_plan again(const struct ended *planned)
{
    kmip_purge_plan plan = KMIP_PURGE_PLAN_INIT;
    plan.plan = (kmip_bytes){planned->plan, planned->plan_len};
    return plan;
}

static struct ended purge(const struct way *way, const struct ended *planned)
{
    struct ended ended = {0};
    const kmip_purge_plan plan = again(planned);
    if (way->pool != NULL) {
        CHECK(kmip_async_purge(way->pool, &plan, NULL, purged, &ended, NULL) == KMIP_STATUS_OK);
        wait_for_it(&ended);
        return ended;
    }
    kmip_purged did = KMIP_PURGED_INIT;
    kmip_error *error = NULL;
    const kmip_status status = kmip_purge(way->client, &plan, NULL, &did, &error);
    purged(&ended, status, &did, error);
    kmip_error_free(error);
    kmip_response_free(&did);
    return ended;
}

/* A plan changes nothing: with it the state is looked at. */
static uint32_t state_of(const struct way *way)
{
    return plan_with(way->client, NULL, &way->key.unique_identifier, NULL).state;
}

/* The port of the next server of `script`. */
static uint16_t script(const char *script)
{
    static char all[8192];
    if (all[0] == '\0') {
        snprintf(all, sizeof all, " %s", getenv("KMIP_TEST_SCRIPTS"));
    }
    char wanted[128];
    snprintf(wanted, sizeof wanted, " %s=", script);
    char *found = strstr(all, wanted);
    if (found == NULL) {
        fprintf(stderr, "no more servers of %s\n", script);
        exit(2);
    }
    found[1] = '.'; /* taken */
    return (uint16_t)atoi(found + strlen(wanted));
}

static kmip_options to(uint16_t port, uint32_t version)
{
    kmip_options options = KMIP_OPTIONS_INIT;
    options.host = "localhost";
    options.port = port;
    options.ca_file = getenv("KMIP_TEST_CA");
    options.certificate_file = getenv("KMIP_TEST_CERT");
    options.key_file = getenv("KMIP_TEST_KEY");
    options.version = version;
    return options;
}

/* A key named `purged`, *Active*, on the next server of `script`. */
static struct way open_way(const char *of, bool asynchronous)
{
    const kmip_options options = to(script(of), KMIP_VERSION_3_0);
    struct way way = {0};
    CHECK(kmip_connect(&options, &way.client, NULL) == KMIP_STATUS_OK);
    if (asynchronous) {
        CHECK(kmip_async_pool_new(&options, 1, NULL, &way.pool, NULL) == KMIP_STATUS_OK);
    }
    kmip_attributes *attributes = kmip_attributes_new();
    kmip_attributes_add_enumeration(attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                    KMIP_CRYPTOGRAPHIC_ALGORITHM_AES);
    kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256);
    kmip_attributes_add_item(attributes, kmip_item_name("purged")); /* it is of the list now */
    kmip_create_request create = KMIP_CREATE_REQUEST_INIT;
    create.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    create.attributes = attributes;
    way.key = (kmip_create_response)KMIP_CREATE_RESPONSE_INIT;
    CHECK(kmip_create(way.client, &create, &way.key, NULL) == KMIP_STATUS_OK);
    kmip_activate_request activate = KMIP_ACTIVATE_REQUEST_INIT;
    activate.unique_identifier = way.key.unique_identifier;
    kmip_activate_response activated = KMIP_ACTIVATE_RESPONSE_INIT;
    CHECK(kmip_activate(way.client, &activate, &activated, NULL) == KMIP_STATUS_OK);
    kmip_response_free(&activated);
    kmip_attributes_free(attributes);
    return way;
}

static void close_way(struct way *way)
{
    kmip_response_free(&way->key);
    kmip_async_pool_free(way->pool);
    kmip_client_free(way->client);
}

static void does_what_it_says(const row *row)
{
    for (int asynchronous = 0; asynchronous < 2; asynchronous++) {
        struct way way = open_way(row->field[0], asynchronous);
        const struct ended plan = plan_of(&way);
        CHECK(plan.status == KMIP_STATUS_OK && plan.state == KMIP_STATE_ACTIVE);
        CHECK(plan.named && plan.identified && strcmp(plan.version, "3.0") == 0);
        CHECK(strcmp(plan.steps, row->field[1]) == 0);
        CHECK(state_of(&way) == KMIP_STATE_ACTIVE);
        const struct ended did = purge(&way, &plan);
        CHECK(did.status == KMIP_STATUS_OK && did.confirmed);
        CHECK(strcmp(did.steps, row->field[1]) == 0);
        CHECK(plan_of(&way).status == KMIP_STATUS_SERVER);
        close_way(&way);
    }
}

static void changed(const row *row)
{
    for (int asynchronous = 0; asynchronous < 2; asynchronous++) {
        struct way way = open_way(row->field[0], asynchronous);
        struct ended plan = plan_of(&way);
        kmip_deactivate_request request = KMIP_DEACTIVATE_REQUEST_INIT;
        request.unique_identifier = way.key.unique_identifier;
        kmip_deactivate_response response = KMIP_DEACTIVATE_RESPONSE_INIT;
        CHECK(kmip_deactivate(way.client, &request, &response, NULL) == KMIP_STATUS_OK);
        kmip_response_free(&response);
        CHECK(purge(&way, &plan).status == KMIP_STATUS_PLAN_CHANGED);
        CHECK(state_of(&way) == KMIP_STATE_DEACTIVATED);
        plan = plan_of(&way);
        CHECK(strcmp(plan.steps, row->field[1]) == 0);
        CHECK(purge(&way, &plan).confirmed);
        CHECK(purge(&way, &plan).status == KMIP_STATUS_PLAN_CHANGED);
        close_way(&way);
    }
}

static void named_again(const row *row)
{
    for (int asynchronous = 0; asynchronous < 2; asynchronous++) {
        struct way way = open_way(row->field[0], asynchronous);
        const struct ended plan = plan_of(&way);
        kmip_item *name = kmip_item_name("in-use-again");
        kmip_add_attribute_request request = KMIP_ADD_ATTRIBUTE_REQUEST_INIT;
        request.unique_identifier = way.key.unique_identifier;
        request.new_attribute = name;
        kmip_add_attribute_response response = KMIP_ADD_ATTRIBUTE_RESPONSE_INIT;
        CHECK(kmip_add_attribute(way.client, &request, &response, NULL) == KMIP_STATUS_OK);
        kmip_response_free(&response);
        kmip_item_free(name);
        const struct ended refused = purge(&way, &plan);
        CHECK(refused.status == KMIP_STATUS_PLAN_CHANGED && !refused.interrupted);
        CHECK(strstr(refused.text, "in-use-again") != NULL);
        CHECK(strstr(refused.hint, "`kmip_plan_purge`") != NULL);
        CHECK(state_of(&way) == KMIP_STATE_ACTIVE);
        close_way(&way);
    }
}

static void what_was_done(const row *row)
{
    for (int asynchronous = 0; asynchronous < 2; asynchronous++) {
        struct way way = open_way(row->field[0], asynchronous);
        const struct ended plan = plan_of(&way);
        const struct ended ended = purge(&way, &plan);
        CHECK(ended.status != KMIP_STATUS_OK && ended.interrupted);
        CHECK(!ended.may_repeat && !ended.left);
        CHECK(ended.during == (uint32_t)atoi(row->field[1]));
        CHECK(strcmp(ended.steps[0] == '\0' ? "-" : ended.steps, row->field[2]) == 0);
        CHECK(ended.gone == (strstr(row->field[0], "Obliterate:Refuses") != NULL));
        close_way(&way);
    }
}

static void common_purge_does_what_the_plan_says(void)
{
    rows("purge_does_what_the_plan_says", does_what_it_says);
}

static void common_purge_refuses_a_changed_object(void)
{
    rows("purge_refuses_a_changed_object", changed);
}

static void common_purge_of_a_key_with_a_new_name_refused(void)
{
    rows("purge_of_a_key_with_a_new_name_refused", named_again);
}

static void common_purge_says_what_was_done(void)
{
    rows("purge_says_what_was_done", what_was_done);
}

static void common_purge_refused_by_an_older_version(void)
{
    const kmip_options options = to((uint16_t)atoi(getenv("KMIP_TEST_PORT")), KMIP_VERSION_2_1);
    kmip_client *client = NULL;
    kmip_async_pool *pool = NULL;
    CHECK(kmip_connect(&options, &client, NULL) == KMIP_STATUS_OK);
    CHECK(kmip_async_pool_new(&options, 1, NULL, &pool, NULL) == KMIP_STATUS_OK);
    for (int asynchronous = 0; asynchronous < 2; asynchronous++) {
        const struct ended ended =
            plan_with(client, asynchronous ? pool : NULL, &(kmip_id){.text = "none"}, NULL);
        CHECK(ended.status == KMIP_STATUS_INVALID_REQUEST && ended.nothing_was_sent);
        CHECK(strstr(ended.text, "Obliterate") != NULL);
        CHECK(strstr(ended.hint, "`kmip_retire`") != NULL);
    }
    kmip_async_pool_free(pool);
    kmip_client_free(client);
}

static void cancelled(const row *row)
{
    struct way way = open_way(row->field[0], true);
    kmip_item *reason =
        kmip_item_revocation_reason(KMIP_REVOCATION_REASON_CODE_KEY_COMPROMISE, NULL);
    kmip_purge_plan first = KMIP_PURGE_PLAN_INIT;
    CHECK(kmip_plan_purge(way.client, &way.key.unique_identifier, reason, NULL, &first, NULL) ==
          KMIP_STATUS_OK);
    CHECK(first.reason_code == KMIP_REVOCATION_REASON_CODE_KEY_COMPROMISE);
    CHECK(first.steps.count == 3 && first.steps.items[0] == KMIP_OPERATION_REVOKE);
    kmip_response_free(&first);
    kmip_item_free(reason);
    CHECK(kmip_plan_purge(way.client, &way.key.unique_identifier, NULL, NULL, &first, NULL) ==
          KMIP_STATUS_OK);
    struct ended ended = {0};
    CHECK(kmip_async_purge(way.pool, &first, NULL, purged, &ended, NULL) == KMIP_STATUS_OK);
    for (int left = 1000; state_of(&way) != KMIP_STATE_DESTROYED && left > 0; left--) {
        nanosleep(&(struct timespec){.tv_nsec = 5000000}, NULL);
    }
    CHECK(kmip_async_pool_cancel(way.pool, &ended) == 1);
    wait_for_it(&ended);
    CHECK(ended.status == KMIP_STATUS_CANCELLED && ended.interrupted);
    CHECK(strcmp(ended.steps, row->field[1]) == 0);
    CHECK(strstr(ended.text, "before it was sent") == NULL);
    const struct ended left = plan_of(&way);
    CHECK(left.state == KMIP_STATE_DESTROYED);
    CHECK(strcmp(left.steps, row->field[2]) == 0);
    kmip_response_free(&first);
    close_way(&way);
    kmip_response_free(&way.key); /* freed twice: accepted */
}

static void common_purge_cancelled_says_what_was_done(void)
{
    rows("purge_cancelled_says_what_was_done", cancelled);
}

static void what_is_wrong_is_refused(void)
{
    struct way way = open_way("3.0", false);
    kmip_purge_plan plan = KMIP_PURGE_PLAN_INIT;
    kmip_purged did = KMIP_PURGED_INIT;
    kmip_purged small = {0};
    CHECK(kmip_purge(way.client, &plan, NULL, &did, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(kmip_purge(way.client, NULL, NULL, &did, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
    plan.plan = (kmip_bytes){(const uint8_t *)"no plan", 7};
    CHECK(kmip_purge(way.client, &plan, NULL, &did, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(kmip_plan_purge(way.client, NULL, NULL, NULL, &plan, NULL) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    kmip_item *name = kmip_item_name("no reason");
    CHECK(kmip_plan_purge(way.client, &way.key.unique_identifier, name, NULL, &plan, NULL) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    kmip_item_free(name);
    /* An answer that cannot be given is refused before anything is done. */
    const struct ended good = plan_of(&way);
    plan = again(&good);
    CHECK(kmip_purge(way.client, &plan, NULL, &small, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(kmip_purge(way.client, &plan, NULL, NULL, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(state_of(&way) == KMIP_STATE_ACTIVE);
    close_way(&way);
}

int main(void)
{
    (void)unhex; /* of cases.h: no line here has bytes */
    common_purge_does_what_the_plan_says();
    common_purge_refuses_a_changed_object();
    common_purge_of_a_key_with_a_new_name_refused();
    common_purge_says_what_was_done();
    common_purge_refused_by_an_older_version();
    common_purge_cancelled_says_what_was_done();
    what_is_wrong_is_refused();
    if (failures != 0) {
        fprintf(stderr, "%d checks failed\n", failures);
        return 1;
    }
    printf("ok\n");
    return 0;
}
