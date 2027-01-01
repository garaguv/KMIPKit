/*
 * The common tests (common_cases.c) of the calls of several requests: waiting for a
 * deferred answer, and what is left when one stops half way. tests/c.rs says the
 * environment: beside that of abi.c, KMIP_TEST_CASES is the list,
 * KMIP_TEST_WRAPPING_KEY the public key of a cloud, and KMIP_TEST_SCRIPTS the
 * servers of its scripts, `script=port` each, as many as are asked for.
 * KMIP_TEST_MARKED_PORT is a server that loses the answers of its first three
 * requests to Create; tests/c.rs counts how many it was sent.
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

/* What a request without waiting ended in. */
struct ended {
    _Atomic int done;
    kmip_status status;
};

static void wait_for_it(struct ended *ended)
{
    for (int left = 1000; !ended->done && left > 0; left--) {
        nanosleep(&(struct timespec){.tv_nsec = 10000000}, NULL);
    }
    CHECK(ended->done);
}

static void answered(void *user, kmip_status status, const void *response, const kmip_error *error)
{
    struct ended *ended = user;
    (void)response;
    (void)error;
    ended->status = status;
    ended->done = 1;
}

static void batch_answered(void *user, kmip_status status, const kmip_batch_results *results,
                           const kmip_error *error)
{
    (void)results;
    answered(user, status, NULL, error);
}

/* The port of the next server of `script`. */
static uint16_t script(const char *script)
{
    static char all[4096];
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

static kmip_options to(uint16_t port)
{
    kmip_options options = KMIP_OPTIONS_INIT;
    options.host = "localhost";
    options.port = port;
    options.ca_file = getenv("KMIP_TEST_CA");
    options.certificate_file = getenv("KMIP_TEST_CERT");
    options.key_file = getenv("KMIP_TEST_KEY");
    options.version = KMIP_VERSION_2_1;
    return options;
}

static void what_is_left(const row *row)
{
    static uint8_t public_key[4096];
    FILE *file = fopen(getenv("KMIP_TEST_WRAPPING_KEY"), "rb");
    const size_t length = fread(public_key, 1, sizeof public_key, file);
    fclose(file);
    const kmip_options options = to(script(row->field[0]));
    kmip_client *client = NULL;
    CHECK(kmip_connect(&options, &client, NULL) == KMIP_STATUS_OK);
    kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
    kmip_create_response created = KMIP_CREATE_RESPONSE_INIT;
    kmip_attributes *attributes = kmip_attributes_new();
    kmip_attributes_add_enumeration(attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                    KMIP_CRYPTOGRAPHIC_ALGORITHM_AES);
    kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256);
    kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK,
                                KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT);
    request.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    request.attributes = attributes;
    CHECK(kmip_create(client, &request, &created, NULL) == KMIP_STATUS_OK);

    kmip_buffer wrapped = KMIP_BUFFER_INIT;
    kmip_error *error = NULL;
    CHECK(kmip_byok_wrap(client, &created.unique_identifier, KMIP_CLOUD_AWS, public_key, length,
                         NULL, &wrapped, &error) != KMIP_STATUS_OK);
    const kmip_error_values *values = kmip_error_get_values(error);
    CHECK(values != NULL && values->interrupted && !values->may_repeat);
    if (values != NULL) {
        CHECK(values->during == (uint32_t)atoi(row->field[1]));
        CHECK(values->done.count == 0 && values->left.count == 1);
        CHECK(values->size == sizeof *values && values->step != NULL);
    }
    if (values != NULL && values->left.count == 1) {
        const kmip_left *left = &values->left.items[0];
        const bool sure = strcmp(row->field[2], "yes") == 0;
        CHECK(left->size == sizeof *left);
        CHECK(left->sure == sure && left->has_object == sure);
        CHECK((left->object.text != NULL) == sure);
        CHECK(left->object_type == KMIP_OBJECT_TYPE_PUBLIC_KEY);
        CHECK(strncmp(left->name, "kmipkit-byok-", 13) == 0);
        CHECK(left->why[0] != '\0');
    }
    kmip_error_free(error);
    kmip_buffer_free(&wrapped);
    kmip_response_free(&created);
    kmip_attributes_free(attributes);
    kmip_client_free(client);
}

/* A Create that the retry of the connection is also for, marked, and in a marked
 * batch: once each. Then without the mark: again. */
static void what_is_marked_as_once_is_not_sent_again(void)
{
    kmip_options options = to((uint16_t)atoi(getenv("KMIP_TEST_MARKED_PORT")));
    const uint32_t also[] = {KMIP_OPERATION_CREATE};
    kmip_retry retry = KMIP_RETRY_INIT;
    retry.attempts = 2;
    retry.delay_ms = 1;
    retry.also = (kmip_u32_list){also, 1};
    options.retry = &retry;
    kmip_async_pool *pool = NULL;
    CHECK(kmip_async_pool_new(&options, 1, NULL, &pool, NULL) == KMIP_STATUS_OK);
    kmip_attributes *attributes = kmip_attributes_new();
    kmip_attributes_add_enumeration(attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                    KMIP_CRYPTOGRAPHIC_ALGORITHM_AES);
    kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256);
    kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
    request.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    request.attributes = attributes;
    kmip_call call = KMIP_CALL_INIT;
    call.send_once = true;

    struct ended one = {0, 0}, several = {0, 0}, again = {0, 0};
    CHECK(kmip_async_send_with(pool, KMIP_OPERATION_CREATE, &request, &call, answered, &one,
                               NULL) == KMIP_STATUS_OK);
    wait_for_it(&one);
    CHECK(one.status == KMIP_STATUS_CONNECTION);
    for (int marked = 1; marked >= 0; marked--) {
        struct ended *ended = marked ? &several : &again;
        kmip_batch *batch = kmip_async_batch_new(pool);
        if (marked) {
            CHECK(kmip_batch_set_call(batch, &call, NULL) == KMIP_STATUS_OK);
            /* It is of the requests, as values_as_given is. */
            CHECK(kmip_batch_clear_settings(batch, NULL) == KMIP_STATUS_OK);
        }
        CHECK(kmip_batch_add_create(batch, &request, NULL, NULL) == KMIP_STATUS_OK);
        CHECK(kmip_async_batch_send(pool, batch, batch_answered, ended, NULL) == KMIP_STATUS_OK);
        wait_for_it(ended);
        CHECK(ended->status == (marked ? KMIP_STATUS_CONNECTION : KMIP_STATUS_OK));
        kmip_batch_free(batch);
    }
    kmip_attributes_free(attributes);
    kmip_async_pool_free(pool);
}

/* The client, the pool and the asynchronous pool of a server of the line that has
 * been asked for a key, whose answer comes later. */
struct later {
    uint16_t port;
    kmip_client *client;
    kmip_pool *pool;
    kmip_async_pool *async;
    uint8_t value[64];
    size_t len;
};

static struct later asked(const char *script_of)
{
    static const uint32_t also[] = {KMIP_OPERATION_POLL};
    struct later later = {.port = script(script_of)};
    kmip_options options = to(later.port);
    kmip_retry retry = KMIP_RETRY_INIT;
    retry.attempts = 2;
    retry.delay_ms = 1;
    retry.also = (kmip_u32_list){also, 1};
    options.retry = &retry;
    CHECK(kmip_connect(&options, &later.client, NULL) == KMIP_STATUS_OK);
    CHECK(kmip_pool_new(&options, 1, &later.pool, NULL) == KMIP_STATUS_OK);
    CHECK(kmip_async_pool_new(&options, 1, NULL, &later.async, NULL) == KMIP_STATUS_OK);
    kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
    kmip_create_response created = KMIP_CREATE_RESPONSE_INIT;
    kmip_attributes *attributes = kmip_attributes_new();
    kmip_attributes_add_enumeration(attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                    KMIP_CRYPTOGRAPHIC_ALGORITHM_AES);
    kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256);
    request.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    request.attributes = attributes;
    kmip_call call = KMIP_CALL_INIT;
    call.asynchronous = KMIP_ASYNCHRONOUS_INDICATOR_OPTIONAL;
    kmip_error *error = NULL;
    CHECK(kmip_send_with(later.client, KMIP_OPERATION_CREATE, &request, &call, &created, &error) ==
          KMIP_STATUS_PENDING);
    const kmip_bytes value = kmip_error_correlation_value(error);
    CHECK(value.len > 0 && value.len <= sizeof later.value);
    memcpy(later.value, value.data, value.len);
    later.len = value.len;
    kmip_error_free(error);
    kmip_response_free(&created);
    kmip_attributes_free(attributes);
    return later;
}

static void free_later(struct later *later)
{
    kmip_client_free(later->client);
    kmip_pool_free(later->pool);
    kmip_async_pool_free(later->async);
}

/* What a wait ended in. */
struct end {
    _Atomic int done;
    kmip_status status;
    kmip_error *error;
    bool named; /* It is a Create with an identifier. */
};

static void ends(void *user, kmip_status status, const void *response, const kmip_error *error)
{
    struct end *end = user;
    end->status = status;
    end->error = kmip_error_clone(error);
    if (status == KMIP_STATUS_OK) {
        kmip_create_response created = KMIP_CREATE_RESPONSE_INIT;
        CHECK(kmip_from_poll(response, KMIP_OPERATION_CREATE, KMIP_VERSION_2_1, &created, NULL) ==
              KMIP_STATUS_OK);
        end->named = created.unique_identifier.text != NULL;
        kmip_response_free(&created);
    }
    end->done = 1;
}

/* Waits for it with the client (0), the pool (1) or the asynchronous pool (2). */
static struct end waited(const struct later *later, int way, const kmip_wait *wait)
{
    struct end end = {0, KMIP_STATUS_OK, NULL, false};
    if (way == 2) {
        CHECK(kmip_async_wait_for(later->async, later->value, later->len, wait, NULL, ends, &end,
                                  NULL) == KMIP_STATUS_OK);
        for (int left = 1000; !end.done && left > 0; left--) {
            nanosleep(&(struct timespec){.tv_nsec = 5000000}, NULL);
            /* Its stop is another function. */
            if (wait->stop != NULL && left == 990) {
                CHECK(kmip_async_pool_cancel(later->async, &end) == 1);
            }
        }
        CHECK(end.done);
        return end;
    }
    kmip_poll_response polled = KMIP_POLL_RESPONSE_INIT;
    kmip_error *error = NULL;
    const kmip_status status =
        way == 0 ? kmip_wait_for(later->client, later->value, later->len, wait, NULL, &polled, &error)
                 : kmip_pool_wait_for(later->pool, later->value, later->len, wait, NULL, &polled,
                                      &error);
    ends(&end, status, &polled, error);
    kmip_error_free(error);
    kmip_response_free(&polled);
    return end;
}

/* That the error has the value of the line. */
static void has_the_value(const kmip_error *error, const char *digits)
{
    uint8_t value[FIELD];
    const size_t len = unhex(digits, value);
    const kmip_bytes said = kmip_error_correlation_value(error);
    CHECK(said.len == len && memcmp(said.data, value, len) == 0);
}

static void is_pending(const struct end *end, const row *row);

static void with_each(const char *script_of, const kmip_wait *wait, const row *row,
                      void (*look)(const struct end *, const struct row *))
{
    for (int way = 0; way < 3; way++) {
        struct later later = asked(script_of);
        struct end end = waited(&later, way, wait);
        /* A machine that stops while the last Poll is under way: its answer may be lost,
         * which is said, and it is waited for again. */
        for (int tries = 0; look == is_pending && tries < 4; tries++) {
            const kmip_error_values *values = kmip_error_get_values(end.error);
            if (values == NULL || !values->interrupted || !values->may_repeat) {
                break;
            }
            kmip_error_free(end.error);
            end = waited(&later, way, wait);
        }
        look(&end, row);
        /* How many Polls: tests/c.rs reads it. */
        printf("%u\n", (unsigned)later.port);
        kmip_error_free(end.error);
        free_later(&later);
    }
}

static void is_the_answer(const struct end *end, const row *row)
{
    (void)row;
    CHECK(end->status == KMIP_STATUS_OK && end->named);
}

static void is_pending(const struct end *end, const row *row)
{
    CHECK(end->status == KMIP_STATUS_PENDING);
    has_the_value(end->error, row->field[1]);
}

static void is_lost(const struct end *end, const row *row)
{
    CHECK(end->status == KMIP_STATUS_SERVER);
    has_the_value(end->error, row->field[1]);
    const kmip_error_values *values = kmip_error_get_values(end->error);
    CHECK(values->interrupted && values->during == KMIP_OPERATION_POLL && !values->may_repeat);
    CHECK(values->left.count == 0 && values->done.count == 1);
    const kmip_done *done = values->done.items;
    CHECK(done->size == sizeof *done && done->operation == KMIP_OPERATION_POLL);
    CHECK(!done->has_object && !done->sure);
}

static void is_said(const struct end *end, const row *row)
{
    const bool answer = strcmp(row->field[1], "answer") == 0;
    CHECK(end->status == (answer ? KMIP_STATUS_OK : KMIP_STATUS_PENDING));
}

static void is_cancelled(const struct end *end, const row *row)
{
    CHECK(end->status == KMIP_STATUS_CANCELLED);
    has_the_value(end->error, row->field[1]);
}

static void gives_the_answer(const row *row)
{
    kmip_wait wait = KMIP_WAIT_INIT;
    wait.up_to_ms = 5000;
    wait.every_ms = 5;
    with_each(row->field[0], &wait, row, is_the_answer);
}

static void common_wait_gives_the_answer(void)
{
    rows("wait_gives_the_answer", gives_the_answer);
}

static void ends_with_the_value(const row *row)
{
    kmip_wait wait = KMIP_WAIT_INIT;
    wait.up_to_ms = 500;
    wait.every_ms = 5;
    with_each(row->field[0], &wait, row, is_pending);
}

static void common_wait_ends_with_the_value(void)
{
    rows("wait_ends_with_the_value", ends_with_the_value);
}

static void says_a_lost_answer(const row *row)
{
    kmip_wait wait = KMIP_WAIT_INIT;
    wait.up_to_ms = 5000;
    wait.every_ms = 5;
    with_each(row->field[0], &wait, row, is_lost);
}

static void common_wait_says_a_lost_answer(void)
{
    rows("wait_says_a_lost_answer", says_a_lost_answer);
}

static void of_zero(const row *row)
{
    kmip_wait wait = KMIP_WAIT_INIT;
    wait.up_to_ms = KMIP_NO_WAIT;
    with_each(row->field[0], &wait, row, is_said);
}

static void common_wait_of_zero(void)
{
    rows("wait_of_zero", of_zero);
    /* Nothing is sent, for there is no client: what is wrong is said before. */
    struct later later = {0};
    const kmip_options options = to((uint16_t)atoi(getenv("KMIP_TEST_PORT")));
    CHECK(kmip_connect(&options, &later.client, NULL) == KMIP_STATUS_OK);
    kmip_poll_response polled = KMIP_POLL_RESPONSE_INIT;
    kmip_wait wait = KMIP_WAIT_INIT;
    const uint8_t value[] = {1};
    CHECK(kmip_wait_for(later.client, value, 1, &wait, NULL, &polled, NULL) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    /* A time that has ended. */
    wait.up_to_ms = -1;
    kmip_error *ended = NULL;
    CHECK(kmip_wait_for(later.client, value, 1, &wait, NULL, &polled, &ended) ==
          KMIP_STATUS_PENDING);
    CHECK(kmip_error_correlation_value(ended).len == 1);
    kmip_error_free(ended);
    wait.up_to_ms = 1;
    wait.silence_ms = -1;
    CHECK(kmip_wait_for(later.client, value, 1, &wait, NULL, &polled, NULL) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    wait.silence_ms = 0;
    wait.every_ms = -1;
    CHECK(kmip_wait_for(later.client, value, 1, &wait, NULL, &polled, NULL) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(kmip_wait_for(later.client, value, 1, NULL, NULL, &polled, NULL) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    kmip_client_free(later.client);
}

/* Stops the third time it is asked. */
static bool third(void *user)
{
    int *asked_times = user;
    return ++*asked_times == 3;
}

static void stopped(const row *row)
{
    int times = 0;
    kmip_wait wait = KMIP_WAIT_INIT;
    wait.up_to_ms = KMIP_NO_LIMIT;
    wait.every_ms = 10;
    wait.silence_ms = KMIP_NO_LIMIT;
    wait.stop = third;
    wait.stop_user = &times;
    struct later later = asked(row->field[0]);
    for (int way = 0; way < 3; way++) {
        times = 0;
        struct end end = waited(&later, way, &wait);
        is_cancelled(&end, row);
        CHECK(kmip_error_get_values(end.error) != NULL &&
              kmip_error_get_values(end.error)->interrupted);
        kmip_error_free(end.error);
        /* It is waited for again. */
        kmip_wait once = KMIP_WAIT_INIT;
        once.up_to_ms = KMIP_NO_WAIT;
        end = waited(&later, way, &once);
        is_pending(&end, row);
        kmip_error_free(end.error);
    }
    free_later(&later);
}

/* Cancelled with a Poll under way: its answer may be lost with it. */
static void a_cancelled_poll_may_be_lost(void)
{
    struct later later = asked("Create:Defers:0,Poll:Silent");
    int times = 0;
    kmip_wait wait = KMIP_WAIT_INIT;
    wait.up_to_ms = KMIP_NO_LIMIT;
    wait.stop = third; /* `waited` cancels it, 50 ms after. */
    wait.stop_user = &times;
    struct end end = waited(&later, 2, &wait);
    CHECK(end.status == KMIP_STATUS_CANCELLED);
    CHECK(kmip_error_correlation_value(end.error).len == later.len);
    CHECK(strstr(kmip_error_message(end.error), "before it was sent") == NULL);
    const kmip_error_values *values = kmip_error_get_values(end.error);
    CHECK(values != NULL && values->done.count == 1 && !values->done.items[0].sure);
    kmip_error_free(end.error);
    free_later(&later);
}

static void common_wait_stopped_keeps_the_value(void)
{
    rows("wait_stopped_keeps_the_value", stopped);
}

static void common_interrupted_says_what_is_left(void)
{
    rows("interrupted_says_what_is_left", what_is_left);
}

int main(void)
{
    common_wait_gives_the_answer();
    common_wait_ends_with_the_value();
    common_wait_says_a_lost_answer();
    common_wait_of_zero();
    common_wait_stopped_keeps_the_value();
    a_cancelled_poll_may_be_lost();
    common_interrupted_says_what_is_left();
    what_is_marked_as_once_is_not_sent_again();
    if (failures != 0) {
        fprintf(stderr, "%d checks failed\n", failures);
        return 1;
    }
    printf("ok\n");
    return 0;
}
