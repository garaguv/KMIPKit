/*
 * What the library does between the program and the server, against a real
 * one: pools, cancelling, batches, what is sent again, hooks, the log and the
 * errors (docs/decisions/0082, suite `client`). Nothing here is of KMIP: a
 * failure is of the library, or says what a program meets with this server.
 *
 * The counterpart of ../rust/src/checks/client.rs: the same checks, in the
 * same order, with the same rows, variants and texts.
 */

/* nanosleep, clock_gettime */
#define _POSIX_C_SOURCE 200809L

#include <ctype.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "checks.h"
#include "relay.h"

/* What making a key, reading it and destroying it needs. */
static const char *const KEYS[] = {"Create", "Get", "Destroy", NULL};

/* An object no server has. */
#define NO_SUCH "kmipkit-no-such-object"

/* How many threads, or calls at once. */
static size_t concurrency(void)
{
    return (size_t)option_number("concurrency", 8);
}

/* A call that is not of the session's client: `name` says it if it fails. */
static bool step(session *s, const char *name, kmip_status status)
{
    kmip_error *error = s->error;
    s->error = NULL;
    return status == KMIP_STATUS_OK || fail_step(s, name, status, error);
}

static void release_error(void *error)
{
    kmip_error_free(error);
}

/* The error of a call that must not work, kept by the session; `works` is what
 * is wrong if it did. */
static bool must_fail(session *s, const char *works, kmip_status status, const kmip_error **error)
{
    if (!ensure(s, status != KMIP_STATUS_OK, "%s", works)) {
        return false;
    }
    *error = s->error;
    keep_other(s, s->error, release_error);
    s->error = NULL;
    return true;
}

/* How the session connects, for a check that wants a pool or says more. */
static connecting *options_of(session *s)
{
    connecting *how = keep_new(s, sizeof *how);
    how_to_connect(how, s->config.transport, s->config.version, s->way, &s->reach);
    if (how->archive != NULL) {
        keep_memory(s, how->archive);
    }
    return how;
}

static void release_client(void *client)
{
    kmip_client_free(client);
}

/* A client of its own, kept by the session. */
static kmip_client *connect_with(session *s, const char *name, const connecting *how)
{
    kmip_client *client = NULL;
    if (!step(s, name, kmip_connect(&how->options, &client, &s->error))) {
        return NULL;
    }
    keep_other(s, client, release_client);
    return client;
}

/* ---- Requests of a client that is not the session's */

/* Create of an AES key to encrypt with. */
static kmip_status aes_key(kmip_create_request *request, kmip_attributes *attributes,
                           int32_t bits, kmip_error **error)
{
    kmip_status status = kmip_create_request_set_aes_key(request, attributes, bits, KMIP_KEY_PURPOSE_ENCRYPT, error);
    if (status == KMIP_STATUS_OK) {
        kmip_attributes_add_mask(attributes, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK, CIPHER_USAGE);
    }
    return status;
}

static kmip_status create_with(kmip_client *client, int32_t bits, char **id, kmip_error **error)
{
    kmip_attributes *attributes = kmip_attributes_new();
    kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
    kmip_create_response made = KMIP_CREATE_RESPONSE_INIT;
    kmip_status status = aes_key(&request, attributes, bits, error);
    if (status == KMIP_STATUS_OK) {
        status = kmip_create(client, &request, &made, error);
    }
    if (status == KMIP_STATUS_OK) {
        *id = copy_text(made.unique_identifier.text);
        kmip_response_free(&made);
    }
    kmip_attributes_free(attributes);
    return status;
}

static kmip_status get_with(kmip_client *client, const char *id, kmip_error **error)
{
    kmip_get_request request = KMIP_GET_REQUEST_INIT;
    request.unique_identifier.text = id;
    kmip_get_response got = KMIP_GET_RESPONSE_INIT;
    const kmip_status status = kmip_get(client, &request, &got, error);
    if (status == KMIP_STATUS_OK) {
        kmip_response_free(&got);
    }
    return status;
}

static kmip_status destroy_with(kmip_client *client, const char *id, kmip_error **error)
{
    kmip_destroy_request request = KMIP_DESTROY_REQUEST_INIT;
    request.unique_identifier.text = id;
    kmip_destroy_response gone = KMIP_DESTROY_RESPONSE_INIT;
    const kmip_status status = kmip_destroy(client, &request, &gone, error);
    if (status == KMIP_STATUS_OK) {
        kmip_response_free(&gone);
    }
    return status;
}

static kmip_status versions_with(kmip_client *client, kmip_error **error)
{
    kmip_discover_versions_request request = KMIP_DISCOVER_VERSIONS_REQUEST_INIT;
    kmip_discover_versions_response answer = KMIP_DISCOVER_VERSIONS_RESPONSE_INIT;
    const kmip_status status = kmip_discover_versions(client, &request, &answer, error);
    if (status == KMIP_STATUS_OK) {
        kmip_response_free(&answer);
    }
    return status;
}

/* A key made, read and destroyed with this client. */
static bool a_key_with(session *s, kmip_client *client)
{
    char *id = NULL;
    if (!step(s, "Create", create_with(client, 256, &id, &s->error))) {
        return false;
    }
    keep_memory(s, id);
    track(s, id);
    return step(s, "Get", get_with(client, id, &s->error)) &&
           step(s, "Destroy", destroy_with(client, id, &s->error));
}

/* ---- Pools ------------------------------------------------------------------- */

static void release_pool(void *pool)
{
    kmip_pool_free(pool);
}

static kmip_pool *pool_of(session *s, size_t size)
{
    kmip_pool *pool = NULL;
    if (!step(s, "connect", kmip_pool_new(&options_of(s)->options, size, &pool, &s->error))) {
        return NULL;
    }
    keep_other(s, pool, release_pool);
    return pool;
}

static bool closed(session *s, const char *what, kmip_status status)
{
    const kmip_error *error = NULL;
    if (!must_fail(s, keep_format(s, "%s works with the pool closed", what), status, &error)) {
        return false;
    }
    const char *says = error_message(status, error);
    return ensure(s, status == KMIP_STATUS_CONFIGURATION && strstr(says, "closed") != NULL,
                  "%s says \"%s\", and not that the pool is closed", what, says);
}

static bool all_other(session *s, const strings *ids, size_t expected)
{
    strings other = {0};
    for (size_t i = 0; i < ids->count; i++) {
        if (!strings_contain(&other, ids->items[i])) {
            strings_add(&other, ids->items[i]);
        }
    }
    const size_t count = other.count;
    strings_free(&other);
    return ensure(s, count == expected, "%zu other keys, not %zu", count, expected);
}

/* What a thread does, and how it ended. */
typedef struct work {
    const kmip_pool *pool;
    pthread_t thread;
    bool started;
    strings made;
    kmip_status status;
    kmip_error *error;
} work;

static void *thread_of_the_pool(void *argument)
{
    work *mine = argument;
    for (int i = 0; mine->status == KMIP_STATUS_OK && i < 3; i++) {
        kmip_client *client = NULL;
        char *id = NULL;
        mine->status = kmip_pool_acquire(mine->pool, &client, &mine->error);
        if (mine->status == KMIP_STATUS_OK) {
            mine->status = create_with(client, 256, &id, &mine->error);
        }
        if (mine->status == KMIP_STATUS_OK) {
            strings_add(&mine->made, id);
            /* The client compares: an answer of another thread is an error. */
            mine->status = get_with(client, id, &mine->error);
        }
        if (mine->status == KMIP_STATUS_OK) {
            mine->status = destroy_with(client, id, &mine->error);
        }
        free(id);
        kmip_client_free(client);
    }
    return NULL;
}

static bool pool_shared(session *s, const void *argument)
{
    (void)argument;
    const kmip_pool *pool = pool_of(s, 2);
    if (pool == NULL) {
        return false;
    }
    const size_t count = concurrency();
    work *threads = keep_new(s, count * sizeof *threads);
    bool passed = true;
    for (size_t i = 0; i < count; i++) {
        threads[i].pool = pool;
        threads[i].started =
            pthread_create(&threads[i].thread, NULL, thread_of_the_pool, &threads[i]) == 0;
    }
    /* Destroyed by its thread, and by the check if that failed. */
    strings made = {0};
    for (size_t i = 0; i < count; i++) {
        if (!threads[i].started) {
            passed = fail_wrong(s, "this program could not start a thread");
            continue;
        }
        pthread_join(threads[i].thread, NULL);
        for (size_t j = 0; j < threads[i].made.count; j++) {
            strings_add(&made, threads[i].made.items[j]);
            track(s, threads[i].made.items[j]);
        }
        strings_free(&threads[i].made);
        if (threads[i].status != KMIP_STATUS_OK) {
            passed = fail_step(s, "a thread of the pool", threads[i].status, threads[i].error);
        }
    }
    passed = passed && all_other(s, &made, count * 3) &&
             ensure(s, kmip_pool_in_use(pool) == 0 && kmip_pool_idle(pool) <= 2,
                    "%zu connections in use and %zu idle", kmip_pool_in_use(pool),
                    kmip_pool_idle(pool));
    strings_free(&made);
    return passed;
}

static bool pool_closed(session *s, const void *argument)
{
    (void)argument;
    const kmip_pool *pool = pool_of(s, 2);
    kmip_client *client = NULL, *another = NULL;
    if (pool == NULL || !step(s, "connect", kmip_pool_acquire(pool, &client, &s->error))) {
        return false;
    }
    keep_other(s, client, release_client);
    kmip_pool_close_now(pool);
    if (!closed(s, "a request of the client that was lent", versions_with(client, &s->error))) {
        return false;
    }
    const kmip_status status = kmip_pool_acquire(pool, &another, &s->error);
    kmip_client_free(another);
    return closed(s, "asking the pool for another", status);
}

/* ---- The asynchronous pool ----------------------------------------------------- */

/* Of what other threads tell the checks: the answers of an asynchronous pool,
 * and the lines of a trace or of the log. */
static pthread_mutex_t LOCK = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t ANSWERED = PTHREAD_COND_INITIALIZER;

/* A request that was given to an asynchronous pool. */
typedef struct answer {
    bool ready;
    kmip_status status;
    kmip_error *error;
    char *id;                  /* of a Create or a Get */
    kmip_async_client *client; /* of kmip_async_pool_acquire */
} answer;

static void answered(answer *to, kmip_status status, const kmip_error *error)
{
    pthread_mutex_lock(&LOCK);
    to->status = status;
    to->error = error != NULL ? kmip_error_clone(error) : NULL;
    to->ready = true;
    pthread_cond_broadcast(&ANSWERED);
    pthread_mutex_unlock(&LOCK);
}

static void on_create(void *user, kmip_status status, const void *response,
                      const kmip_error *error)
{
    answer *to = user;
    if (status == KMIP_STATUS_OK) {
        to->id = copy_text(((const kmip_create_response *)response)->unique_identifier.text);
    }
    answered(to, status, error);
}

static void on_get(void *user, kmip_status status, const void *response, const kmip_error *error)
{
    answer *to = user;
    if (status == KMIP_STATUS_OK) {
        to->id = copy_text(((const kmip_get_response *)response)->unique_identifier.text);
    }
    answered(to, status, error);
}

static void on_done(void *user, kmip_status status, const void *response, const kmip_error *error)
{
    (void)response;
    answered(user, status, error);
}

static void on_client(void *user, kmip_status status, kmip_async_client *client,
                      const kmip_error *error)
{
    answer *to = user;
    to->client = client;
    answered(to, status, error);
}

/* A request that was not taken has its answer already: nobody will be called. */
static void given(session *s, answer *to, kmip_status status)
{
    if (status != KMIP_STATUS_OK) {
        to->error = s->error;
        s->error = NULL;
        to->status = status;
        to->ready = true;
    }
}

/* Waits for every answer: the library writes in them until then. It has a
 * limit of its own for each request, so this ends. */
static void wait_for(answer *answers, size_t count)
{
    pthread_mutex_lock(&LOCK);
    for (size_t i = 0; i < count; i++) {
        while (!answers[i].ready) {
            pthread_cond_wait(&ANSWERED, &LOCK);
        }
    }
    pthread_mutex_unlock(&LOCK);
}

/* Fails with what was wrong with the first that failed, and lets go of what
 * the answers have; the identifiers are the session's. */
static bool all_well(session *s, const char *name, answer *answers, size_t count)
{
    bool passed = true;
    for (size_t i = 0; i < count; i++) {
        if (answers[i].id != NULL) {
            keep_memory(s, answers[i].id);
        }
        if (answers[i].status != KMIP_STATUS_OK) {
            passed = fail_step(s, name, answers[i].status, answers[i].error);
            answers[i].error = NULL;
        }
    }
    return passed;
}

static void give_create(session *s, const kmip_async_pool *pool, answer *to)
{
    kmip_attributes *attributes = keep_attributes(s);
    kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
    kmip_status status = aes_key(&request, attributes, 256, &s->error);
    if (status == KMIP_STATUS_OK) {
        status = kmip_async_create(pool, &request, on_create, to, &s->error);
    }
    given(s, to, status);
}

static void give_get(session *s, const kmip_async_pool *pool, const char *id, answer *to)
{
    kmip_get_request request = KMIP_GET_REQUEST_INIT;
    request.unique_identifier.text = id;
    given(s, to, kmip_async_get(pool, &request, on_get, to, &s->error));
}

static void give_destroy(session *s, const kmip_async_pool *pool, const char *id, answer *to)
{
    kmip_destroy_request request = KMIP_DESTROY_REQUEST_INIT;
    request.unique_identifier.text = id;
    given(s, to, kmip_async_destroy(pool, &request, on_done, to, &s->error));
}

static void give_versions(session *s, const kmip_async_pool *pool, answer *to)
{
    kmip_discover_versions_request request = KMIP_DISCOVER_VERSIONS_REQUEST_INIT;
    given(s, to, kmip_async_discover_versions(pool, &request, on_done, to, &s->error));
}

static void release_async_pool(void *pool)
{
    kmip_async_pool_free(pool);
}

static kmip_async_pool *async_pool_of(session *s, size_t size)
{
    kmip_async_pool *pool = NULL;
    if (!step(s, "connect",
              kmip_async_pool_new(&options_of(s)->options, size, NULL, &pool, &s->error))) {
        return NULL;
    }
    keep_other(s, pool, release_async_pool);
    return pool;
}

/* Waits for the pool to have nothing in use: a connection that was abandoned
 * is closed later. */
static bool at_rest(session *s, const kmip_async_pool *pool)
{
    const struct timespec pause = {0, 10 * 1000000L};
    for (int i = 0; i < 3000 && kmip_async_pool_in_use(pool) != 0; i++) {
        nanosleep(&pause, NULL);
    }
    const size_t in_use = kmip_async_pool_in_use(pool);
    return ensure(s, in_use == 0, "%zu connections in use, 30 seconds later", in_use);
}

static bool async_many_at_once(session *s, const void *argument)
{
    (void)argument;
    const kmip_async_pool *pool = async_pool_of(s, 2);
    if (pool == NULL) {
        return false;
    }
    const size_t count = concurrency();
    answer *creates = keep_new(s, count * sizeof *creates);
    answer *gets = keep_new(s, count * sizeof *gets);
    answer *destroys = keep_new(s, count * sizeof *destroys);
    for (size_t i = 0; i < count; i++) {
        give_create(s, pool, &creates[i]);
    }
    wait_for(creates, count);
    /* Every one that was made, before the first failure ends it. */
    for (size_t i = 0; i < count; i++) {
        if (creates[i].id != NULL) {
            track(s, creates[i].id);
        }
    }
    if (!all_well(s, "Create", creates, count)) {
        return false;
    }
    for (size_t i = 0; i < count; i++) {
        give_get(s, pool, creates[i].id, &gets[i]);
    }
    wait_for(gets, count);
    if (!all_well(s, "Get", gets, count)) {
        return false;
    }
    strings made = {0};
    bool same = true;
    for (size_t i = 0; i < count; i++) {
        strings_add(&made, creates[i].id);
        same = same && strcmp(gets[i].id, creates[i].id) == 0;
        give_destroy(s, pool, creates[i].id, &destroys[i]);
    }
    wait_for(destroys, count);
    const bool passed = ensure(s, same, "a Get has the key that another asked for") &&
                        all_well(s, "Destroy", destroys, count) && at_rest(s, pool) &&
                        ensure(s, kmip_async_pool_idle(pool) <= 2, "%zu idle connections",
                               kmip_async_pool_idle(pool)) &&
                        all_other(s, &made, count);
    strings_free(&made);
    return passed;
}

static bool a_key_with_one_client(session *s, const kmip_async_pool *pool,
                                  const kmip_async_pool *client)
{
    answer made = {0}, got = {0}, gone = {0};
    give_create(s, client, &made);
    wait_for(&made, 1);
    if (!all_well(s, "Create", &made, 1)) {
        return false;
    }
    track(s, made.id);
    give_get(s, client, made.id, &got);
    wait_for(&got, 1);
    if (!all_well(s, "Get", &got, 1) ||
        !ensure(s, kmip_async_pool_in_use(pool) == 1 && kmip_async_pool_idle(pool) == 0,
                "%zu connections in use and %zu idle", kmip_async_pool_in_use(pool),
                kmip_async_pool_idle(pool))) {
        return false;
    }
    give_destroy(s, client, made.id, &gone);
    wait_for(&gone, 1);
    return all_well(s, "Destroy", &gone, 1);
}

static bool async_one_client(session *s, const void *argument)
{
    (void)argument;
    const kmip_async_pool *pool = async_pool_of(s, 2);
    if (pool == NULL) {
        return false;
    }
    answer taken = {0};
    given(s, &taken, kmip_async_pool_acquire(pool, on_client, &taken, &s->error));
    wait_for(&taken, 1);
    if (!all_well(s, "connect", &taken, 1)) {
        return false;
    }
    const bool passed = a_key_with_one_client(s, pool, kmip_async_client_pool(taken.client));
    kmip_async_client_free(taken.client);
    return passed && at_rest(s, pool);
}

/* It only reads: what is cancelled may have been done. */
static bool async_after_a_cancel(session *s, const void *argument)
{
    (void)argument;
    answer asked[6] = {0}, after = {0};
    const size_t count = sizeof asked / sizeof asked[0];
    const kmip_async_pool *pool = async_pool_of(s, 1);
    if (pool == NULL) {
        return false;
    }
    for (size_t i = 0; i < count; i++) {
        give_versions(s, pool, &asked[i]);
    }
    for (size_t i = 0; i < count; i += 2) {
        /* The answer lives until all have come, so nobody else has its address. */
        kmip_async_pool_cancel(pool, &asked[i]);
    }
    wait_for(asked, count);
    bool passed = true;
    for (size_t i = 0; i < count; i++) {
        /* One that was cancelled may have ended before. */
        if (asked[i].status == KMIP_STATUS_CANCELLED) {
            passed = ensure(s, i % 2 == 0, "a request that nobody cancelled ended so: %s",
                            error_message(asked[i].status, asked[i].error)) &&
                     passed;
            kmip_error_free(asked[i].error);
        } else if (asked[i].status != KMIP_STATUS_OK) {
            passed = fail_step(s, "Discover Versions", asked[i].status, asked[i].error);
        }
    }
    if (!passed) {
        return false;
    }
    give_versions(s, pool, &after);
    wait_for(&after, 1);
    return all_well(s, "Discover Versions after the cancelled ones", &after, 1) &&
           at_rest(s, pool);
}

/* ---- Batches --------------------------------------------------------------------- */

static bool add_create(session *s, kmip_batch *batch, int32_t bits, size_t *receipt)
{
    kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
    kmip_status status =
        aes_key(&request, keep_attributes(s), bits, &s->error);
    if (status == KMIP_STATUS_OK) {
        status = kmip_batch_add_create(batch, &request, receipt, &s->error);
    }
    return step(s, "write the batch", status);
}

static bool has_bits(session *s, const char *id, size_t bits)
{
    kmip_bytes key;
    return kit_get_bytes(s, id, &key) &&
           ensure(s, key.len * 8 == bits, "the key of %zu bits has %zu", bits, key.len * 8);
}

static bool batch_answers(session *s, const void *argument)
{
    (void)argument;
    if (session_client(s) == NULL) {
        return false;
    }
    kmip_batch *batch = keep_batch(s, kmip_batch_new(s->client));
    size_t first = 0, none = 0, last = 0;
    kmip_get_request missing = KMIP_GET_REQUEST_INIT;
    missing.unique_identifier.text = NO_SUCH;
    kmip_batch_results *results = NULL;
    if (!step(s, "write the batch",
              kmip_batch_set_error_continuation(
                  batch, KMIP_BATCH_ERROR_CONTINUATION_OPTION_CONTINUE, &s->error)) ||
        !add_create(s, batch, 256, &first) ||
        !step(s, "write the batch", kmip_batch_add_get(batch, &missing, &none, &s->error)) ||
        !add_create(s, batch, 128, &last) ||
        !session_settle(s, "send the batch", kmip_batch_send(batch, &results, &s->error), NULL)) {
        return false;
    }
    keep_results(s, results);
    /* Both are noted before any failure ends the check. */
    const size_t receipts[] = {first, last};
    const char *made[2] = {NULL, NULL};
    kmip_status failed = KMIP_STATUS_OK;
    kmip_error *why = NULL;
    for (size_t i = 0; i < 2; i++) {
        kmip_create_response created = KMIP_CREATE_RESPONSE_INIT;
        kmip_error *error = NULL;
        const kmip_status status = kmip_batch_get_create(results, receipts[i], &created, &error);
        if (status == KMIP_STATUS_OK) {
            made[i] = keep_text(s, created.unique_identifier.text);
            track(s, made[i]);
            kmip_response_free(&created);
        } else if (failed == KMIP_STATUS_OK) {
            failed = status;
            why = error;
        } else {
            kmip_error_free(error);
        }
    }
    kmip_get_response there = KMIP_GET_RESPONSE_INIT;
    const kmip_status status = kmip_batch_get_get(results, none, &there, &s->error);
    if (status != KMIP_STATUS_SERVER) {
        kmip_error_free(why);
        if (status == KMIP_STATUS_OK) {
            kmip_response_free(&there);
            return fail_wrong(s, "a Get of what is not there has an object");
        }
        return step(s, "the Get between them", status);
    }
    if (failed != KMIP_STATUS_OK) {
        return fail_step(s, "Create in the batch", failed, why);
    }
    return has_bits(s, made[0], 256) && has_bits(s, made[1], 128);
}

/* ---- Connections that are lost ----------------------------------------------------- */

static void release_relay(void *between)
{
    relay_free(between);
}

/* A client through a relay, and a key made with it. */
static bool through(session *s, relay **between, const char **id)
{
    /* A connection for each request has none to lose between two. */
    if (connection_option() == KMIP_CONNECTION_PER_REQUEST) {
        return fail_not_run(s, "needs --connection persistent");
    }
    *between = relay_new(option("host"), transport_port(s->config.transport));
    if (!ensure(s, *between != NULL, "the relay of this program does not start")) {
        return false;
    }
    keep_other(s, *between, release_relay);
    session_reach(s, (reach){.address = "127.0.0.1", .port = relay_port(*between)});
    const kmip_item *key = NULL;
    if (!kit_create_aes(s, 256, CIPHER_USAGE, id) || !kit_get(s, *id, &key)) {
        return false;
    }
    return relay_connections(*between) == 1 ||
           fail_not_run(s, "the server closes the connection after each answer");
}

static bool connections(session *s, relay *between, unsigned expected)
{
    const unsigned had = relay_connections(between);
    return ensure(s, had == expected, "the client opened %u connections, not %u", had, expected);
}

/* `order` is what the relay does before the next Get, which must work. */
static bool got_again(session *s, const void *order)
{
    relay *between = NULL;
    const char *id = NULL;
    const kmip_item *key = NULL;
    if (!through(s, &between, &id)) {
        return false;
    }
    relay_tell(between, *(const relay_order *)order);
    return kit_get(s, id, &key) && connections(s, between, 2);
}

static bool not_sent_again(session *s, const void *argument)
{
    (void)argument;
    relay *between = NULL;
    const char *id = NULL;
    if (!through(s, &between, &id) || session_client(s) == NULL) {
        return false;
    }
    relay_tell(between, RELAY_CUT_REQUEST);
    /* Not through the session, which would open another connection. */
    char *made = NULL;
    const kmip_status status = create_with(s->client, 256, &made, &s->error);
    if (made != NULL) {
        track(s, made);
        free(made);
    }
    const kmip_error *error = NULL;
    const kmip_item *key = NULL;
    return must_fail(s, "the Create was sent again", status, &error) &&
           ensure(s, kmip_error_is_connection_failure(error),
                  "it is not told as a connection that was lost: %s",
                  error_message(status, error)) &&
           ensure(s, !kmip_error_nothing_was_sent(error), "the error says that nothing was sent") &&
           connections(s, between, 1) &&
           /* The client is as good as before. */
           kit_get(s, id, &key) && connections(s, between, 2);
}

/* ---- Hooks, events and the log ------------------------------------------------------- */

static bool set_hook(session *s, kmip_request_hook hook, void *user)
{
    return session_client(s) != NULL &&
           step(s, "set the hook",
                kmip_client_set_request_hook(s->client, hook, user, &s->error));
}

/* No other check has to inherit the hook. */
static void no_hook(session *s)
{
    if (s->client != NULL) {
        (void)kmip_client_set_request_hook(s->client, NULL, NULL, NULL);
    }
}

static void refuse_destroy(void *user, const uint8_t *message, size_t length,
                           kmip_verdict *verdict)
{
    (void)user;
    kmip_item *read = NULL;
    if (kmip_item_decode(KMIP_ENCODING_TTLV, message, length, NULL, &read, NULL) != KMIP_STATUS_OK) {
        kmip_verdict_refuse(verdict, "a request that cannot be read", NULL);
        return;
    }
    for (size_t i = 0; i < kmip_item_count(read); i++) {
        if (child_enumeration(kmip_item_at(read, i), KMIP_TAG_OPERATION) ==
            KMIP_OPERATION_DESTROY) {
            kmip_verdict_refuse(verdict, "not on a friday", NULL);
        }
    }
    kmip_item_free(read);
}

static bool hook_refuses(session *s, const void *argument)
{
    (void)argument;
    const char *id = NULL;
    if (!kit_create_aes(s, 256, CIPHER_USAGE, &id) || !set_hook(s, refuse_destroy, NULL)) {
        return false;
    }
    const kmip_status status = destroy_with(s->client, id, &s->error);
    no_hook(s);
    const kmip_error *error = NULL;
    if (!must_fail(s, "the Destroy was sent", status, &error)) {
        return false;
    }
    const char *says = error_message(status, error);
    return ensure(s, status == KMIP_STATUS_REFUSED && strstr(says, "not on a friday") != NULL,
                  "the error is not of the hook: %s", says) &&
           ensure(s, kmip_error_nothing_was_sent(error),
                  "the error does not say that nothing was sent") &&
           session_settle(s, "Destroy", destroy_with(s->client, id, &s->error), NULL);
}

/* Puts the attribute `user` in each Create. */
static void fill(void *user, const uint8_t *message, size_t length, kmip_verdict *verdict)
{
    kmip_item *read = NULL;
    kmip_buffer filled = KMIP_BUFFER_INIT;
    bool readable =
        kmip_item_decode(KMIP_ENCODING_TTLV, message, length, NULL, &read, NULL) == KMIP_STATUS_OK;
    for (size_t i = 0; readable && i < kmip_item_count(read); i++) {
        kmip_item *item = kmip_item_at_mut(read, i);
        if (child_enumeration(item, KMIP_TAG_OPERATION) != KMIP_OPERATION_CREATE) {
            continue;
        }
        kmip_item *payload = NULL, *attributes = NULL;
        for (size_t j = 0; j < kmip_item_count(item); j++) {
            if (kmip_item_tag(kmip_item_at(item, j)) == KMIP_TAG_REQUEST_PAYLOAD) {
                payload = kmip_item_at_mut(item, j);
            }
        }
        for (size_t j = 0; j < kmip_item_count(payload); j++) {
            if (kmip_item_tag(kmip_item_at(payload, j)) == KMIP_TAG_ATTRIBUTES) {
                attributes = kmip_item_at_mut(payload, j);
            }
        }
        readable = attributes != NULL;
        if (readable) {
            kmip_item_add(attributes, kmip_item_clone(user));
        }
    }
    if (!readable ||
        kmip_item_encode(read, KMIP_ENCODING_TTLV, NULL, &filled, NULL) != KMIP_STATUS_OK ||
        kmip_verdict_fill(verdict, filled.data, filled.len, NULL) != KMIP_STATUS_OK) {
        kmip_verdict_refuse(verdict, "a Create that cannot be read", NULL);
    }
    kmip_buffer_free(&filled);
    kmip_item_free(read);
}

static bool hook_fills(session *s, const void *argument)
{
    (void)argument;
    const char *name = new_name(s);
    kmip_item *given_name = keep_item(s, session_version(s) >= KMIP_VERSION_3_0
                                             ? kmip_item_text(KMIP_TAG_NAME, name)
                                             : make_name(name));
    kmip_attributes *attributes = keep_attributes(s);
    kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
    if (!step(s, "Create",
              kmip_create_request_set_aes_key(&request, attributes, 256, KMIP_KEY_PURPOSE_ENCRYPT, &s->error))) {
        return false;
    }
    kmip_attributes_add_mask(attributes, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK, CIPHER_USAGE);
    kmip_create_response made = KMIP_CREATE_RESPONSE_INIT;
    const bool created =
        set_hook(s, fill, given_name) && GO(s, "Create", kmip_create, &request, &made);
    no_hook(s);
    if (!created) {
        return false;
    }
    track(s, made.unique_identifier.text);
    const kmip_item *has = NULL;
    return kit_attribute(s, made.unique_identifier.text, KMIP_TAG_NAME, &has) &&
           ensure(s, has != NULL && item_equal(has, given_name),
                  "the key has the name %s, and not the one of the hook", item_line(s, has));
}

/* What a trace or the log was told, from any thread: lines. */
static void release_lines(void *lines)
{
    strings_free(lines);
    free(lines);
}

static strings *new_lines(session *s)
{
    strings *lines = allocate(sizeof *lines);
    *lines = (strings){0};
    keep_other(s, lines, release_lines);
    return lines;
}

static void hear(strings *lines, const char *line)
{
    pthread_mutex_lock(&LOCK);
    strings_add(lines, line);
    pthread_mutex_unlock(&LOCK);
}

static void forget_lines(strings *lines)
{
    pthread_mutex_lock(&LOCK);
    strings_free(lines);
    *lines = (strings){0};
    pthread_mutex_unlock(&LOCK);
}

static void on_call(void *user, const kmip_event *event)
{
    if (event->kind == KMIP_EVENT_CALL) {
        char *line = format_text("(\"%s\", %s)", event->operation != NULL ? event->operation : "",
                                 event->error_kind == 0 ? "true" : "false");
        hear(user, line);
        free(line);
    }
}

/* A client that tells `trace` what it does; what it told of connecting is not
 * of the program, and is forgotten. */
static kmip_client *traced(session *s, kmip_trace_function trace, strings *lines)
{
    connecting *how = options_of(s);
    how->options.trace = trace;
    how->options.trace_user = lines;
    kmip_client *client = connect_with(s, "connect", how);
    forget_lines(lines);
    return client;
}

static bool an_event_for_each_call(session *s, const void *argument)
{
    (void)argument;
    strings *lines = new_lines(s);
    kmip_client *client = traced(s, on_call, lines);
    const kmip_error *error = NULL;
    if (client == NULL || !a_key_with(s, client) ||
        !must_fail(s, "a Get of what is not there works", get_with(client, NO_SUCH, &s->error),
                   &error)) {
        return false;
    }
    const char *events = keep_memory(s, strings_join(lines, ", "));
    return ensure(s,
                  strcmp(events, "(\"Create\", true), (\"Get\", true), (\"Destroy\", true), "
                                 "(\"Get\", false)") == 0,
                  "the events are [%s]", events);
}

static const char PASSWORD[] = "kmipkit-hunter2-hunter2";

static void on_log(void *context, uint32_t level, const char *target, const char *line)
{
    (void)level;
    (void)target;
    hear(context, line);
}

static bool a_password(session *s)
{
    kmip_item *secret = keep_item(s, kmip_item_structure(KMIP_TAG_SECRET_DATA));
    kmip_item_add(secret, kmip_item_enumeration(KMIP_TAG_SECRET_DATA_TYPE,
                                                KMIP_SECRET_DATA_TYPE_PASSWORD));
    kmip_item_add(secret, make_key_block(KMIP_KEY_FORMAT_TYPE_RAW, text_bytes(PASSWORD), 0, 0));
    kmip_attributes *attributes = keep_attributes(s);
    kmip_attributes_add_mask(attributes, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK,
                             KMIP_CRYPTOGRAPHIC_USAGE_MASK_DERIVE_KEY);
    const char *id = NULL;
    kmip_bytes read;
    return kit_register(s, secret, attributes, &id) &&
           kit_get_bytes_of(s, id, KMIP_OBJECT_TYPE_SECRET_DATA, &read) &&
           ensure(s, bytes_equal(read, text_bytes(PASSWORD)),
                  "the password read is not the one registered") &&
           session_client(s) != NULL &&
           session_settle(s, "Destroy", destroy_with(s->client, id, &s->error), NULL);
}

static bool no_secret_in_the_log(session *s, const void *argument)
{
    (void)argument;
    const char *set = getenv("KMIPKIT_LOG");
    if (set != NULL && *set != '\0') {
        return fail_not_run(s, "the log of this run goes where KMIPKIT_LOG says");
    }
    strings *lines = new_lines(s);
    if (!step(s, "turn the log on", kmip_log_set(KMIP_LOG_TRACE, on_log, lines))) {
        return false;
    }
    const bool passed = a_password(s);
    kmip_log_set(KMIP_LOG_OFF, NULL, NULL);
    if (!passed || !ensure(s, lines->count > 0, "the library logged nothing")) {
        return false;
    }
    char hexadecimal[2 * sizeof PASSWORD] = "";
    for (size_t i = 0; i < sizeof PASSWORD - 1; i++) {
        snprintf(hexadecimal + 2 * i, 3, "%02x", (unsigned)(unsigned char)PASSWORD[i]);
    }
    bool found = false;
    for (size_t i = 0; i < lines->count; i++) {
        char *line = lines->items[i];
        found = found || strstr(line, PASSWORD) != NULL;
        for (char *at = line; *at != '\0'; at++) {
            *at = (char)tolower((unsigned char)*at);
        }
        found = found || strstr(line, hexadecimal) != NULL;
    }
    /* Not which: the report must not show it either. */
    return ensure(s, !found, "a line of the log has the password");
}

/* ---- Errors --------------------------------------------------------------------------- */

static bool refused_by_the_server(session *s, const void *argument)
{
    (void)argument;
    const kmip_error *error = NULL;
    if (session_client(s) == NULL) {
        return false;
    }
    const kmip_status status = get_with(s->client, NO_SUCH, &s->error);
    if (!must_fail(s, "a Get of what is not there works", status, &error) ||
        !ensure(s, !kmip_error_nothing_was_sent(error), "the error says that nothing was sent")) {
        return false;
    }
    if (status != KMIP_STATUS_SERVER) {
        s->error = kmip_error_clone(error);
        return session_settle(s, "Get", status, NULL);
    }
    const uint32_t result = kmip_error_result_status(error);
    if (!ensure(s, result == KMIP_RESULT_STATUS_OPERATION_FAILED, "the Result Status is %s",
                maybe_enum(s, KMIP_TAG_RESULT_STATUS, result)) ||
        !ensure(s, kmip_error_result_reason(error) != 0, "the error has no Result Reason")) {
        return false;
    }
    /* KMIP lets a server leave it out. */
    const char *message = kmip_error_result_message(error);
    if (message == NULL || *message == '\0') {
        note(s, "the server gives no Result Message");
    }
    return true;
}

/* ---- Calls written by the program -------------------------------------------------------- */

static void on_request(void *user, const kmip_event *event)
{
    if (event->kind == KMIP_EVENT_REQUEST) {
        hear(user, event->message != NULL ? event->message : "");
    }
}

static bool shown_is_sent(session *s, const void *argument)
{
    (void)argument;
    strings *lines = new_lines(s);
    kmip_client *client = traced(s, on_request, lines);
    kmip_attributes *attributes = keep_attributes(s);
    kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
    char *shown = NULL;
    if (client == NULL ||
        !step(s, "write the request",
              kmip_create_request_set_aes_key(&request, attributes, 256, KMIP_KEY_PURPOSE_ENCRYPT, &s->error))) {
        return false;
    }
    kmip_attributes_add_mask(attributes, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK, CIPHER_USAGE);
    if (!step(s, "validate the request",
              kmip_request_validate(client, KMIP_OPERATION_CREATE, &request, NULL, &s->error)) ||
        !step(s, "show the request",
              kmip_request_preview(client, KMIP_OPERATION_CREATE, &request, NULL, &shown,
                                   &s->error))) {
        return false;
    }
    keep_string(s, shown);
    kmip_create_response made = KMIP_CREATE_RESPONSE_INIT;
    if (!ensure(s, lines->count == 0, "showing it sent it") ||
        !step(s, "Create", kmip_create(client, &request, &made, &s->error))) {
        return false;
    }
    track(s, made.unique_identifier.text);
    kmip_response_free(&made);
    return ensure(s, lines->count == 1 && strcmp(lines->items[0], shown) == 0,
                  "what was shown is not what was sent: %s / %s", shown,
                  (const char *)keep_memory(s, strings_join(lines, ", ")));
}

static bool already_encoded(session *s, const void *argument)
{
    (void)argument;
    const uint32_t version = session_version(s);
    kmip_item *message = keep_item(s, kmip_item_structure(KMIP_TAG_REQUEST_MESSAGE));
    kmip_item *header = kmip_item_structure(KMIP_TAG_REQUEST_HEADER);
    kmip_item *number = kmip_item_structure(KMIP_TAG_PROTOCOL_VERSION);
    kmip_item_add(number,
                  kmip_item_integer(KMIP_TAG_PROTOCOL_VERSION_MAJOR, (int32_t)(version >> 8)));
    kmip_item_add(number,
                  kmip_item_integer(KMIP_TAG_PROTOCOL_VERSION_MINOR, (int32_t)(version & 0xff)));
    kmip_item_add(header, number);
    if (version < KMIP_VERSION_3_0) {
        kmip_item_add(header, kmip_item_integer(KMIP_TAG_BATCH_COUNT, 1));
    }
    kmip_item_add(message, header);
    kmip_item *asked = kmip_item_structure(KMIP_TAG_BATCH_ITEM);
    kmip_item_add(asked, kmip_item_enumeration(KMIP_TAG_OPERATION,
                                               KMIP_OPERATION_DISCOVER_VERSIONS));
    kmip_item_add(asked, kmip_item_structure(KMIP_TAG_REQUEST_PAYLOAD));
    kmip_item_add(message, asked);
    kmip_buffer bytes = KMIP_BUFFER_INIT, answered_bytes = KMIP_BUFFER_INIT;
    if (!step(s, "write the message",
              kmip_item_encode(message, KMIP_ENCODING_TTLV, NULL, &bytes, &s->error))) {
        return false;
    }
    const kmip_bytes sent = keep_buffer(s, bytes);
    if (session_client(s) == NULL ||
        !session_settle(s, "send the message",
                        kmip_client_exchange(s->client, sent.data, sent.len, NULL, &answered_bytes,
                                             &s->error),
                        NULL)) {
        return false;
    }
    const kmip_bytes received = keep_buffer(s, answered_bytes);
    kmip_item *reply = NULL;
    if (!step(s, "read the answer",
              kmip_item_decode(KMIP_ENCODING_TTLV, received.data, received.len, NULL, &reply,
                               &s->error))) {
        return false;
    }
    keep_item(s, reply);
    size_t items = 0;
    uint32_t result = KMIP_RESULT_STATUS_OPERATION_FAILED;
    for (size_t i = 0; i < kmip_item_count(reply); i++) {
        const kmip_item *item = kmip_item_at(reply, i);
        if (kmip_item_tag(item) == KMIP_TAG_BATCH_ITEM) {
            items++;
            kmip_item_get_enumeration(kmip_item_child(item, KMIP_TAG_RESULT_STATUS), &result);
        }
    }
    return ensure(s, items == 1 && result == KMIP_RESULT_STATUS_SUCCESS,
                  "the answer is not one Success: %s", item_line(s, reply));
}

static bool as_the_server_wrote_it(session *s, const void *argument)
{
    (void)argument;
    const char *id = NULL;
    if (!kit_create_aes(s, 256, CIPHER_USAGE, &id) || session_client(s) == NULL) {
        return false;
    }
    kmip_get_attributes_request request = KMIP_GET_ATTRIBUTES_REQUEST_INIT;
    request.unique_identifier.text = id;
    const kmip_item *state = keep_item(s, make_reference(KMIP_TAG_STATE));
    request.attribute_references.items = &state;
    request.attribute_references.count = 1;
    kmip_item *payload = NULL;
    if (!session_settle(s, "Get Attributes",
                        kmip_send_raw(s->client, KMIP_OPERATION_GET_ATTRIBUTES, &request, NULL,
                                      &payload, &s->error),
                        NULL)) {
        return false;
    }
    keep_item(s, payload);
    return ensure(s, kmip_item_child(payload, KMIP_TAG_UNIQUE_IDENTIFIER) != NULL,
                  "the payload has no Unique Identifier") &&
           ensure(s,
                  kmip_item_child(kmip_item_child(payload, KMIP_TAG_ATTRIBUTES), KMIP_TAG_STATE) !=
                      NULL,
                  "the payload has no State");
}

static bool retired(session *s, const void *argument)
{
    (void)argument;
    const char *id = NULL;
    if (!kit_active_aes(s, 256, CIPHER_USAGE, &id) || session_client(s) == NULL) {
        return false;
    }
    const kmip_item *reason = keep_item(
        s, kmip_item_revocation_reason(KMIP_REVOCATION_REASON_CODE_CESSATION_OF_OPERATION, NULL));
    kmip_destroy_response gone = KMIP_DESTROY_RESPONSE_INIT;
    if (!session_settle(s, "retire the key",
                        kmip_retire(s->client, &(kmip_id){.text = id}, reason, 0, &gone, &s->error), &gone)) {
        return false;
    }
    uint32_t state = 0;
    if (!kit_state(s, id, &state)) {
        if (!was_gone(s)) {
            return false;
        }
        forgive(s); /* gone, or known only as destroyed */
        return true;
    }
    return ensure(s, state == KMIP_STATE_DESTROYED || state == KMIP_STATE_DESTROYED_COMPROMISED,
                  "the key that was retired is %s", enum_name(s, KMIP_TAG_STATE, state));
}

/* ---- What the server sends ------------------------------------------------------------------ */

/* How long the server has to send something, in seconds. */
#define WAIT 30

static uint32_t on_put(void *user, const kmip_put_request *put, kmip_refusal *refusal)
{
    (void)refusal;
    char *line = format_text("Put of %s", put->unique_identifier.text);
    strings_add(user, line);
    free(line);
    return 0;
}

static uint32_t on_notify(void *user, const kmip_notify_request *told, kmip_refusal *refusal)
{
    (void)refusal;
    char *line = format_text("Notify of %s", told->unique_identifier.text);
    strings_add(user, line);
    free(line);
    return 0;
}

static void release_listener(void *listener)
{
    kmip_listener_free(listener);
}

/* Serves one connection of the server. What went wrong with it, kept; NULL if
 * nothing did, or if nobody came. */
static const char *serve_one(session *s, const kmip_listener *listener,
                             const kmip_handler *handler)
{
    kmip_incoming *incoming = NULL;
    kmip_connection *connection = NULL;
    const char *what = "the last connection failed";
    kmip_status status = kmip_listener_incoming(listener, &incoming, &s->error);
    const bool nobody = status == KMIP_STATUS_TIMEOUT;
    if (status == KMIP_STATUS_OK) {
        status = kmip_incoming_handshake(incoming, &connection, &s->error);
    }
    if (status == KMIP_STATUS_OK) {
        what = "the last connection ended so";
        status = kmip_connection_serve(connection, handler, NULL, &s->error);
    }
    kmip_connection_free(connection);
    const char *problem =
        status != KMIP_STATUS_OK && !nobody
            ? keep_format(s, "; %s: %s", what, error_message(status, s->error))
            : NULL;
    kmip_error_free(s->error);
    s->error = NULL;
    return problem;
}

static double seconds_now(void)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (double)now.tv_sec + (double)now.tv_nsec / 1e9;
}

static bool told_by_the_server(session *s, const void *argument)
{
    (void)argument;
    kmip_listener_options options = KMIP_LISTENER_OPTIONS_INIT;
    options.address = option("listen");
    options.certificate_file = option("cert");
    options.key_file = option("key");
    options.ca_file = option("ca");
    options.accept_timeout_ms = 1000;
    /* A server may keep its connection open after what it said. */
    options.timeout_ms = 5000;
    kmip_listener *listener = NULL;
    const kmip_status bound = kmip_listener_bind(&options, &listener, &s->error);
    if (!ensure(s, bound == KMIP_STATUS_OK, "the listener of this program: %s",
                error_message(bound, s->error))) {
        return false;
    }
    keep_other(s, listener, release_listener);
    const char *id = NULL;
    if (!kit_active_aes(s, 256, CIPHER_USAGE, &id)) {
        return false;
    }
    if (!kit_revoke(s, id, KMIP_REVOCATION_REASON_CODE_CESSATION_OF_OPERATION)) {
        forgive(s); /* the Destroy is told of too */
    }
    if (session_client(s) == NULL ||
        !session_settle(s, "Destroy", destroy_with(s->client, id, &s->error), NULL)) {
        return false;
    }
    strings *told = new_lines(s);
    kmip_handler handler = KMIP_HANDLER_INIT;
    handler.user = told;
    handler.on_put = on_put;
    handler.on_notify = on_notify;
    const char *last = NULL;
    for (const double until = seconds_now() + WAIT; told->count == 0 && seconds_now() < until;) {
        const char *problem = serve_one(s, listener, &handler);
        last = problem != NULL ? problem : last;
    }
    for (size_t i = 0; i < told->count; i++) {
        note(s, "%s", told->items[i]);
    }
    if (told->count > 0) {
        return true;
    }
    const char *nothing = keep_format(s, "the server sent nothing in %d seconds", WAIT);
    /* KMIP does not say when a server tells: one that was silent did nothing
     * wrong. One that came and could not be served did. */
    return last == NULL ? fail_not_run(s, nothing) : fail_wrong(s, "%s%s", nothing, last);
}

/* ---- The profile of the server ---------------------------------------------------------------- */

static void release_detected(void *detected)
{
    kmip_detected_free(detected);
}

/* The profile there is for this server, or why the check is not run. */
static bool profile_of(session *s, const kmip_profile **profile)
{
    kmip_detected *detected = NULL;
    if (session_client(s) == NULL ||
        !session_settle(s, "Query", kmip_profile_detect(s->client, &detected, &s->error), NULL)) {
        return false;
    }
    keep_other(s, detected, release_detected);
    note(s, "%s", kmip_detected_text(detected));
    if (kmip_detected_profile_count(detected) == 0) {
        const char *product = kmip_detected_product(detected);
        return fail_not_run(s, product == NULL || *product == '\0'
                                   ? "KMIPKit has no profile of its own for this server"
                                   : "KMIPKit has no profile for that version of this server");
    }
    *profile = kmip_detected_profile_at(detected, 0);
    return true;
}

static bool there_is_a_profile(session *s, const void *argument)
{
    (void)argument;
    const kmip_profile *profile = NULL;
    return profile_of(s, &profile);
}

static bool key_with_the_profile(session *s, const void *argument)
{
    (void)argument;
    const kmip_profile *profile = NULL;
    if (!profile_of(s, &profile)) {
        return false;
    }
    connecting *how = options_of(s);
    how->options.profile_product = kmip_profile_product(profile);
    how->options.profile_version = kmip_profile_version(profile);
    kmip_client *client = connect_with(s, "connect with the profile", how);
    return client != NULL && a_key_with(s, client);
}

void checks_client(session *s)
{
    static const relay_order close_all = RELAY_CLOSE_ALL, cut_answer = RELAY_CUT_ANSWER;
    /* The common case pool_shared_by_threads. */
    /* [client-pool/shared-by-threads]
     * More threads than connections take turns: each makes, reads and destroys its keys, and at the
     * end no connection is in use.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Create"/>
     *   <RequestPayload>
     *     <ObjectType type="Enumeration" value="SymmetricKey"/>
     *     <Attributes>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <CryptographicLength type="Integer" value="256"/>
     *       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
     *     </Attributes>
     *   </RequestPayload> */
    check_if(s, AREA_POOL, "Pool: shared by threads",
             "--concurrency threads over 2 connections, 3 keys each",
             "Create; Get; Destroy (each thread, 3 times)", KEYS, pool_shared, NULL);
    /* The common case pool_closed_with_a_client_lent. */
    /* [client-pool/closed-with-a-client-lent]
     * A pool that is closed while a client of it is lent refuses to lend another, and that client
     * cannot send either.
     * No message here: nothing may be sent. */
    check(s, AREA_POOL, "Pool: closed with a client lent", "a pool of 2 connections",
            "Discover Versions, which must not be sent", pool_closed, NULL);

    /* The common case async_pool_with_many_at_once. */
    /* [client-async/many-calls-at-once]
     * Many calls at once over two connections: each has the answer to its own request.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Create"/>
     *   <RequestPayload>
     *     <ObjectType type="Enumeration" value="SymmetricKey"/>
     *     <Attributes>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <CryptographicLength type="Integer" value="256"/>
     *       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
     *     </Attributes>
     *   </RequestPayload> */
    check_if(s, AREA_ASYNC, "Asynchronous pool: many calls at once",
             "--concurrency calls over 2 connections",
             "Create (all at once); Get (all at once); Destroy (all at once)", KEYS,
             async_many_at_once, NULL);
    /* [client-async/one-client-kept-for-several-calls]
     * A client that is kept makes several calls in order, and its connection goes back to the pool.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Create"/>
     *   <RequestPayload>
     *     <ObjectType type="Enumeration" value="SymmetricKey"/>
     *     <Attributes>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <CryptographicLength type="Integer" value="256"/>
     *       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
     *     </Attributes>
     *   </RequestPayload> */
    check_if(s, AREA_ASYNC, "Asynchronous pool: one client kept for several calls",
             "a key made, read and destroyed", "Create; Get; Destroy", KEYS,
             async_one_client, NULL);
    /* The common case async_pool_after_a_cancel. */
    /* [client-cancel/the-pool-goes-on-after-it]
     * Of six requests at once, three are cancelled: the others have their answers, and the pool
     * still works.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="DiscoverVersions"/>
     *   <RequestPayload/> */
    check(s, AREA_CANCEL, "Cancel: the pool goes on after it", "3 of 6 requests over 1 connection",
            "Discover Versions (6 at once, 3 of them cancelled); Discover Versions",
            async_after_a_cancel, NULL);

    /* The common case batch_each_request_has_its_answer. */
    /* [client-batches/each-request-has-its-answer]
     * Three requests in one message: the second one fails, and its error is that of the server,
     * while the first and the third have their keys.
     * KMIP: Request Batch Item (8.3 in 2.0 and 2.1, 8.1.3 in 3.0); Batch Error Continuation Option
     * (9.6 in 2.0 and 2.1, 9.5 in 3.0).
     * It sends, in KMIP 2.1:
     *   <RequestMessage>
     *     <RequestHeader>
     *       <ProtocolVersion>
     *         <ProtocolVersionMajor type="Integer" value="2"/>
     *         <ProtocolVersionMinor type="Integer" value="1"/>
     *       </ProtocolVersion>
     *       <BatchErrorContinuationOption type="Enumeration" value="Continue"/>
     *       <BatchCount type="Integer" value="3"/>
     *     </RequestHeader>
     *     <BatchItem>
     *       <Operation type="Enumeration" value="Create"/>
     *       <UniqueBatchItemID type="ByteString" value="0000000000000000"/>
     *       <RequestPayload>
     *         <ObjectType type="Enumeration" value="SymmetricKey"/>
     *         <Attributes>
     *           <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *           <CryptographicLength type="Integer" value="256"/>
     *           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
     *         </Attributes>
     *       </RequestPayload>
     *     </BatchItem>
     *     <BatchItem>
     *       <Operation type="Enumeration" value="Get"/>
     *       <UniqueBatchItemID type="ByteString" value="0000000000000001"/>
     *       <RequestPayload>
     *         <UniqueIdentifier type="TextString" value="kmipkit-no-such-object"/>
     *       </RequestPayload>
     *     </BatchItem>
     *     <BatchItem>
     *       <Operation type="Enumeration" value="Create"/>
     *       <UniqueBatchItemID type="ByteString" value="0000000000000002"/>
     *       <RequestPayload>
     *         <ObjectType type="Enumeration" value="SymmetricKey"/>
     *         <Attributes>
     *           <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *           <CryptographicLength type="Integer" value="128"/>
     *           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
     *         </Attributes>
     *       </RequestPayload>
     *     </BatchItem>
     *   </RequestMessage> */
    check_if(s, AREA_BATCHES, "Batch: each request has its answer",
             "two keys of other lengths and, between them, an object that is not there",
             "Create (AES-256), Get and Create (AES-128) in a message (Batch Error Continuation "
             "Option: Continue); Get (each key)",
             KEYS, batch_answers, NULL);

    /* [client-retry/a-connection-that-was-closed-is-opened]
     * The other end closes the connection between two requests. The library opens another by
     * itself, and the second is answered.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Get"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *   </RequestPayload> */
    check_if(s, AREA_RETRY, "Retry: a connection that was closed is opened again",
             "closed by the other end between two requests",
             "Create; Get, over a new connection", KEYS, got_again, &close_all);
    /* [client-retry/a-get-whose-answer-was-lost-is-sent]
     * The answer to a Get is lost. The library sends it again, because reading twice changes
     * nothing.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Get"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *   </RequestPayload> */
    check_if(s, AREA_RETRY, "Retry: a Get whose answer was lost is sent again",
             "closed once the server has answered",
             "Create; Get (twice: the first answer is lost)", KEYS, got_again, &cut_answer);
    /* [client-retry/a-create-that-may-have-arrived-is-not]
     * The connection is lost when a Create is sent. The library does not send it again, because
     * there could be two keys: the error says that it may have arrived.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Create"/>
     *   <RequestPayload>
     *     <ObjectType type="Enumeration" value="SymmetricKey"/>
     *     <Attributes>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <CryptographicLength type="Integer" value="256"/>
     *       <Name>
     *         <NameValue type="TextString" value="$NAME_0"/>
     *         <NameType type="Enumeration" value="UninterpretedTextString"/>
     *       </Name>
     *       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
     *     </Attributes>
     *   </RequestPayload> */
    check_if(s, AREA_RETRY, "Retry: a Create that may have arrived is not sent again",
             "closed when it is sent, before the server has it",
             "Create; Create, which is lost; Get (the first key)", KEYS, not_sent_again, NULL);

    /* The common case hook_refuses. */
    /* [client-hooks/refuses-a-request]
     * A function of the program refuses a Destroy: it is never sent, and the error has the reason
     * that the program gave.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Create"/>
     *   <RequestPayload>
     *     <ObjectType type="Enumeration" value="SymmetricKey"/>
     *     <Attributes>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <CryptographicLength type="Integer" value="256"/>
     *       <Name>
     *         <NameValue type="TextString" value="$NAME_0"/>
     *         <NameType type="Enumeration" value="UninterpretedTextString"/>
     *       </Name>
     *       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
     *     </Attributes>
     *   </RequestPayload> */
    check_if(s, AREA_HOOKS, "Hook: refuses a request", "every Destroy",
             "Create; Destroy, which is refused here; Destroy", KEYS, hook_refuses, NULL);
    static const char *const attributes[] = {"Create", "Get Attributes", "Destroy", NULL};
    /* [client-hooks/fills-a-field]
     * A function of the program writes a Name in every Create that has none, and the key has it.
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
    check_if(s, AREA_HOOKS, "Hook: fills a field", "a Name in every Create",
             "Create, without a Name; Get Attributes (Name)", attributes, hook_fills, NULL);
    /* [client-hooks/an-event-for-each-call]
     * The program is told of each of four calls, with its operation, and which one failed.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Get"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *   </RequestPayload> */
    check_if(s, AREA_HOOKS, "Telemetry: an event for each call", "4 calls, one of them refused",
             "Create; Get; Destroy; Get, which fails", KEYS, an_event_for_each_call, NULL);
    static const char *const secret[] = {"Register", "Get", "Destroy", NULL};
    /* [client-hooks/no-secret-in-it]
     * With everything logged, a password that is registered and read is in no line.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Register"/>
     *   <RequestPayload>
     *     <ObjectType type="Enumeration" value="SecretData"/>
     *     <Attributes>
     *       <CryptographicUsageMask type="Integer" value="DeriveKey"/>
     *       <Name>
     *         <NameValue type="TextString" value="$NAME_0"/>
     *         <NameType type="Enumeration" value="UninterpretedTextString"/>
     *       </Name>
     *     </Attributes>
     *     <SecretData>
     *       <SecretDataType type="Enumeration" value="Password"/>
     *       <KeyBlock>
     *         <KeyFormatType type="Enumeration" value="Raw"/>
     *         <KeyValue>
     *           <KeyMaterial type="ByteString" value="(23 bytes)"/>
     *         </KeyValue>
     *       </KeyBlock>
     *     </SecretData>
     *   </RequestPayload> */
    check_if(s, AREA_HOOKS, "Log: no secret in it",
             "a password registered and read, with everything logged",
             "Register (Secret Data); Get; Destroy", secret, no_secret_in_the_log, NULL);

    /* The common case error_of_the_server. */
    static const char *const get[] = {"Get", NULL};
    /* [client-errors/what-the-server-refuses]
     * The error of a Get of an object that is not there says that the server refused it, with its
     * status and its reason.
     * KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Result Reason (9.18 in 2.0 and 2.1, 9.16 in
     * 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Get"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="kmipkit-no-such-object"/>
     *   </RequestPayload> */
    check_if(s, AREA_ERRORS, "Error: what the server refuses", "an object that is not there", "Get",
             get, refused_by_the_server, NULL);
    /* The common case closed_says_so. What is closed is freed
     * (docs/languages.md, note 19). A pool that is closed is in the pools. */
    /* [client-errors/what-was-closed]
     * A client, a pool or an envelope that the program closed refuses to do more, with an error
     * that says so, and closing it again is no error. Rust has none of this: what is closed there
     * cannot be named.
     * No message here: nothing may be sent. */
    not_run(s, AREA_ERRORS, "Error: what was closed",
            "a client, a pool, an asynchronous pool and an envelope, closed twice", "nothing",
            "C has no such thing");

    /* [client-calls/what-is-shown-is-what-is-sent]
     * The library shows a Create as text without sending it, and the message that is sent then is
     * that one.
     * It sends, in KMIP 2.1:
     *   <RequestMessage>
     *     <RequestHeader>
     *       <ProtocolVersion>
     *         <ProtocolVersionMajor type="Integer" value="2"/>
     *         <ProtocolVersionMinor type="Integer" value="1"/>
     *       </ProtocolVersion>
     *       <BatchCount type="Integer" value="1"/>
     *     </RequestHeader>
     *     <BatchItem>
     *       <Operation type="Enumeration" value="Create"/>
     *       <RequestPayload>
     *         <ObjectType type="Enumeration" value="SymmetricKey"/>
     *         <Attributes>
     *           <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *           <CryptographicLength type="Integer" value="256"/>
     *           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
     *         </Attributes>
     *       </RequestPayload>
     *     </BatchItem>
     *   </RequestMessage> */
    check_if(s, AREA_CALLS, "Call: what is shown is what is sent", "a Create", "Create; Destroy",
             KEYS, shown_is_sent, NULL);
    /* [client-calls/a-message-already-encoded]
     * The library sends the bytes of a message that the program wrote, and reads the answer.
     * KMIP: Request Message (8.1 in 2.0 and 2.1, 8.1.1 in 3.0).
     * It sends, in KMIP 2.1:
     *   <RequestMessage>
     *     <RequestHeader>
     *       <ProtocolVersion>
     *         <ProtocolVersionMajor type="Integer" value="2"/>
     *         <ProtocolVersionMinor type="Integer" value="1"/>
     *       </ProtocolVersion>
     *       <BatchCount type="Integer" value="1"/>
     *     </RequestHeader>
     *     <BatchItem>
     *       <Operation type="Enumeration" value="DiscoverVersions"/>
     *       <RequestPayload/>
     *     </BatchItem>
     *   </RequestMessage> */
    check(s, AREA_CALLS, "Call: a message already encoded", "written by the program in TTLV",
            "Discover Versions", already_encoded, NULL);
    /* [client-calls/the-answer-as-the-server-wrote-it]
     * The library gives the payload of an answer as the items that the server wrote, without
     * reading them.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="GetAttributes"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <AttributeReference type="Enumeration" value="State"/>
     *   </RequestPayload> */
    check_if(s, AREA_CALLS, "Call: the answer as the server wrote it",
             "the payload of a Get Attributes", "Create; Get Attributes (State), which the answer has to have", attributes,
             as_the_server_wrote_it, NULL);
    static const char *const life[] = {"Create", "Activate", "Get Attributes", "Destroy", NULL};
    /* [client-calls/an-object-retired]
     * One call takes an Active key out of use and destroys it, with the operations that the version
     * of KMIP has for it.
     * KMIP: Revoke (6.1.40 in 2.0, 6.1.44 in 2.1, 6.1.51 in 3.0); Deactivate (6.1.14 in 3.0);
     * Destroy (6.1.15 in 2.0 and 2.1, 6.1.20 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Destroy"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *   </RequestPayload> */
    check_if(s, AREA_CALLS, "Call: an object retired", "an Active key",
             "Create; Activate; Get Attributes (State); Revoke, or Deactivate in KMIP 3.0; "
             "Destroy",
             life, retired, NULL);

    static const char *const listening[] = {"--listen", "--cert", "--key", "--ca", NULL};
    /* [client-listener/a-notify-or-a-put-of-the-server]
     * A server that is set to do it tells the program, at --listen, that a key changed. Without
     * that option the check is not run.
     * KMIP: Notify (6.2.2); Put (6.2.3).
     * No message here: the message of this check is the one of the server. */
    check_if(s, AREA_LISTENER, "Listener: a Notify or a Put of the server",
             "at --listen, 30 seconds after a key changes",
             "Create; Activate; Revoke; Destroy, and the server sends Notify or Put", listening,
             told_by_the_server, NULL);

    /* [client-profile/the-one-that-fits]
     * The library says which of its profiles is of this server, by the name and the version that
     * the server gives. One it has no profile for is not run.
     * No message here: the message is a Query of the Server Information. */
    check(s, AREA_PROFILE, "Profile: the one that fits", "by what the server says it is",
            "Query (Query Server Information)", there_is_a_profile, NULL);
    /* [client-profile/a-key-with-it]
     * With that profile, a key is made, read and destroyed.
     * No message here: it is sent only to a server that KMIPKit has a profile for: a Query, a
     * Create, a Get and a Destroy. */
    check_if(s, AREA_PROFILE, "Profile: a key with it", "a key made, read and destroyed",
             "Query (Query Server Information); Create; Get; Destroy", KEYS,
             key_with_the_profile, NULL);
}
