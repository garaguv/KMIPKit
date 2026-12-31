/*
 * A transport of the program (kmip_async_pool_over) whose pool is freed while something
 * else of it lives: when kmip_async_pool_free returns the transport is closed, and nothing
 * of it is used again. What it has is freed then, so that a sanitizer sees any later use.
 */

#define _POSIX_C_SOURCE 200809L

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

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

#define OK(call) CHECK((call) == KMIP_STATUS_OK)

/* What the program frees once its pool is. */
struct line {
    _Atomic int closed;
    /* Whether its functions stop half way until `goes_on`, and that one is in there. */
    _Atomic int pauses;
    _Atomic int paused;
    _Atomic int goes_on;
    _Atomic int asked;
    kmip_async_reply *_Atomic reply;
};

static void take(void *user, const uint8_t *request, size_t len, kmip_async_reply *reply)
{
    (void)request;
    (void)len;
    struct line *line = user;
    line->reply = reply;
    line->asked++;
}

static void until(_Atomic int *what)
{
    for (int left = 5000; !*what && left > 0; left--) {
        nanosleep(&(struct timespec){.tv_nsec = 1000000}, NULL);
    }
    CHECK(*what);
}

static void pause_in(struct line *line)
{
    if (line->pauses) {
        line->pauses = 0;
        line->paused = 1;
        until(&line->goes_on);
    }
}

static void closes(void *user)
{
    pause_in(user);
    ((struct line *)user)->closed++;
}

static void says_tls(void *user, kmip_tls_details *details)
{
    pause_in(user);
    kmip_tls_details_set(details, "TLSv1.3", NULL, NULL);
}

struct told {
    _Atomic int done;
    kmip_status status;
    kmip_async_client *client;
};

static void got(void *user, kmip_status status, kmip_async_client *client, const kmip_error *error)
{
    (void)error;
    struct told *told = user;
    told->client = client;
    told->status = status;
    told->done = 1;
}

static void ended(void *user, kmip_status status, const void *response, const kmip_error *error)
{
    (void)response;
    (void)error;
    struct told *told = user;
    told->status = status;
    told->done = 1;
}

static kmip_async_pool *over(struct line *line, uint32_t version)
{
    kmip_async_transport transport = KMIP_ASYNC_TRANSPORT_INIT;
    transport.user = line;
    transport.exchange = take;
    transport.close = closes;
    transport.tls_details = says_tls;
    kmip_async_pool *pool = NULL;
    OK(kmip_async_pool_over(&transport, version, &pool, NULL));
    return pool;
}

static kmip_async_client *taken(kmip_async_pool *pool)
{
    struct told told = {0};
    OK(kmip_async_pool_acquire(pool, got, &told, NULL));
    until(&told.done);
    OK(told.status);
    return told.client;
}

static kmip_async_parts *hashing(const kmip_async_client *client)
{
    kmip_item *sha256 = kmip_item_structure(KMIP_TAG_CRYPTOGRAPHIC_PARAMETERS);
    CHECK(kmip_item_add(sha256, kmip_item_enumeration(KMIP_TAG_HASHING_ALGORITHM,
                                                      KMIP_HASHING_ALGORITHM_SHA_256)));
    kmip_hash_request request = KMIP_HASH_REQUEST_INIT;
    request.cryptographic_parameters = sha256;
    kmip_async_parts *parts = NULL;
    OK(kmip_async_hash_parts(client, &request, NULL, &parts, NULL));
    kmip_item_free(sha256);
    return parts;
}

/* Frees the pool, and what the transport has. */
static void end(kmip_async_pool *pool, struct line *line, const char *order)
{
    kmip_async_pool_free(pool);
    if (line->closed != 1) {
        fprintf(stderr, "%s: closed %d times when the pool was freed\n", order, line->closed);
        failures++;
    }
    memset(line, 0xAB, sizeof *line);
    free(line);
}

enum order { CLIENT, PARTS, PARTS_THEN_CLIENT, CLIENT_THEN_PARTS, ORDERS };

/* What is freed after the pool, in each order. */
static void kept(enum order order)
{
    static const char *const NAMES[] = {"client", "parts", "parts, client", "client, parts"};
    struct line *line = calloc(1, sizeof *line);
    kmip_async_pool *pool = over(line, KMIP_VERSION_2_1);
    kmip_async_client *client = taken(pool);
    kmip_async_parts *parts = order == CLIENT ? NULL : hashing(client);
    if (order == PARTS) { /* As the bindings do: they give every client back first. */
        kmip_async_client_free(client);
        client = NULL;
    }
    end(pool, line, NAMES[order]);
    /* What is used all the same is refused, and does not reach the transport. */
    struct told told = {0};
    if (client != NULL) {
        kmip_query_request query = KMIP_QUERY_REQUEST_INIT;
        const kmip_status status = kmip_async_send(kmip_async_client_pool(client), KMIP_OPERATION_QUERY,
                                                   &query, ended, &told, NULL);
        if (status == KMIP_STATUS_OK) {
            until(&told.done);
            CHECK(told.status == KMIP_STATUS_CONFIGURATION);
        }
    }
    if (parts != NULL) {
        told.done = 0;
        if (kmip_async_parts_finish(parts, ended, &told, NULL) == KMIP_STATUS_OK) {
            until(&told.done);
            CHECK(told.status == KMIP_STATUS_CONFIGURATION);
        }
    }
    if (order == CLIENT_THEN_PARTS) {
        kmip_async_client_free(client);
        client = NULL;
    }
    kmip_async_parts_free(parts);
    kmip_async_client_free(client);
}

/* A call that the transport has not answered: the pool waits for it. */
static void *answers(void *user)
{
    struct line *line = user;
    nanosleep(&(struct timespec){.tv_nsec = 100000000}, NULL);
    CHECK(line->closed == 0);
    /* It was not sent, and so the transport is kept. */
    kmip_async_reply_fail_unsent(line->reply, "not now");
    return NULL;
}

static void held(int what)
{
    struct line *line = calloc(1, sizeof *line);
    kmip_async_pool *pool = over(line, KMIP_VERSION_3_0);
    struct told told = {0};
    kmip_id id = {0};
    id.text = "key";
    if (what == 0) {
        kmip_wait wait = KMIP_WAIT_INIT;
        wait.up_to_ms = 60000;
        OK(kmip_async_wait_for(pool, (const uint8_t *)"v", 1, &wait, NULL, ended, &told, NULL));
    } else if (what == 1) {
        OK(kmip_async_encapsulate_aes_key(pool, &id, 256, (const uint8_t *)"i", 1, 0, NULL, ended,
                                          &told, NULL));
    } else {
        OK(kmip_async_plan_purge(pool, &id, NULL, NULL, ended, &told, NULL));
    }
    until(&line->asked);
    pthread_t other;
    CHECK(pthread_create(&other, NULL, answers, line) == 0);
    kmip_async_pool_free(pool);
    CHECK(told.done);
    pthread_join(other, NULL);
    CHECK(line->closed == 1);
    free(line);
}

static void *gives_back(void *client)
{
    kmip_async_client_free(client);
    return NULL;
}

static void *asks_tls(void *client)
{
    char *version = NULL;
    kmip_async_pool_copy_tls_details(kmip_async_client_pool(client), &version, NULL, NULL);
    CHECK(version != NULL && strcmp(version, "TLSv1.3") == 0);
    kmip_string_free(version);
    return NULL;
}

static void *lets_go_on(void *user)
{
    nanosleep(&(struct timespec){.tv_nsec = 100000000}, NULL);
    ((struct line *)user)->goes_on = 1;
    return NULL;
}

/* Another thread is in a function of the transport, of a client that the program has, when
 * the pool is freed: it waits for that thread to be out of it, and for the close. */
static void inside(bool asking)
{
    struct line *line = calloc(1, sizeof *line);
    kmip_async_pool *pool = over(line, KMIP_VERSION_2_1);
    kmip_async_client *client = taken(pool);
    if (!asking) { /* So that giving the client back closes its connection, there. */
        kmip_async_pool_close_now(pool);
    }
    line->pauses = 1;
    pthread_t in, other;
    CHECK(pthread_create(&in, NULL, asking ? asks_tls : gives_back, client) == 0);
    until(&line->paused);
    CHECK(pthread_create(&other, NULL, lets_go_on, line) == 0);
    kmip_async_pool_free(pool);
    if (!line->goes_on || line->closed != 1) {
        fprintf(stderr, "%s: the pool was freed with a thread in its transport\n",
                asking ? "tls_details" : "close");
        failures++;
    }
    pthread_join(other, NULL);
    memset(line, 0xAB, sizeof *line);
    line->goes_on = 1; /* For who is still in there, without the correction. */
    free(line);
    pthread_join(in, NULL);
    if (asking) {
        /* It asks the transport no more, and still says what it had said. */
        asks_tls(client);
        kmip_async_client_free(client);
    }
}

static void never(void *user, const uint8_t *request, size_t len, kmip_reply *reply)
{
    (void)user;
    (void)request;
    (void)len;
    (void)reply;
}

/* The same with a client that blocks, whose parts do not have it. */
static void blocking(void)
{
    struct line *line = calloc(1, sizeof *line);
    kmip_transport transport = KMIP_TRANSPORT_INIT;
    transport.user = line;
    transport.exchange = never;
    transport.close = closes;
    kmip_client *client = NULL;
    OK(kmip_client_over(&transport, KMIP_VERSION_2_1, &client, NULL));
    kmip_item *sha256 = kmip_item_structure(KMIP_TAG_CRYPTOGRAPHIC_PARAMETERS);
    kmip_hash_request request = KMIP_HASH_REQUEST_INIT;
    request.cryptographic_parameters = sha256;
    CHECK(kmip_item_add(sha256, kmip_item_enumeration(KMIP_TAG_HASHING_ALGORITHM,
                                                      KMIP_HASHING_ALGORITHM_SHA_256)));
    kmip_parts *parts = NULL;
    OK(kmip_hash_parts(client, &request, NULL, &parts, NULL));
    kmip_item_free(sha256);
    kmip_client_free(client);
    CHECK(line->closed == 1);
    free(line);
    kmip_parts_free(parts);
}

int main(int argc, char **argv)
{
    /* One order alone, to see each by itself. */
    const int only = argc > 1 ? atoi(argv[1]) : -1;
    for (int order = 0; order < ORDERS; order++) {
        if (only < 0 || only == order) {
            kept((enum order)order);
        }
    }
    for (int what = 0; what < 3; what++) {
        if (only < 0 || only == ORDERS + what) {
            held(what);
        }
    }
    if (only < 0 || only == ORDERS + 3) {
        blocking();
    }
    for (int asking = 0; asking < 2; asking++) {
        if (only < 0 || only == ORDERS + 4 + asking) {
            inside(asking == 1);
        }
    }
    if (failures != 0) {
        fprintf(stderr, "%d checks failed\n", failures);
        return 1;
    }
    puts("ok");
    return 0;
}
