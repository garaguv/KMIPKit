/*
 * The central server of kmipkit-agility used from C, and a store of the
 * same program connected to it: the folder checked, the server started,
 * the policy given to the client "client" (the Common Name of the test
 * certificate), deprecated and restored; and what the KMSs of the program
 * can do. tests/c.rs runs it with the sanitizers.
 *
 * The environment: KMIP_TEST_FOLDER (an empty folder of the program's),
 * KMIP_TEST_CA, KMIP_TEST_CERT, KMIP_TEST_KEY (the client's),
 * KMIP_TEST_SERVER_CERT, KMIP_TEST_SERVER_KEY, and KMIP_TEST_PORT, the port
 * of a KMS that says it is Cosmian KMS 5.30.0, and KMIP_TEST_SIGNING_KEY and
 * KMIP_TEST_TRUSTED_KEY (PEM files of a key pair for policies).
 */

/* nanosleep */
#define _POSIX_C_SOURCE 200809L

#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "../../../kmipkit-ffi/tests/c/relay.h"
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

/* The server does not wait for the threads of its connections, nor the
 * store for the one of its connection to the server: they end once their
 * connection closes. A moment for them to end before the program does, so
 * that the leak checker does not count what they still hold. */
static void pause_ms(long milliseconds)
{
    struct timespec wait = {milliseconds / 1000, (milliseconds % 1000) * 1000000L};
    nanosleep(&wait, NULL);
}

static void write_file(const char *name, const char *text)
{
    char path[4096];
    snprintf(path, sizeof path, "%s/%s", getenv("KMIP_TEST_FOLDER"), name);
    FILE *file = fopen(path, "w");
    CHECK(file != NULL);
    if (file != NULL) {
        fputs(text, file);
        fclose(file);
    }
}

/* How many lines kmip_agility_validate gives for `folder`. */
static size_t mistakes(const char *folder)
{
    kmip_agility_strings *found = NULL;
    CHECK(kmip_agility_validate(folder, NULL, NULL, 0, NULL, &found, NULL) == KMIP_STATUS_OK);
    size_t count = kmip_agility_strings_count(found);
    for (size_t index = 0; index < count; index++) {
        fprintf(stderr, "validate: %s\n", kmip_agility_strings_at(found, index));
    }
    kmip_agility_strings_free(found);
    return count;
}

/* The serial of the one policy in force in `guard`, 0 if there is none. */
static uint64_t in_force(const kmip_agility_store *store, const kmip_agility_guard *guard)
{
    kmip_agility_changes *changes = NULL;
    CHECK(kmip_agility_store_refresh(store, &changes, NULL) == KMIP_STATUS_OK);
    kmip_agility_changes_free(changes);
    if (kmip_agility_guard_policy_count(guard) == 0) {
        return 0;
    }
    kmip_agility_policy *policy = NULL;
    CHECK(kmip_agility_guard_policy(guard, 0, &policy, NULL) == KMIP_STATUS_OK);
    uint64_t serial = kmip_agility_policy_serial(policy);
    kmip_agility_policy_free(policy);
    return serial;
}

/* Has the server read the folder again, and is `name` the one new version? */
static int refreshed(const kmip_agility_central *central, const char *name)
{
    kmip_agility_strings *names = NULL;
    CHECK(kmip_agility_central_refresh(central, &names, NULL) == KMIP_STATUS_OK);
    int one = kmip_agility_strings_count(names) == 1
              && strcmp(kmip_agility_strings_at(names, 0), name) == 0;
    kmip_agility_strings_free(names);
    return one;
}

static const char *ASKED =
    "format: 1\nname: asked\nrecipes:\n"
    "  dek:\n    object_type: Symmetric Key\n"
    "    attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 256}\n"
    "  odd:\n    object_type: Symmetric Key\n"
    "    attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 200}\n"
    "  signing:\n    object_type: Key Pair\n"
    "    attributes: {Cryptographic Algorithm: ML-DSA-65}\n";

/* Whether `json` has `text`; then frees `json`. */
static int had(char *json, const char *const *texts, size_t count)
{
    int all = json != NULL;
    for (size_t index = 0; all && index < count; index++) {
        if (strstr(json, texts[index]) == NULL) {
            fprintf(stderr, "%s is not in %s\n", texts[index], json);
            all = 0;
        }
    }
    kmip_agility_string_free(json);
    return all;
}

static void refuses(void *user, const uint8_t *message, size_t len, kmip_verdict *verdict)
{
    (void)user, (void)message, (void)len;
    kmip_verdict_refuse(verdict, "not now", NULL);
}

/* The connections a function gives, one after another. */
struct asked {
    kmip_agility_connection connection;
    uint16_t port[2];
    int slow_ms;          /* what the calls after the first take */
    const kmip_agility_store *store; /* where it is the check "gone" */
    atomic_int calls;
    atomic_int inside;
};

static void next_connection(void *user, kmip_agility_connecting *connecting)
{
    struct asked *asked = user;
    atomic_store(&asked->inside, 1);
    int call = atomic_fetch_add(&asked->calls, 1);
    kmip_agility_connection connection = asked->connection;
    connection.port = asked->port[call == 0 ? 0 : 1];
    if (call > 0 && asked->slow_ms != 0) {
        pause_ms(asked->slow_ms);
    }
    if (asked->store != NULL) {
        /* It would wait for itself. */
        CHECK(kmip_agility_store_check_with(asked->store, "gone", &connection, NULL)
              == KMIP_STATUS_INVALID_ARGUMENT);
    }
    CHECK(kmip_agility_connecting_use(connecting, &connection, NULL) == KMIP_STATUS_OK);
    atomic_store(&asked->inside, 0);
}

/* A store freed while its function says the connection on which it listens, on
 * a thread of the library: the free waits, and the function is called no more
 * (its memory is freed then: the sanitizer would see it). */
static void freed_while_it_is_asked(kmip_agility_connection connection)
{
    struct asked *asked = calloc(1, sizeof *asked);
    CHECK(asked != NULL);
    if (asked == NULL) {
        return;
    }
    asked->connection = connection;
    asked->port[0] = asked->port[1] = connection.port;
    asked->slow_ms = 300;
    kmip_agility_connection each = KMIP_AGILITY_CONNECTION_INIT;
    each.connect = next_connection;
    each.connect_user = asked;
    kmip_agility_source *source = NULL;
    CHECK(kmip_agility_source_central(&each, &source, NULL) == KMIP_STATUS_OK);
    kmip_agility_store *store = NULL;
    CHECK(kmip_agility_store_new(source, NULL, &store, NULL) == KMIP_STATUS_OK);
    kmip_agility_guard *guard = NULL;
    CHECK(kmip_agility_store_guard(store, KMIP_AGILITY_MODE_ENFORCE, &guard, NULL)
          == KMIP_STATUS_OK);
    for (int tries = 0; tries < 100 && atomic_load(&asked->inside) == 0; tries++) {
        pause_ms(10);
    }
    CHECK(atomic_load(&asked->inside) == 1);
    kmip_agility_store_free(store);
    CHECK(atomic_load(&asked->inside) == 0 && atomic_load(&asked->calls) == 2);
    free(asked);
    kmip_agility_guard_free(guard);
}

/* What the KMS of the test can do, and one that is not there: asked by the
 * program, by the central server, and through its state folder. */
static void what_the_kmss_can_do(const kmip_agility_central *central,
                                 const kmip_agility_store *store,
                                 kmip_agility_connection connection)
{
    static const char *const report[] = {
        "\"can\":\"yes\"", "\"can\":\"no\"", "\"can\":\"unknown\"",
        "\"server\":\"Cosmian KMS\"", "\"kmip\":\"2.1\"", "\"product\":null",
        "\"measured\":{\"product\":\"Cosmian KMS\",\"version\":\"5.31.0\"}",
    };
    static const char *const none[] = {"\"state\":\"no connections\"", "\"trouble\":false"};
    static const char *const both[] = {
        "\"cn\":\"client\"", "\"state\":\"checked\"", "\"trouble\":true",
        "\"name\":\"main\"", "\"name\":\"gone\"", 
        "\"error\":\"could not connect, or the connection was lost\"", "\"can\":\"yes\"",
    };
    char state[4096];
    snprintf(state, sizeof state, "%s/.state", getenv("KMIP_TEST_FOLDER"));
    connection.port = (uint16_t)strtoul(getenv("KMIP_TEST_PORT"), NULL, 10);
    kmip_agility_connection gone = connection;
    gone.port = 1; /* nothing listens there */

    kmip_agility_policy *policy = NULL;
    char *json = NULL;
    kmip_agility_error *error = NULL;
    kmip_options options = KMIP_OPTIONS_INIT;
    options.host = connection.host;
    options.port = connection.port;
    options.ca_file = connection.ca_file;
    options.certificate_file = connection.certificate_file;
    options.key_file = connection.key_file;
    kmip_client *client = NULL;
    kmip_error *failed = NULL;
    CHECK(kmip_connect(&options, &client, NULL) == KMIP_STATUS_OK);
    CHECK(kmip_agility_policy_from_yaml(ASKED, &policy, NULL) == KMIP_STATUS_OK);
    CHECK(kmip_agility_policy_check(client, policy, &json, NULL, NULL) == KMIP_STATUS_OK);
    CHECK(had(json, report, sizeof report / sizeof *report));
    json = NULL;
    /* The request passes the hook of the client, and its error is the client's. */
    CHECK(kmip_client_set_request_hook(client, refuses, NULL, NULL) == KMIP_STATUS_OK);
    CHECK(kmip_agility_policy_check(client, policy, &json, &error, &failed)
          == KMIP_STATUS_REFUSED);
    CHECK(json == NULL && error == NULL && failed != NULL);
    kmip_error_free(failed);
    CHECK(kmip_agility_policy_check(client, NULL, &json, NULL, NULL)
          == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(kmip_agility_policy_check(client, policy, NULL, NULL, NULL)
          == KMIP_STATUS_INVALID_ARGUMENT);
    /* What is not the answer of a Query: not TTLV, no structure, cut short,
     * and a structure that is not a Response Payload (an empty one is). */
    static const uint8_t number[] = {0x42, 0x00, 0x0D, 0x02, 0, 0, 0, 4, 0, 0, 0, 1, 0, 0, 0, 0};
    static const size_t lengths[] = {3, sizeof number, sizeof number - 1};
    for (size_t index = 0; index < 3; index++) {
        CHECK(kmip_agility_policy_report(policy, KMIP_VERSION_2_1, number, lengths[index], &json,
                                         NULL)
              == KMIP_STATUS_INVALID_RESPONSE);
    }
    uint8_t empty[] = {0x42, (uint8_t)(KMIP_TAG_ATTRIBUTES >> 8), (uint8_t)KMIP_TAG_ATTRIBUTES,
                       0x01, 0, 0, 0, 0};
    CHECK(kmip_agility_policy_report(policy, KMIP_VERSION_2_1, empty, sizeof empty, &json, NULL)
          == KMIP_STATUS_INVALID_RESPONSE);
    CHECK(json == NULL);
    empty[1] = (uint8_t)(KMIP_TAG_RESPONSE_PAYLOAD >> 8);
    empty[2] = (uint8_t)KMIP_TAG_RESPONSE_PAYLOAD;
    CHECK(kmip_agility_policy_report(policy, KMIP_VERSION_2_1, empty, sizeof empty, &json, NULL)
          == KMIP_STATUS_OK);
    kmip_agility_string_free(json);
    json = NULL;
    CHECK(kmip_agility_policy_report(policy, 7, number, sizeof number, &json, NULL)
          == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(kmip_agility_policy_report(policy, KMIP_VERSION_2_1, NULL, 1, &json, NULL)
          == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(json == NULL);
    kmip_client_free(client);
    kmip_agility_policy_free(policy);

    /* The program listens a moment after its first guard is made. */
    for (int tries = 0; tries < 100; tries++) {
        CHECK(kmip_agility_central_check(central, ASKED, "client", 10000, &json, NULL)
              == KMIP_STATUS_OK);
        if (json == NULL || strstr(json, "\"not connected\"") == NULL) {
            break;
        }
        kmip_agility_string_free(json);
        json = NULL;
        pause_ms(100);
    }
    CHECK(had(json, none, sizeof none / sizeof *none));

    CHECK(kmip_agility_store_check_with(store, "main", &connection, NULL) == KMIP_STATUS_OK);
    CHECK(kmip_agility_store_check_with(store, "gone", &gone, NULL) == KMIP_STATUS_OK);
    CHECK(kmip_agility_store_check_with(store, NULL, &gone, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(kmip_agility_store_check_with(store, "x", NULL, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
    json = NULL;
    CHECK(kmip_agility_central_check(central, ASKED, "cli*", 10000, &json, NULL)
          == KMIP_STATUS_OK);
    CHECK(had(json, both, sizeof both / sizeof *both));
    json = NULL;
    CHECK(kmip_agility_check_with_server(state, ASKED, "*", 10000, &json, NULL)
          == KMIP_STATUS_OK);
    CHECK(had(json, both, sizeof both / sizeof *both));

    /* A function says the connection of each check: the port changes between
     * two, and then the function is replaced. */
    struct asked *asked = calloc(1, sizeof *asked);
    kmip_agility_connection each = KMIP_AGILITY_CONNECTION_INIT;
    each.connect = next_connection;
    each.connect_user = asked;
    CHECK(asked != NULL);
    if (asked == NULL) {
        return;
    }
    asked->connection = connection;
    asked->port[0] = 1; /* nothing listens there */
    asked->port[1] = connection.port;
    asked->store = store;
    CHECK(kmip_agility_store_check_with(store, "gone", &each, NULL) == KMIP_STATUS_OK);
    CHECK(atomic_load(&asked->calls) == 0);
    json = NULL;
    CHECK(kmip_agility_central_check(central, ASKED, "client", 10000, &json, NULL)
          == KMIP_STATUS_OK);
    CHECK(had(json, both, sizeof both / sizeof *both));
    json = NULL;
    CHECK(kmip_agility_central_check(central, ASKED, "client", 10000, &json, NULL)
          == KMIP_STATUS_OK);
    CHECK(json != NULL && strstr(json, "\"name\":\"gone\"") != NULL
          && strstr(json, "could not connect") == NULL);
    kmip_agility_string_free(json);
    CHECK(atomic_load(&asked->calls) == 2);
    /* Replaced while it runs, on the thread of a check nobody waits for: the
     * replacement waits, and the function is called no more. */
    asked->slow_ms = 1000;
    CHECK(kmip_agility_central_check(central, ASKED, "client", 200, &json, NULL)
          == KMIP_STATUS_OK);
    kmip_agility_string_free(json);
    for (int tries = 0; tries < 500 && atomic_load(&asked->inside) == 0; tries++) {
        pause_ms(10);
    }
    CHECK(atomic_load(&asked->inside) == 1);
    CHECK(kmip_agility_store_check_with(store, "gone", &gone, NULL) == KMIP_STATUS_OK);
    CHECK(atomic_load(&asked->inside) == 0 && atomic_load(&asked->calls) == 3);
    free(asked);

    /* Nobody has that name; and a policy that is not one. */
    json = NULL;
    CHECK(kmip_agility_central_check(central, ASKED, "nobody", 0, &json, NULL)
          == KMIP_STATUS_OK);
    CHECK(json != NULL && strcmp(json, "[]") == 0);
    kmip_agility_string_free(json);
    json = NULL;
    CHECK(kmip_agility_central_check(central, "format: 2\n", "*", 0, &json, &error)
          == KMIP_AGILITY_STATUS_INVALID_POLICY);
    CHECK(kmip_agility_error_line(error) == 1);
    kmip_agility_error_free(error);
    CHECK(kmip_agility_check_with_server(state, "format: 2\n", "*", 2000, &json, NULL)
          == KMIP_AGILITY_STATUS_FAILED);
    CHECK(json == NULL);
}

static char *read_pem(const char *name)
{
    static char data[16384];
    FILE *file = fopen(getenv(name), "rb");
    size_t len = file != NULL ? fread(data, 1, sizeof data - 1, file) : 0;
    if (file != NULL) {
        fclose(file);
    }
    data[len] = 0;
    return data;
}

/* The kind of the last change of the policy "other", for each store. */
static _Atomic uint32_t withdrawn[2];

static void told(void *user, const kmip_agility_change *change)
{
    if (strcmp(change->policy, "other") == 0) {
        atomic_store((_Atomic uint32_t *)user, change->kind);
    }
}

/* A server with every option: signed policies, and its assignments and its
 * state outside the folder. A policy no longer assigned is withdrawn from a
 * store, and kept by one that asks for signatures. */
static void options_of_a_server(kmip_agility_central_options options,
                                kmip_agility_connection connection)
{
    const char *folder = options.folder;
    kmip_agility_signing_key *signer = NULL;
    kmip_agility_trusted_key *trusted = NULL;
    const char *pem = read_pem("KMIP_TEST_SIGNING_KEY");
    CHECK(kmip_agility_signing_key_from_pem((const uint8_t *)pem, strlen(pem), &signer, NULL)
          == KMIP_STATUS_OK);
    pem = read_pem("KMIP_TEST_TRUSTED_KEY");
    CHECK(kmip_agility_trusted_key_from_pem((const uint8_t *)pem, strlen(pem), &trusted, NULL)
          == KMIP_STATUS_OK);
    static const char *const files[] = {"payments.yaml", "other.yaml"};
    static const char *const texts[] = {"format: 1\nname: payments\nserial: 9\n",
                                        "format: 1\nname: other\n"};
    for (size_t index = 0; index < 2; index++) {
        char *text = NULL;
        CHECK(kmip_agility_signing_key_sign(signer, texts[index], &text, NULL) == KMIP_STATUS_OK);
        write_file(files[index], text);
        kmip_agility_string_free(text);
    }
    write_file("unsigned.yaml", "format: 1\nname: unsigned\n");
    write_file("assigned.txt",
               "format: 1\nclients:\n  - cn: client\n    policies: [other, payments]\n");
    char clients[4096], state[4096];
    snprintf(clients, sizeof clients, "%s/assigned.txt", folder);
    snprintf(state, sizeof state, "%s-state", folder);
    const kmip_agility_trusted_key *keys[] = {trusted};
    /* With the assignments elsewhere, it would be a policy. */
    char before[4096];
    snprintf(before, sizeof before, "%s/clients.yaml", folder);
    CHECK(remove(before) == 0);

    /* The same arguments for the check: the file without a signature. */
    kmip_agility_strings *found = NULL;
    CHECK(kmip_agility_validate(folder, clients, keys, 1, NULL, &found, NULL) == KMIP_STATUS_OK);
    for (size_t index = 1; index < kmip_agility_strings_count(found); index++) {
        fprintf(stderr, "validate: %s\n", kmip_agility_strings_at(found, index));
    }
    CHECK(kmip_agility_strings_count(found) == 1);
    CHECK(strstr(kmip_agility_strings_at(found, 0), "unsigned.yaml") != NULL);
    CHECK(kmip_agility_strings_at(found, 1) == NULL);
    kmip_agility_strings_free(found);

    options.clients_file = clients;
    options.state_folder = state;
    options.signed_by = keys;
    /* An array with no key in it is refused: null asks for no signature. */
    kmip_agility_error *error = NULL;
    kmip_agility_central *none = NULL;
    CHECK(kmip_agility_central_start(&options, &none, &error) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(none == NULL && strstr(kmip_agility_error_message(error), "trusted keys has none") != NULL);
    kmip_agility_error_free(error);
    CHECK(kmip_agility_validate(folder, clients, keys, 0, NULL, &found, NULL)
          == KMIP_STATUS_INVALID_ARGUMENT);
    options.signed_by_count = 1;
    options.ping_ms = 100;
    options.handshakes = 4;
    options.handshakes_per_address = 4;
    options.handshake_timeout_ms = 3000;
    options.max_connections = 8;
    options.max_connections_per_client = 6;
    kmip_agility_central *central = NULL;
    CHECK(kmip_agility_central_start(&options, &central, NULL) == KMIP_STATUS_OK);
    char *json = NULL;
    CHECK(kmip_agility_central_status(central, &json, NULL) == KMIP_STATUS_OK);
    static const char *const known[] = {"\"name\": \"other\"", "unsigned.yaml", "\"written\": 1"};
    CHECK(had(json, known, 3));
    char journal[5000];
    snprintf(journal, sizeof journal, "%s/journal.jsonl", state);
    FILE *file = fopen(journal, "r");
    CHECK(file != NULL);
    if (file != NULL) {
        fclose(file);
    }

    connection.port = kmip_agility_central_port(central);
    /* [0] follows what it is given; [1] wants a signature to let go. */
    kmip_agility_store *stores[2] = {NULL, NULL};
    kmip_agility_guard *guards[2] = {NULL, NULL};
    for (size_t index = 0; index < 2; index++) {
        kmip_agility_source *source = NULL;
        kmip_agility_store_options how = KMIP_AGILITY_STORE_OPTIONS_INIT;
        if (index == 1) {
            how.signed_by = keys;
            how.signed_by_count = 1;
        }
        CHECK(kmip_agility_source_central(&connection, &source, NULL) == KMIP_STATUS_OK);
        CHECK(kmip_agility_store_new(source, &how, &stores[index], NULL) == KMIP_STATUS_OK);
        CHECK(kmip_agility_store_on_change(stores[index], told, &withdrawn[index], NULL)
              == KMIP_STATUS_OK);
        CHECK(kmip_agility_store_guard(stores[index], KMIP_AGILITY_MODE_ENFORCE, &guards[index],
                                       NULL)
              == KMIP_STATUS_OK);
        CHECK(kmip_agility_guard_policy_count(guards[index]) == 2);
    }
    write_file("assigned.txt", "format: 1\nclients:\n  - cn: client\n    policies: [payments]\n");
    kmip_agility_strings *names = NULL;
    CHECK(kmip_agility_central_refresh(central, &names, NULL) == KMIP_STATUS_OK);
    kmip_agility_strings_free(names);
    static const uint32_t expected[] = {KMIP_AGILITY_CHANGE_WITHDRAWN, KMIP_AGILITY_CHANGE_KEPT};
    for (size_t index = 0; index < 2; index++) {
        /* Told by the server, or read by the program: once either way. */
        kmip_agility_changes *changes = NULL;
        CHECK(kmip_agility_store_refresh(stores[index], &changes, NULL) == KMIP_STATUS_OK);
        kmip_agility_changes_free(changes);
        CHECK(atomic_load(&withdrawn[index]) == expected[index]);
        CHECK(kmip_agility_guard_policy_count(guards[index]) == 1 + index);
        kmip_agility_guard_free(guards[index]);
        kmip_agility_store_free(stores[index]);
    }

    /* A signed file is deprecated and restored with its key, not without. */
    CHECK(kmip_agility_deprecate(folder, "payments", NULL, NULL, NULL)
          == KMIP_AGILITY_STATUS_FAILED);
    CHECK(kmip_agility_deprecate(folder, "payments", signer, NULL, NULL) == KMIP_STATUS_OK);
    CHECK(refreshed(central, "payments"));
    CHECK(kmip_agility_restore(folder, "payments", signer, NULL, NULL) == KMIP_STATUS_OK);
    CHECK(refreshed(central, "payments"));
    pause_ms(300);
    kmip_agility_central_free(central);
    /* An older serial than the state knows. */
    char *older = NULL;
    CHECK(kmip_agility_signing_key_sign(signer, texts[0], &older, NULL) == KMIP_STATUS_OK);
    write_file(files[0], older);
    kmip_agility_string_free(older);
    write_file("unsigned.yaml", "#");
    CHECK(kmip_agility_validate(folder, clients, keys, 1, state, &found, NULL) == KMIP_STATUS_OK);
    int serial = 0;
    for (size_t index = 0; index < kmip_agility_strings_count(found); index++) {
        serial += strstr(kmip_agility_strings_at(found, index), "serial 9 is not above 11") != NULL;
    }
    CHECK(serial == 1);
    kmip_agility_strings_free(found);
    kmip_agility_signing_key_free(signer);
    kmip_agility_trusted_key_free(trusted);
}

/* Whether a client with `opts` and a central server with `options` agree
 * on TLS. The client agrees on a version of KMIP too, which the server
 * answers once it has accepted the connection. */
static int agrees(kmip_agility_central_options options, kmip_options opts)
{
    kmip_agility_central *central = NULL;
    CHECK(kmip_agility_central_start(&options, &central, NULL) == KMIP_STATUS_OK);
    opts.port = kmip_agility_central_port(central);
    kmip_client *client = NULL;
    kmip_status status = kmip_connect(&opts, &client, NULL);
    CHECK(status == KMIP_STATUS_OK || status == KMIP_STATUS_TLS);
    kmip_client_free(client);
    pause_ms(300);
    kmip_agility_central_free(central);
    return status == KMIP_STATUS_OK;
}

static int knows(const kmip_agility_central *central, const char *const *texts, size_t count);

static double seconds_now(void)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (double)now.tv_sec + (double)now.tv_nsec / 1e9;
}

/* message_timeout_ms: a client whose bytes trickle is cut then, however
 * soon after each other they come; one that is only slow is answered. */
static void message_timeout_of_a_server(kmip_agility_central_options options,
                                        kmip_agility_connection connection)
{
    for (int slow_only = 0; slow_only < 2; slow_only++) {
        options.message_timeout_ms = slow_only ? 0 : 1000;
        kmip_agility_central *central = NULL;
        CHECK(kmip_agility_central_start(&options, &central, NULL) == KMIP_STATUS_OK);
        struct relay relay;
        CHECK(relay_start(&relay, kmip_agility_central_port(central)));
        kmip_options opts = KMIP_OPTIONS_INIT;
        opts.host = connection.host;
        opts.port = relay.port;
        opts.ca_file = connection.ca_file;
        opts.certificate_file = connection.certificate_file;
        opts.key_file = connection.key_file;
        kmip_retry never = KMIP_RETRY_INIT;
        never.attempts = 0;
        opts.retry = &never;
        kmip_client *client = NULL;
        CHECK(kmip_connect(&opts, &client, NULL) == KMIP_STATUS_OK);
        relay_trickle(&relay, slow_only ? 1 : 200);
        double started = seconds_now();
        kmip_discover_versions_request request = KMIP_DISCOVER_VERSIONS_REQUEST_INIT;
        kmip_discover_versions_response response = KMIP_DISCOVER_VERSIONS_RESPONSE_INIT;
        kmip_status status = kmip_discover_versions(client, &request, &response, NULL);
        kmip_response_free(&response);
        CHECK(status == (slow_only ? KMIP_STATUS_OK : KMIP_STATUS_CONNECTION));
        CHECK(seconds_now() - started < 15);
        kmip_client_free(client);
        relay_end(&relay);
        kmip_agility_central_free(central);
    }
}

/* The other times and limits of its listener: without any it serves; with a
 * message too small for any request it does not. */
static void limits_of_a_server(kmip_agility_central_options options,
                               kmip_agility_connection connection)
{
    kmip_options opts = KMIP_OPTIONS_INIT;
    opts.host = connection.host;
    opts.ca_file = connection.ca_file;
    opts.certificate_file = connection.certificate_file;
    opts.key_file = connection.key_file;
    options.timeout_ms = options.accept_timeout_ms = -1;
    options.message_timeout_ms = (uint64_t)-1;
    for (size_t index = 0; index < 3; index++) {
        options.max_message_size = index == 1 ? 32 : 1 << 20;
        options.max_depth = index == 2 ? 1 : 0;
        kmip_agility_central *central = NULL;
        CHECK(kmip_agility_central_start(&options, &central, NULL) == KMIP_STATUS_OK);
        opts.port = kmip_agility_central_port(central);
        kmip_client *client = NULL;
        CHECK((kmip_connect(&opts, &client, NULL) == KMIP_STATUS_OK) == (index == 0));
        kmip_client_free(client);
        kmip_agility_central_free(central);
    }
    /* Whatever it says, a request has 64 KiB at most: a password makes one as long
     * as it is. */
    enum { MOST = 64 * 1024 };
    options.max_message_size = 1 << 20;
    options.max_depth = 0;
    for (int fits = 0; fits < 2; fits++) {
        char *password = calloc(MOST + 1, 1);
        CHECK(password != NULL);
        if (password == NULL) {
            return;
        }
        memset(password, 'p', MOST - (fits ? 4096 : 0));
        opts.username = "u";
        opts.password = password;
        kmip_agility_central *central = NULL;
        CHECK(kmip_agility_central_start(&options, &central, NULL) == KMIP_STATUS_OK);
        opts.port = kmip_agility_central_port(central);
        kmip_client *client = NULL;
        CHECK(kmip_connect(&opts, &client, NULL) == KMIP_STATUS_OK);
        kmip_query_request query = KMIP_QUERY_REQUEST_INIT;
        kmip_query_response answer = KMIP_QUERY_RESPONSE_INIT;
        CHECK((kmip_query(client, &query, &answer, NULL) == KMIP_STATUS_OK) == (fits == 1));
        kmip_response_free(&answer);
        kmip_client_free(client);
        kmip_agility_central_free(central);
        free(password);
    }
    opts.username = opts.password = NULL;
    /* One certificate is one client: past its limit, a new connection is closed. */
    options.max_connections_per_client = 1;
    kmip_agility_central *few = NULL;
    CHECK(kmip_agility_central_start(&options, &few, NULL) == KMIP_STATUS_OK);
    opts.port = kmip_agility_central_port(few);
    kmip_client *first = NULL, *second = NULL;
    CHECK(kmip_connect(&opts, &first, NULL) == KMIP_STATUS_OK);
    CHECK(kmip_connect(&opts, &second, NULL) != KMIP_STATUS_OK);
    kmip_client_free(second);
    kmip_client_free(first);
    kmip_agility_central_free(few);
    options.max_connections_per_client = 0;
    /* Whoever is silent for longer than timeout_ms is gone; every wait for a
     * connection that ends begins again. */
    options.max_depth = 0;
    options.timeout_ms = 200;
    options.accept_timeout_ms = 50;
    kmip_agility_central *central = NULL;
    CHECK(kmip_agility_central_start(&options, &central, NULL) == KMIP_STATUS_OK);
    pause_ms(200);
    opts.port = kmip_agility_central_port(central);
    kmip_client *client = NULL;
    CHECK(kmip_connect(&opts, &client, NULL) == KMIP_STATUS_OK);
    static const char *const gone[] = {"\"connected\":false"};
    CHECK(knows(central, gone, 1));
    kmip_client_free(client);
    kmip_agility_central_free(central);
}

static void common_agility_central_server_with_a_depth(kmip_agility_central_options options,
                                                       kmip_agility_connection connection)
{
    kmip_options opts = KMIP_OPTIONS_INIT;
    opts.host = connection.host;
    opts.ca_file = connection.ca_file;
    opts.certificate_file = connection.certificate_file;
    opts.key_file = connection.key_file;
    for (size_t depth = 0; depth < 2; depth++) {
        options.max_depth = depth;
        kmip_agility_central *central = NULL;
        CHECK(kmip_agility_central_start(&options, &central, NULL) == KMIP_STATUS_OK);
        opts.port = kmip_agility_central_port(central);
        kmip_client *client = NULL;
        CHECK((kmip_connect(&opts, &client, NULL) == KMIP_STATUS_OK) == (depth == 0));
        kmip_client_free(client);
        kmip_agility_central_free(central);
    }
}

static void common_agility_listener_with_times_of_zero(kmip_agility_central_options options,
                                                       kmip_agility_connection connection)
{
    options.timeout_ms = options.accept_timeout_ms = 0;
    options.message_timeout_ms = 0;
    kmip_agility_central *central = NULL;
    CHECK(kmip_agility_central_start(&options, &central, NULL) == KMIP_STATUS_OK);
    connection.port = kmip_agility_central_port(central);
    kmip_agility_source *source = NULL;
    CHECK(kmip_agility_source_central(&connection, &source, NULL) == KMIP_STATUS_OK);
    kmip_agility_store *store = NULL;
    CHECK(kmip_agility_store_new(source, NULL, &store, NULL) == KMIP_STATUS_OK);
    kmip_agility_guard *guard = NULL;
    CHECK(kmip_agility_store_guard(store, KMIP_AGILITY_MODE_ENFORCE, &guard, NULL) == KMIP_STATUS_OK);
    CHECK(kmip_agility_guard_policy_count(guard) == 1);
    kmip_agility_guard_free(guard);
    kmip_agility_store_free(store);
    pause_ms(300);
    kmip_agility_central_free(central);
}

/* What needs a person, in a status: a problem, a program that no line names, or
 * a policy refused; and not one that is only waited for. */
static void trouble_of_a_status(void)
{
    static const char *const clients[] = {
        "",
        "{\"number\":1,\"identity\":\"CN=a\",\"cn\":\"a\",\"line\":3,\"connected\":true,\"since\":1,"
        "\"policies\":[{\"policy\":\"p\",\"state\":\"pending\"}]}",
        "{\"number\":1,\"identity\":\"CN=a\",\"cn\":\"a\",\"line\":null,\"connected\":true,\"since\":1,"
        "\"policies\":[]}",
        "{\"number\":1,\"identity\":\"CN=a\",\"cn\":\"a\",\"line\":3,\"connected\":true,\"since\":1,"
        "\"policies\":[{\"policy\":\"p\",\"state\":\"refused\",\"why\":\"w\"}]}",
    };
    for (size_t problem = 0; problem < 2; problem++) {
        for (size_t index = 0; index < 4; index++) {
            char json[512];
            snprintf(json, sizeof json, "{\"policies\":[],\"clients\":[%s],\"problems\":[%s]}",
                     clients[index], problem ? "\"a file\"" : "");
            bool trouble = false;
            CHECK(kmip_agility_status_has_trouble(json, &trouble, NULL) == KMIP_STATUS_OK);
            CHECK(trouble == (problem == 1 || index >= 2));
        }
    }
    bool trouble = false;
    CHECK(kmip_agility_status_has_trouble("{}", &trouble, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
}

/* The bytes of the file the variable `name` names, in `into`. */
static kmip_bytes bytes_of(const char *name, uint8_t *into, size_t most)
{
    FILE *file = fopen(getenv(name), "rb");
    CHECK(file != NULL);
    kmip_bytes bytes = {into, file != NULL ? fread(into, 1, most, file) : 0};
    CHECK(bytes.len > 0 && bytes.len < most);
    if (file != NULL) {
        fclose(file);
    }
    return bytes;
}

/* The certificate, its key and the authorities from memory, in a PKCS #12
 * archive, and with an encrypted key. */
static void identity_of_a_server(const kmip_agility_central_options *files,
                                 kmip_agility_connection connection)
{
    static uint8_t certificate[16384], key[16384], encrypted[16384], archive[16384], ca[16384];
    kmip_options client = KMIP_OPTIONS_INIT;
    client.host = connection.host;
    client.ca_file = connection.ca_file;
    client.certificate_file = connection.certificate_file;
    client.key_file = connection.key_file;
    kmip_agility_central_options options = *files;
    options.certificate_file = options.key_file = options.ca_file = NULL;
    options.ca_pem = bytes_of("KMIP_TEST_CA", ca, sizeof ca);

    kmip_agility_central_options pem = options;
    pem.certificate_pem = bytes_of("KMIP_TEST_SERVER_CERT", certificate, sizeof certificate);
    pem.key_pem = bytes_of("KMIP_TEST_SERVER_KEY", key, sizeof key);
    CHECK(agrees(pem, client));

    kmip_agility_central_options pkcs12 = options;
    pkcs12.pkcs12 = bytes_of("KMIP_TEST_SERVER_PKCS12", archive, sizeof archive);
    pkcs12.pkcs12_password = "kmipkit test passphrase";
    CHECK(agrees(pkcs12, client));

    kmip_agility_central_options passphrase = pem;
    passphrase.key_pem = bytes_of("KMIP_TEST_SERVER_KEY_ENCRYPTED", encrypted, sizeof encrypted);
    passphrase.key_passphrase = "kmipkit test passphrase";
    CHECK(agrees(passphrase, client));
    kmip_agility_central_options file = *files;
    file.key_file = getenv("KMIP_TEST_SERVER_KEY_ENCRYPTED");
    file.key_passphrase = "kmipkit test passphrase";
    CHECK(agrees(file, client));

    kmip_agility_central *none = NULL;
    kmip_agility_error *error = NULL;
    passphrase.key_passphrase = NULL;
    CHECK(kmip_agility_central_start(&passphrase, &none, NULL) != KMIP_STATUS_OK);
    pkcs12.pkcs12_password = "wrong";
    CHECK(kmip_agility_central_start(&pkcs12, &none, NULL) != KMIP_STATUS_OK);
    /* None, half of one, two at once; and nobody to accept. */
    CHECK(kmip_agility_central_start(&options, &none, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
    kmip_agility_central_options wrong = pem;
    wrong.key_pem.data = NULL;
    wrong.key_pem.len = 0;
    CHECK(kmip_agility_central_start(&wrong, &none, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
    wrong = pem;
    wrong.pkcs12 = pkcs12.pkcs12;
    CHECK(kmip_agility_central_start(&wrong, &none, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
    wrong = pem;
    wrong.ca_pem.data = NULL;
    wrong.ca_pem.len = 0;
    CHECK(kmip_agility_central_start(&wrong, &none, &error) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(none == NULL && strstr(kmip_agility_error_message(error), "ca_pem") != NULL);
    kmip_agility_error_free(error);
}

/* minimum_tls_version, cipher_list and cipher_suites; and a program built
 * with the header that did not have them. */
static void tls_of_a_server(kmip_agility_central_options options,
                            kmip_agility_connection connection)
{
    kmip_options client = KMIP_OPTIONS_INIT;
    client.host = connection.host;
    client.ca_file = connection.ca_file;
    client.certificate_file = connection.certificate_file;
    client.key_file = connection.key_file;
    kmip_options at_most_1_2 = client;
    at_most_1_2.maximum_tls_version = KMIP_TLS_1_2;
    kmip_options only_1_3 = client;
    only_1_3.minimum_tls_version = KMIP_TLS_1_3;

    CHECK(agrees(options, at_most_1_2));
    kmip_agility_central_options minimum = options;
    minimum.minimum_tls_version = KMIP_TLS_1_3;
    CHECK(!agrees(minimum, at_most_1_2));
    CHECK(agrees(minimum, client));

    /* The certificates of the tests have elliptic curve keys. */
    kmip_agility_central_options cipher = options;
    cipher.cipher_list = "ECDHE-ECDSA-AES256-GCM-SHA384";
    at_most_1_2.cipher_list = "ECDHE-ECDSA-AES128-GCM-SHA256";
    CHECK(!agrees(cipher, at_most_1_2));
    at_most_1_2.cipher_list = "ECDHE-ECDSA-AES256-GCM-SHA384";
    CHECK(agrees(cipher, at_most_1_2));

    kmip_agility_central_options suite = options;
    suite.cipher_suites = "TLS_AES_256_GCM_SHA384";
    only_1_3.cipher_suites = "TLS_AES_128_GCM_SHA256";
    CHECK(!agrees(suite, only_1_3));
    only_1_3.cipher_suites = "TLS_AES_256_GCM_SHA384";
    CHECK(agrees(suite, only_1_3));

    kmip_agility_central *none = NULL;
    kmip_agility_error *error = NULL;
    cipher.cipher_list = "NO-SUCH-CIPHER";
    CHECK(kmip_agility_central_start(&cipher, &none, &error) == KMIP_STATUS_CONFIGURATION);
    CHECK(none == NULL && strstr(kmip_agility_error_message(error), "cipher list") != NULL);
    kmip_agility_error_free(error);
    error = NULL;
    suite.cipher_suites = "NO-SUCH-SUITE";
    CHECK(kmip_agility_central_start(&suite, &none, NULL) == KMIP_STATUS_CONFIGURATION);
    minimum.minimum_tls_version = 99;
    CHECK(kmip_agility_central_start(&minimum, &none, &error) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(none == NULL
          && strstr(kmip_agility_error_message(error), "minimum_tls_version") != NULL);
    kmip_agility_error_free(error);
    error = NULL;

    /* The structure of 1.0: what is past its size is not read. */
    cipher.size = offsetof(kmip_agility_central_options, cipher_list);
    CHECK(agrees(cipher, client));
    cipher.size = 0;
    CHECK(kmip_agility_central_start(&cipher, &none, &error) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(none == NULL && strstr(kmip_agility_error_message(error), "_INIT macro") != NULL);
    kmip_agility_error_free(error);
    error = NULL;

    /* A later header, with a field more: left at 0 it changes nothing; set,
     * it is not ignored. */
    struct {
        kmip_agility_central_options options;
        uint64_t later;
    } newer = {options, 0};
    newer.options.size = sizeof newer;
    CHECK(kmip_agility_central_start(&newer.options, &none, NULL) == KMIP_STATUS_OK);
    kmip_agility_central_free(none);
    none = NULL;
    newer.later = 1;
    CHECK(kmip_agility_central_start(&newer.options, &none, &error)
          == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(none == NULL && strstr(kmip_agility_error_message(error), "does not know") != NULL);
    kmip_agility_error_free(error);
}

/* Whether what the server knows of its connections has all of `texts`, in the
 * end: a store listens on a thread of its own. */
static int knows(const kmip_agility_central *central, const char *const *texts, size_t count)
{
    for (int tries = 0; tries < 200; tries++) {
        char *json = NULL;
        CHECK(kmip_agility_central_clients(central, &json, NULL) == KMIP_STATUS_OK);
        size_t found = 0;
        while (json != NULL && found < count && strstr(json, texts[found]) != NULL) {
            found++;
        }
        if (found == count || tries == 199) {
            return had(json, texts, count);
        }
        kmip_agility_string_free(json);
        pause_ms(50);
    }
    return 0;
}

/* The text of the file the variable `name` names, for the caller to free. */
static char *contents(const char *name)
{
    enum { MOST = 1 << 16 };
    char *text = calloc(1, MOST);
    CHECK(text != NULL);
    return text == NULL ? NULL : (bytes_of(name, (uint8_t *)text, MOST), text);
}

/* Whether a store has the policies of the central server of `connection`, which is
 * asked for a guard; and why not, in `why`, for the caller to free. */
static int read_from(const kmip_agility_connection *connection, kmip_agility_error **why)
{
    kmip_agility_source *source = NULL;
    CHECK(kmip_agility_source_central(connection, &source, NULL) == KMIP_STATUS_OK);
    kmip_agility_store *store = NULL;
    CHECK(kmip_agility_store_new(source, NULL, &store, NULL) == KMIP_STATUS_OK);
    kmip_agility_guard *guard = NULL;
    kmip_status status = kmip_agility_store_guard(store, KMIP_AGILITY_MODE_ENFORCE, &guard, why);
    CHECK(status == KMIP_STATUS_OK || status == KMIP_AGILITY_STATUS_UNAVAILABLE);
    kmip_agility_guard_free(guard);
    kmip_agility_store_free(store);
    return status == KMIP_STATUS_OK;
}

/* Whether it is let in by a server with these options. */
static int let_in(const kmip_agility_central_options *options, kmip_agility_connection connection)
{
    kmip_agility_central *central = NULL;
    kmip_agility_error *error = NULL;
    CHECK(kmip_agility_central_start(options, &central, &error) == KMIP_STATUS_OK);
    if (central == NULL) {
        fprintf(stderr, "start: %s\n", kmip_agility_error_message(error));
        kmip_agility_error_free(error);
        return -1;
    }
    connection.port = kmip_agility_central_port(central);
    int in = read_from(&connection, NULL);
    pause_ms(300);
    kmip_agility_central_free(central);
    return in;
}

static void common_agility_central_that_looks_at_who_comes(kmip_agility_central_options options,
                                                           kmip_agility_connection connection)
{
    char *none = contents("KMIP_TEST_CRL");
    char *with_client = contents("KMIP_TEST_CRL_WITH_CLIENT");
    static const char *const names[] = {"kms.example.com", "client"};
    options.crl_file = getenv("KMIP_TEST_CRL");
    options.server_names = names;
    options.server_names_count = 2;
    CHECK(let_in(&options, connection) == 0);
    options.allow_common_name = true;
    CHECK(let_in(&options, connection) == 1);
    options.server_names_count = 1;
    CHECK(let_in(&options, connection) == 0);
    options.server_names_count = 0;
    options.crl_file = getenv("KMIP_TEST_CRL_WITH_CLIENT");
    CHECK(let_in(&options, connection) == 0);
    options.crl_file = NULL;
    options.crl_pem.data = (const uint8_t *)none;
    options.crl_pem.len = strlen(none);
    CHECK(let_in(&options, connection) == 1);
    options.crl_pem.data = (const uint8_t *)with_client;
    options.crl_pem.len = strlen(with_client);
    CHECK(let_in(&options, connection) == 0);
    options.crl_pem.data = NULL;
    options.crl_pem.len = 0;
    kmip_agility_central_options by_lists = options;
    const char *authorities[] = {options.ca_file};
    const char *lists[] = {getenv("KMIP_TEST_CRL")};
    by_lists.ca_file = NULL;
    by_lists.ca_files = authorities;
    by_lists.ca_files_count = 1;
    by_lists.crl_files = lists;
    by_lists.crl_files_count = 1;
    CHECK(let_in(&by_lists, connection) == 1);
    lists[0] = getenv("KMIP_TEST_CRL_WITH_CLIENT");
    CHECK(let_in(&by_lists, connection) == 0);
    options.max_message_items = 2;
    CHECK(let_in(&options, connection) == 0);
    free(none);
    free(with_client);
}

static void common_agility_vendor_of_the_program(kmip_agility_connection connection)
{
    kmip_vendor vendor = KMIP_VENDOR_INIT;
    vendor.product = "Acme KMS";
    kmip_options options = KMIP_OPTIONS_INIT;
    options.host = connection.host;
    options.vendors.items = &vendor;
    options.vendors.count = 1;
    kmip_agility_connection whole = KMIP_AGILITY_CONNECTION_INIT;
    whole.options = &options;
    kmip_agility_connection named = connection;
    named.profile_product = "Common KMS";
    named.profile_version = "1.0.0";
    kmip_agility_source *source = NULL;
    const char *path = getenv("KMIP_TEST_VENDOR");
    CHECK(kmip_vendor_load_file(path, NULL, NULL) == KMIP_STATUS_OK);
    CHECK(kmip_agility_source_central(&whole, &source, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(kmip_loaded_also(NULL) == KMIP_STATUS_INVALID_ARGUMENT);
    /* What was loaded before, and what is loaded after. */
    CHECK(kmip_loaded_also(kmip_agility_loaded) == KMIP_STATUS_OK);
    CHECK(kmip_agility_source_central(&whole, &source, NULL) == KMIP_STATUS_OK);
    kmip_agility_source_free(source);
    CHECK(kmip_agility_source_central(&named, &source, NULL) == KMIP_STATUS_CONFIGURATION);
    CHECK(kmip_profile_load_text("format: 1\nproduct: Common KMS\nversions: [1.0.0]\nsource: by hand\nsettings: []\n",
                                 NULL, NULL, NULL)
          == KMIP_STATUS_OK);
    CHECK(kmip_agility_source_central(&named, &source, NULL) == KMIP_STATUS_OK);
    kmip_agility_source_free(source);
    /* The functions of this library alone. */
    char *text = contents("KMIP_TEST_VENDOR");
    CHECK(kmip_agility_vendor_load_file(path, NULL) == KMIP_STATUS_OK);
    CHECK(kmip_agility_vendor_load_text(text, NULL) == KMIP_STATUS_OK);
    free(text);
    kmip_agility_error *error = NULL;
    CHECK(kmip_agility_vendor_load_text("product: Acme KMS\n", &error)
          == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(error != NULL && kmip_agility_error_message(error)[0] != '\0');
    kmip_agility_error_free(error);

    CHECK(kmip_profile_load_text("format: 1\nproduct: Cosmian KMS\nidentifies:\n  vendor_identification: acme\n  version_from: server_version\n"
                                 "versions: [9.9.9]\nsource: by hand\nsettings: []\n",
                                 NULL, NULL, NULL)
          == KMIP_STATUS_OK);
    /* The payload of a Query, with the Vendor Identification `acme`. */
    static const uint8_t answer[] = {0x42, 0, 0x7c, 1, 0, 0, 0, 16, 0x42, 0, 0x9d, 7,
                                     0, 0, 0, 4, 'a', 'c', 'm', 'e', 0, 0, 0, 0};
    kmip_agility_policy *orders = NULL;
    CHECK(kmip_agility_policy_from_yaml("format: 1\nname: orders\n", &orders, NULL) == KMIP_STATUS_OK);
    char *report = NULL;
    CHECK(kmip_agility_policy_report(orders, KMIP_VERSION_2_1, answer, sizeof answer, &report, NULL)
          == KMIP_STATUS_OK);
    CHECK(report != NULL && strstr(report, "\"product\":\"Cosmian KMS\"") != NULL);
    kmip_agility_string_free(report);
    kmip_agility_policy_free(orders);
}

/* The lines that the program was given, and one of them that says what it looks for. */
struct lines {
    atomic_int all;
    atomic_int found;
};

static void on_line(void *context, uint32_t level, const char *target, const char *text)
{
    struct lines *lines = context;
    atomic_fetch_add(&lines->all, 1);
    if (level == KMIP_LOG_WARN && strcmp(target, "kmipkit::agility") == 0 &&
        strstr(text, "broken.yaml") != NULL) {
        atomic_fetch_add(&lines->found, 1);
    }
}

static void common_agility_log_of_the_program(const kmip_agility_central_options *options)
{
    struct lines lines = {0};
    CHECK(kmip_agility_log_set(6, on_line, &lines) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(kmip_agility_log_level() == KMIP_LOG_OFF);
    CHECK(kmip_agility_log_set(KMIP_LOG_WARN, on_line, &lines) == KMIP_STATUS_OK);
    CHECK(kmip_agility_log_level() == KMIP_LOG_WARN);
    write_file("broken.yaml", "format: 1\nname: broken\nrules: 7\n");
    kmip_agility_central *central = NULL;
    CHECK(kmip_agility_central_start(options, &central, NULL) == KMIP_STATUS_OK);
    kmip_agility_central_free(central);
    CHECK(atomic_load(&lines.found) > 0);
    CHECK(kmip_agility_log_set(KMIP_LOG_OFF, NULL, NULL) == KMIP_STATUS_OK);
    int before = atomic_load(&lines.all);
    central = NULL;
    CHECK(kmip_agility_central_start(options, &central, NULL) == KMIP_STATUS_OK);
    kmip_agility_central_free(central);
    CHECK(atomic_load(&lines.all) == before);
    char path[4096];
    snprintf(path, sizeof path, "%s/broken.yaml", getenv("KMIP_TEST_FOLDER"));
    CHECK(remove(path) == 0);
}

/* A client of the program for a store, and what it was told. */
struct program {
    kmip_options options;
    int over;             /* the client is over a transport of the program */
    int refuses;          /* its request hook refuses each Get */
    /* The Gets that a trace was told of. Those of the client over a transport apart: the store that
     * listened may have one under way after it is freed, since its thread is not waited for. */
    atomic_int gets;
    atomic_int gets_over;
    atomic_int asked;     /* the requests its hook was asked about */
    atomic_int opened;
    atomic_int closed;
};

/* One client of the program, and those it is made of. */
struct client_of {
    struct program *program;
    kmip_client *client;
    kmip_client *under;
};

static void on_event(void *user, const kmip_event *event)
{
    atomic_int *const gets = user;
    if (event->kind == KMIP_EVENT_CALL && strcmp(event->operation, "Get") == 0) {
        atomic_fetch_add(gets, 1);
    }
}

static void on_request(void *user, const uint8_t *message, size_t len, kmip_verdict *verdict)
{
    struct program *program = user;
    atomic_fetch_add(&program->asked, 1);
    kmip_item *item = NULL;
    CHECK(kmip_item_decode(KMIP_ENCODING_TTLV, message, len, NULL, &item, NULL) == KMIP_STATUS_OK);
    const kmip_item *batch = kmip_item_child(item, KMIP_TAG_BATCH_ITEM);
    uint32_t operation = 0;
    kmip_item_get_enumeration(kmip_item_child(batch, KMIP_TAG_OPERATION), &operation);
    if (program->refuses && operation == KMIP_OPERATION_GET) {
        kmip_verdict_refuse(verdict, "no Get today", NULL);
    }
    kmip_item_free(item);
}

/* The transport of the program: the message goes by another client. */
static void through(void *user, const uint8_t *message, size_t len, kmip_reply *reply)
{
    kmip_buffer answer = KMIP_BUFFER_INIT;
    if (kmip_client_exchange(user, message, len, NULL, &answer, NULL) == KMIP_STATUS_OK) {
        kmip_reply_set(reply, answer.data, answer.len);
    }
    kmip_buffer_free(&answer);
}

static void client_done(void *user)
{
    struct client_of *one = user;
    kmip_client_free(one->client);
    kmip_client_free(one->under);
    atomic_fetch_add(&one->program->closed, 1);
    free(one);
}

static void give_a_client(void *user, kmip_agility_connecting *connecting)
{
    struct program *program = user;
    struct client_of *one = calloc(1, sizeof *one);
    CHECK(one != NULL);
    if (one == NULL) {
        return;
    }
    one->program = program;
    atomic_fetch_add(&program->opened, 1);
    CHECK(kmip_connect(&program->options, &one->client, NULL) == KMIP_STATUS_OK);
    if (program->over) {
        one->under = one->client;
        kmip_transport transport = KMIP_TRANSPORT_INIT;
        transport.user = one->under;
        transport.exchange = through;
        CHECK(kmip_client_over(&transport, kmip_client_version(one->under), &one->client, NULL)
              == KMIP_STATUS_OK);
        CHECK(kmip_client_set_trace(one->client, on_event, &program->gets_over, NULL)
              == KMIP_STATUS_OK);
        CHECK(kmip_client_set_request_hook(one->client, on_request, program, NULL)
              == KMIP_STATUS_OK);
    }
    kmip_relay relay = KMIP_RELAY_INIT;
    CHECK(kmip_client_relay(one->client, &relay, NULL) == KMIP_STATUS_OK);
    relay.close = client_done;
    relay.close_user = one;
    CHECK(kmip_agility_connecting_relay(connecting, &relay, NULL) == KMIP_STATUS_OK);
}

/* No client is no connection; and the shortest way, with nothing to free. */
static void gives_no_client(void *user, kmip_agility_connecting *connecting)
{
    (void)user;
    CHECK(kmip_agility_connecting_client(connecting, NULL, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
}

static void gives_it_as_it_is(void *user, kmip_agility_connecting *connecting)
{
    kmip_client *client = NULL;
    CHECK(kmip_connect(user, &client, NULL) == KMIP_STATUS_OK);
    CHECK(kmip_agility_connecting_client(connecting, client, NULL) == KMIP_STATUS_OK);
}

static void common_agility_store_with_a_client_of_the_program(
    const kmip_agility_central_options *options, kmip_agility_connection connection)
{
    static struct program program;
    kmip_options *opts = &program.options;
    *opts = (kmip_options)KMIP_OPTIONS_INIT;
    opts->host = connection.host;
    opts->ca_file = connection.ca_file;
    opts->certificate_file = connection.certificate_file;
    opts->key_file = connection.key_file;
    opts->trace = on_event;
    opts->trace_user = &program.gets;
    opts->request_hook = on_request;
    opts->request_hook_user = &program;
    kmip_agility_central *central = NULL;
    CHECK(kmip_agility_central_start(options, &central, NULL) == KMIP_STATUS_OK);
    opts->port = kmip_agility_central_port(central);
    kmip_agility_connection each = KMIP_AGILITY_CONNECTION_INIT;
    each.connect = give_a_client;
    each.connect_user = &program;

    /* What the server pushes comes by a client of the program too. */
    kmip_agility_source *source = NULL;
    CHECK(kmip_agility_source_central(&each, &source, NULL) == KMIP_STATUS_OK);
    kmip_agility_store *store = NULL;
    CHECK(kmip_agility_store_new(source, NULL, &store, NULL) == KMIP_STATUS_OK);
    kmip_agility_guard *guard = NULL;
    CHECK(kmip_agility_store_guard(store, KMIP_AGILITY_MODE_ENFORCE, &guard, NULL)
          == KMIP_STATUS_OK);
    CHECK(in_force(store, guard) > 0);
    CHECK(atomic_load(&program.gets) == 1 && atomic_load(&program.asked) > 1);
    static const char *const listens[] = {"\"listening\":true"};
    CHECK(knows(central, listens, 1));
    CHECK(kmip_agility_deprecate(options->folder, "payments", NULL, NULL, NULL) == KMIP_STATUS_OK);
    CHECK(refreshed(central, "payments"));
    CHECK(in_force(store, guard) == 0);
    CHECK(kmip_agility_restore(options->folder, "payments", NULL, NULL, NULL) == KMIP_STATUS_OK);
    CHECK(refreshed(central, "payments"));
    kmip_agility_guard_free(guard);
    kmip_agility_store_free(store);

    /* Over a transport of the program, by name; and with a hook that refuses. */
    static const char *const names[] = {"payments"};
    opts->trace = NULL;
    opts->request_hook = NULL;
    program.over = 1;
    for (program.refuses = 0; program.refuses < 2; program.refuses++) {
        atomic_store(&program.gets_over, 0);
        CHECK(kmip_agility_source_kmip(&each, names, 1, &source, NULL) == KMIP_STATUS_OK);
        CHECK(kmip_agility_store_new(source, NULL, &store, NULL) == KMIP_STATUS_OK);
        kmip_agility_error *error = NULL;
        guard = NULL;
        kmip_status status = kmip_agility_store_guard(store, KMIP_AGILITY_MODE_ENFORCE, &guard, &error);
        CHECK((status == KMIP_STATUS_OK) == !program.refuses);
        CHECK(!program.refuses ||
              strstr(kmip_agility_error_message(error), "no Get today") != NULL);
        CHECK(atomic_load(&program.gets_over) == 1);
        kmip_agility_error_free(error);
        kmip_agility_guard_free(guard);
        kmip_agility_store_free(store);
    }
    program.over = program.refuses = 0;

    each.connect = gives_no_client;
    kmip_agility_error *error = NULL;
    CHECK(!read_from(&each, &error));
    CHECK(error != NULL && strstr(kmip_agility_error_message(error), "kmip_client_relay") != NULL);
    kmip_agility_error_free(error);
    each.connect = gives_it_as_it_is;
    each.connect_user = opts;
    CHECK(read_from(&each, NULL));

    /* The one that listened ends with its connection; then all are closed, once. */
    kmip_agility_central_free(central);
    for (int tries = 0; tries < 500 && atomic_load(&program.closed) != atomic_load(&program.opened);
         tries++) {
        pause_ms(10);
    }
    CHECK(atomic_load(&program.closed) == atomic_load(&program.opened));
    CHECK(atomic_load(&program.opened) >= 4);
}

int main(void)
{
    const char *folder = getenv("KMIP_TEST_FOLDER");
    write_file("payments.yaml", "format: 1\nname: payments\nserial: 1\n"
                                "rules:\n  - rule: no-des\n    field: Cryptographic Algorithm\n"
                                "    deny: [DES]\n");
    write_file("clients.yaml",
               "format: 1\nclients:\n  - cn: client\n    policies: [payments]\n");
    CHECK(mistakes(folder) == 0);
    fprintf(stderr, "(a mistake is expected next)\n");
    CHECK(mistakes("/nonexistent/kmipkit") >= 1);

    kmip_agility_central_options options = KMIP_AGILITY_CENTRAL_OPTIONS_INIT;
    options.folder = folder;
    options.every_ms = 3600 * 1000; /* what changes is seen by refresh, and not before */
    options.certificate_file = getenv("KMIP_TEST_SERVER_CERT");
    options.key_file = getenv("KMIP_TEST_SERVER_KEY");
    options.ca_file = getenv("KMIP_TEST_CA");
    options.address = "127.0.0.1:0";
    kmip_agility_central *central = NULL;
    kmip_agility_error *error = NULL;
    kmip_status status = kmip_agility_central_start(&options, &central, &error);
    if (status != KMIP_STATUS_OK) {
        fprintf(stderr, "start: %s\n", kmip_agility_error_message(error));
        kmip_agility_error_free(error);
        return 1;
    }
    CHECK(kmip_agility_central_port(central) != 0);
    CHECK(strncmp(kmip_agility_central_address(central), "127.0.0.1:", 10) == 0);

    /* A store of this program, given what clients.yaml gives "client". */
    kmip_agility_connection connection = KMIP_AGILITY_CONNECTION_INIT;
    connection.host = "localhost";
    connection.port = kmip_agility_central_port(central);
    connection.ca_file = getenv("KMIP_TEST_CA");
    connection.certificate_file = getenv("KMIP_TEST_CERT");
    connection.key_file = getenv("KMIP_TEST_KEY");
    kmip_agility_source *source = NULL;
    CHECK(kmip_agility_source_central(&connection, &source, NULL) == KMIP_STATUS_OK);
    kmip_agility_store *store = NULL;
    CHECK(kmip_agility_store_new(source, NULL, &store, NULL) == KMIP_STATUS_OK);
    kmip_agility_guard *guard = NULL;
    status = kmip_agility_store_guard(store, KMIP_AGILITY_MODE_ENFORCE, &guard, &error);
    if (status != KMIP_STATUS_OK) {
        fprintf(stderr, "guard: %s\n", kmip_agility_error_message(error));
        kmip_agility_error_free(error);
        error = NULL;
    }
    CHECK(status == KMIP_STATUS_OK);
    CHECK(in_force(store, guard) == 1);
    static const char *const connected[] = {
        "\"number\":1", "\"identity\":\"CN=client", "\"address\":\"127.0.0.1:",
        "\"connected\":true", "\"listening\":true", "\"policies\":[\"payments\"]",
    };
    CHECK(knows(central, connected, 6));

    freed_while_it_is_asked(connection);

    /* Deprecated: no longer applied. */
    char *written = NULL;
    CHECK(kmip_agility_deprecate(folder, "payments", NULL, &written, NULL) == KMIP_STATUS_OK);
    CHECK(written != NULL && strstr(written, "payments.yaml") != NULL);
    kmip_agility_string_free(written);
    CHECK(refreshed(central, "payments"));
    CHECK(in_force(store, guard) == 0);

    /* Restored: applied again, a later serial. */
    CHECK(kmip_agility_restore(folder, "payments", NULL, NULL, NULL) == KMIP_STATUS_OK);
    CHECK(refreshed(central, "payments"));
    CHECK(in_force(store, guard) == 3);
    static const char *const delivered[] = {
        "\"policy\":\"payments\"", "\"object\":\"payments-", "\"answer\":\"applied\"",
        "\"why\":null",
    };
    CHECK(knows(central, delivered, 4));
    CHECK(kmip_agility_central_clients(central, NULL, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(kmip_agility_central_clients(NULL, &(char *){NULL}, NULL)
          == KMIP_STATUS_INVALID_ARGUMENT);

    /* Which it gives, and the version of each: as its status says. */
    kmip_agility_strings *names = NULL;
    kmip_agility_strings *versions = NULL;
    CHECK(kmip_agility_central_policies(central, &names, &versions, NULL) == KMIP_STATUS_OK);
    CHECK(kmip_agility_strings_count(names) == kmip_agility_strings_count(versions));
    bool given = false;
    for (size_t index = 0; index < kmip_agility_strings_count(names); index++) {
        given |= strcmp(kmip_agility_strings_at(names, index), "payments") == 0 &&
                 strncmp(kmip_agility_strings_at(versions, index), "payments-", 9) == 0;
    }
    CHECK(given);
    kmip_agility_strings_free(names);
    kmip_agility_strings_free(versions);
    CHECK(kmip_agility_central_policies(central, &names, NULL, NULL)
          == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(kmip_agility_central_policies(NULL, &names, &versions, NULL)
          == KMIP_STATUS_INVALID_ARGUMENT);

    /* A policy that is not there. */
    CHECK(kmip_agility_deprecate(folder, "nothing", NULL, NULL, &error)
          == KMIP_AGILITY_STATUS_FAILED);
    kmip_agility_error_free(error);

    char *json = NULL;
    CHECK(kmip_agility_central_status(central, &json, NULL) == KMIP_STATUS_OK);
    CHECK(json != NULL && strstr(json, "\"payments\"") != NULL && strstr(json, "client") != NULL);
    kmip_agility_string_free(json);

    what_the_kmss_can_do(central, store, connection);

    kmip_agility_guard_free(guard);
    kmip_agility_store_free(store);
    pause_ms(300);
    kmip_agility_central_free(central);
    tls_of_a_server(options, connection);
    identity_of_a_server(&options, connection);
    message_timeout_of_a_server(options, connection);
    limits_of_a_server(options, connection);
    common_agility_listener_with_times_of_zero(options, connection);
    common_agility_central_that_looks_at_who_comes(options, connection);
    common_agility_vendor_of_the_program(connection);
    common_agility_log_of_the_program(&options);
    common_agility_store_with_a_client_of_the_program(&options, connection);
    common_agility_central_server_with_a_depth(options, connection);
    trouble_of_a_status();
    options_of_a_server(options, connection);
    pause_ms(300);
    if (failures != 0) {
        fprintf(stderr, "%d checks failed\n", failures);
        return 1;
    }
    printf("central: ok\n");
    return 0;
}
