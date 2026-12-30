/*
 * The store of kmipkit-agility used from C: from a folder that changes
 * while the program runs, and from a KMIP server. tests/c.rs runs it with
 * the sanitizers, after it registered on the fake server the Opaque Object
 * "payments" with a policy of serial 5.
 *
 * The environment: KMIP_TEST_FOLDER (an empty folder of the program's),
 * KMIP_TEST_PORT, KMIP_TEST_CA, KMIP_TEST_CERT, KMIP_TEST_KEY, and
 * KMIP_TEST_SIGNING_KEY and KMIP_TEST_TRUSTED_KEY (PEM files of a key pair).
 */

/* nanosleep */
#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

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

static const char *VERSION_1 = "format: 1\nname: payments\nserial: 1\n"
                               "rules:\n  - rule: no-des\n    field: Cryptographic Algorithm\n"
                               "    deny: [DES]\n";
static const char *VERSION_2 = "format: 1\nname: payments\nserial: 2\n"
                               "rules:\n  - rule: no-des\n    field: Cryptographic Algorithm\n"
                               "    deny: [DES, 3DES]\n";
static const char *INVALID = "format: 1\nname: payments\nserial: 3\n"
                             "rules:\n  - rule: x\n    field: Nothing\n    deny: [1]\n";

static void write_policy(const char *text)
{
    char path[4096];
    snprintf(path, sizeof path, "%s/payments.yaml", getenv("KMIP_TEST_FOLDER"));
    FILE *file = fopen(path, "w");
    CHECK(file != NULL);
    if (file != NULL) {
        fputs(text, file);
        fclose(file);
    }
}

static char *read_file(const char *path)
{
    static char data[16384];
    FILE *file = fopen(path, "rb");
    size_t len = file != NULL ? fread(data, 1, sizeof data - 1, file) : 0;
    if (file != NULL) {
        fclose(file);
    }
    data[len] = 0;
    return data;
}

static void unused_trace(void *user, const kmip_event *event)
{
    (void)user;
    (void)event;
}

static int seen[8];

static void count(void *user, const kmip_agility_change *change)
{
    (void)user;
    CHECK(strcmp(change->policy, "payments") == 0);
    if (change->kind < 8) {
        seen[change->kind]++;
    }
}

/* The serial of the one policy a guard has in force. */
static uint64_t serial_in_force(const kmip_agility_guard *guard)
{
    kmip_agility_policy *policy = NULL;
    CHECK(kmip_agility_guard_policy(guard, 0, &policy, NULL) == KMIP_STATUS_OK);
    uint64_t serial = kmip_agility_policy_serial(policy);
    kmip_agility_policy_free(policy);
    return serial;
}

/* What the first change of the last refresh said. */
static char said[1024];

/* What one refresh changed: how many, and the kind of the first. */
static size_t refresh(const kmip_agility_store *store, uint32_t *kind)
{
    kmip_agility_changes *changes = NULL;
    CHECK(kmip_agility_store_refresh(store, &changes, NULL) == KMIP_STATUS_OK);
    size_t count = kmip_agility_changes_count(changes);
    if (count > 0) {
        *kind = kmip_agility_changes_at(changes, 0)->kind;
        CHECK(strcmp(kmip_agility_changes_at(changes, 0)->policy, "payments") == 0);
        snprintf(said, sizeof said, "%s", kmip_agility_changes_at(changes, 0)->message);
    }
    CHECK(kmip_agility_changes_at(changes, count) == NULL);
    kmip_agility_changes_free(changes);
    return count;
}

static void folder(void)
{
    write_policy(VERSION_1);
    kmip_agility_source *source = NULL;
    CHECK(kmip_agility_source_folder(getenv("KMIP_TEST_FOLDER"), &source, NULL) == KMIP_STATUS_OK);
    kmip_agility_store *store = NULL;
    CHECK(kmip_agility_store_new(source, NULL, &store, NULL) == KMIP_STATUS_OK);
    CHECK(kmip_agility_store_on_change(store, count, NULL, NULL) == KMIP_STATUS_OK);

    kmip_agility_guard *guard = NULL;
    CHECK(kmip_agility_store_guard(store, KMIP_AGILITY_MODE_ENFORCE, &guard, NULL)
          == KMIP_STATUS_OK);
    CHECK(seen[KMIP_AGILITY_CHANGE_APPLIED] == 1);
    CHECK(serial_in_force(guard) == 1);

    kmip_agility_stored *stored = NULL;
    CHECK(kmip_agility_store_policies(store, &stored, NULL) == KMIP_STATUS_OK);
    CHECK(kmip_agility_stored_count(stored) == 1);
    CHECK(strcmp(kmip_agility_policy_name(kmip_agility_stored_policy(stored, 0)), "payments") == 0);
    CHECK(strlen(kmip_agility_stored_fingerprint(stored, 0)) == 64);
    CHECK(kmip_agility_stored_policy(stored, 1) == NULL);
    /* A copy outlives the list. */
    kmip_agility_policy *kept = kmip_agility_policy_clone(kmip_agility_stored_policy(stored, 0));
    kmip_agility_stored_free(stored);
    CHECK(kept != NULL && strcmp(kmip_agility_policy_name(kept), "payments") == 0);
    kmip_agility_policy_free(kept);
    CHECK(kmip_agility_policy_clone(NULL) == NULL);

    uint32_t kind = 0;
    CHECK(refresh(store, &kind) == 0);

    /* A new version: in force in the guard the program already has. */
    write_policy(VERSION_2);
    CHECK(refresh(store, &kind) == 1 && kind == KMIP_AGILITY_CHANGE_APPLIED);
    CHECK(serial_in_force(guard) == 2);
    CHECK(seen[KMIP_AGILITY_CHANGE_APPLIED] == 2);

    /* An invalid one: reported, and the previous one stays. */
    write_policy(INVALID);
    CHECK(refresh(store, &kind) == 1 && kind == KMIP_AGILITY_CHANGE_INVALID);
    CHECK(strstr(said, "rules[0].field") != NULL);
    CHECK(serial_in_force(guard) == 2);

    /* Deprecated, gone, and there again. */
    write_policy("format: 1\nname: payments\nserial: 4\ndeprecated: true\n");
    CHECK(refresh(store, &kind) == 1 && kind == KMIP_AGILITY_CHANGE_DEPRECATED);
    CHECK(kmip_agility_guard_policy_count(guard) == 0);
    write_policy(VERSION_2);
    CHECK(refresh(store, &kind) == 1 && kind == KMIP_AGILITY_CHANGE_APPLIED);
    char path[4096];
    snprintf(path, sizeof path, "%s/payments.yaml", getenv("KMIP_TEST_FOLDER"));
    CHECK(remove(path) == 0);
    CHECK(refresh(store, &kind) == 1 && kind == KMIP_AGILITY_CHANGE_UNAVAILABLE);
    CHECK(said[0] != 0);
    CHECK(serial_in_force(guard) == 2);
    write_policy(VERSION_2);
    CHECK(refresh(store, &kind) == 1 && kind == KMIP_AGILITY_CHANGE_AVAILABLE);

    /* Without the store, the guard keeps what it has. */
    kmip_agility_store_free(store);
    CHECK(serial_in_force(guard) == 2);
    kmip_agility_guard_free(guard);
}

static int unavailable;

static void refused(void *user, const kmip_agility_finding *finding)
{
    (void)user;
    unavailable += finding->kind == KMIP_AGILITY_FINDING_UNAVAILABLE;
}

/* A store with every option of its own: signatures, the file of serials, a
 * floor, a thread, and what it does without its policies. */
static void options(void)
{
    static const char *floor_text =
        "format: 1\nname: floor\nrules:\n"
        "  - {rule: no-rc4, field: Cryptographic Algorithm, deny: RC4}\n";
    kmip_agility_signing_key *signer = NULL;
    kmip_agility_trusted_key *trusted = NULL;
    kmip_agility_policy *floor = NULL;
    const char *pem = read_file(getenv("KMIP_TEST_SIGNING_KEY"));
    CHECK(kmip_agility_signing_key_from_pem((const uint8_t *)pem, strlen(pem), &signer, NULL)
          == KMIP_STATUS_OK);
    pem = read_file(getenv("KMIP_TEST_TRUSTED_KEY"));
    CHECK(kmip_agility_trusted_key_from_pem((const uint8_t *)pem, strlen(pem), &trusted, NULL)
          == KMIP_STATUS_OK);
    CHECK(kmip_agility_policy_from_yaml(floor_text, &floor, NULL) == KMIP_STATUS_OK);
    char serials[4096];
    snprintf(serials, sizeof serials, "%s.json", getenv("KMIP_TEST_FOLDER"));
    remove(serials);

    const kmip_agility_trusted_key *keys[] = {trusted};
    kmip_agility_store_options options = KMIP_AGILITY_STORE_OPTIONS_INIT;
    options.floor = floor;
    options.signed_by = keys;
    options.signed_by_count = 1;
    options.remember_serials = serials;
    options.reconnect_shortest_ms = 20; /* of a central server: taken, and not used */
    options.reconnect_longest_ms = 40;
    options.when_unavailable = KMIP_AGILITY_UNAVAILABLE_REFUSE;
    kmip_agility_source *source = NULL;
    kmip_agility_store *store = NULL;
    kmip_agility_guard *guard = NULL;
    kmip_agility_error *error = NULL;

    /* Not signed: not taken. */
    write_policy(VERSION_1);
    CHECK(kmip_agility_source_folder(getenv("KMIP_TEST_FOLDER"), &source, NULL) == KMIP_STATUS_OK);
    CHECK(kmip_agility_store_new(source, &options, &store, NULL) == KMIP_STATUS_OK);
    CHECK(kmip_agility_store_guard(store, KMIP_AGILITY_MODE_ENFORCE, &guard, &error)
          == KMIP_AGILITY_STATUS_INVALID_POLICY);
    CHECK(strstr(kmip_agility_error_message(error), "sign") != NULL);
    kmip_agility_error_free(error);

    char *text = NULL;
    CHECK(kmip_agility_signing_key_sign(signer, VERSION_2, &text, NULL) == KMIP_STATUS_OK);
    write_policy(text);
    CHECK(kmip_agility_store_guard(store, KMIP_AGILITY_MODE_ENFORCE, &guard, NULL)
          == KMIP_STATUS_OK);
    CHECK(serial_in_force(guard) == 2);
    CHECK(strstr(read_file(serials), "\"payments\"") != NULL);

    /* A later version whose recipe is below the floor. */
    char *below = NULL;
    CHECK(kmip_agility_signing_key_sign(
              signer,
              "format: 1\nname: payments\nserial: 3\nrecipes:\n  old:\n"
              "    object_type: Symmetric Key\n    attributes: {Cryptographic Algorithm: RC4}\n",
              &below, NULL)
          == KMIP_STATUS_OK);
    write_policy(below);
    kmip_agility_string_free(below);
    uint32_t kind = 0;
    CHECK(refresh(store, &kind) == 1 && kind == KMIP_AGILITY_CHANGE_INVALID);
    CHECK(strstr(said, "floor/no-rc4") != NULL);

    /* Without its policy, the guard refuses whatever it is asked. */
    char path[4096];
    snprintf(path, sizeof path, "%s/payments.yaml", getenv("KMIP_TEST_FOLDER"));
    CHECK(remove(path) == 0);
    CHECK(refresh(store, &kind) == 1 && kind == KMIP_AGILITY_CHANGE_UNAVAILABLE);
    CHECK(kmip_agility_guard_on_finding(guard, refused, NULL, NULL) == KMIP_STATUS_OK);
    kmip_options connect = KMIP_OPTIONS_INIT;
    connect.host = "localhost";
    connect.port = (uint16_t)atoi(getenv("KMIP_TEST_PORT"));
    connect.ca_file = getenv("KMIP_TEST_CA");
    connect.certificate_file = getenv("KMIP_TEST_CERT");
    connect.key_file = getenv("KMIP_TEST_KEY");
    kmip_client *client = NULL;
    CHECK(kmip_connect(&connect, &client, NULL) == KMIP_STATUS_OK);
    CHECK(kmip_client_set_request_hook(client, kmip_agility_hook, guard, NULL) == KMIP_STATUS_OK);
    kmip_query_request query = KMIP_QUERY_REQUEST_INIT;
    kmip_query_response answer = KMIP_QUERY_RESPONSE_INIT;
    kmip_error *why = NULL;
    CHECK(kmip_query(client, &query, &answer, &why) == KMIP_STATUS_REFUSED);
    CHECK(strstr(kmip_error_message(why), "the policies cannot be had") != NULL);
    kmip_error_free(why);
    CHECK(unavailable == 1);
    kmip_client_free(client);
    kmip_agility_guard_free(guard);
    kmip_agility_store_free(store);

    /* On a thread of its own: nobody asks it to read. */
    write_policy(text);
    kmip_agility_string_free(text);
    options.every_ms = 20;
    CHECK(kmip_agility_source_folder(getenv("KMIP_TEST_FOLDER"), &source, NULL) == KMIP_STATUS_OK);
    CHECK(kmip_agility_store_new(source, &options, &store, NULL) == KMIP_STATUS_OK);
    CHECK(kmip_agility_store_guard(store, KMIP_AGILITY_MODE_ENFORCE, &guard, NULL)
          == KMIP_STATUS_OK);
    CHECK(kmip_agility_signing_key_sign(
              signer, "format: 1\nname: payments\nserial: 9\n", &text, NULL)
          == KMIP_STATUS_OK);
    write_policy(text);
    kmip_agility_string_free(text);
    for (int tries = 0; tries < 500 && serial_in_force(guard) != 9; tries++) {
        struct timespec wait = {0, 20000000L};
        nanosleep(&wait, NULL);
    }
    CHECK(serial_in_force(guard) == 9);
    kmip_agility_guard_free(guard);
    kmip_agility_store_free(store);

    kmip_agility_policy_free(floor);
    kmip_agility_signing_key_free(signer);
    kmip_agility_trusted_key_free(trusted);
}

static void mistakes(void)
{
    /* A source nobody took. */
    kmip_agility_source *unused = NULL;
    CHECK(kmip_agility_source_folder("x", &unused, NULL) == KMIP_STATUS_OK);
    kmip_agility_source_free(unused);
    kmip_agility_source_free(NULL);

    /* A profile from a file, which a connection may then name. */
    const char *profile = "../kmipkit/tests/profile-files/example-kms.yaml";
    CHECK(kmip_agility_profile_load_file(profile, NULL) == KMIP_STATUS_OK);
    CHECK(kmip_agility_profile_load_text(read_file(profile), NULL) == KMIP_STATUS_OK);
    CHECK(kmip_agility_profile_load_text("format: 1\nnothing: here\n", NULL)
          == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(kmip_agility_profile_load_file("/nonexistent/profile.yaml", NULL) != KMIP_STATUS_OK);

    /* An option that names nothing: the source is taken all the same. */
    kmip_agility_source *source = NULL;
    CHECK(kmip_agility_source_folder(getenv("KMIP_TEST_FOLDER"), &source, NULL) == KMIP_STATUS_OK);
    kmip_agility_store_options options = KMIP_AGILITY_STORE_OPTIONS_INIT;
    options.when_unavailable = 9;
    kmip_agility_store *store = NULL;
    CHECK(kmip_agility_store_new(source, &options, &store, NULL) == KMIP_STATUS_INVALID_ARGUMENT);

    /* A folder that does not exist: the first guard says so. */
    CHECK(kmip_agility_source_folder("/nonexistent/kmipkit", &source, NULL) == KMIP_STATUS_OK);
    CHECK(kmip_agility_store_new(source, NULL, &store, NULL) == KMIP_STATUS_OK);
    kmip_agility_guard *guard = NULL;
    kmip_agility_error *error = NULL;
    CHECK(kmip_agility_store_guard(store, KMIP_AGILITY_MODE_ENFORCE, &guard, &error)
          == KMIP_AGILITY_STATUS_UNAVAILABLE);
    CHECK(kmip_agility_error_status(error) == KMIP_AGILITY_STATUS_UNAVAILABLE);
    kmip_agility_error_free(error);
    kmip_agility_store_free(store);

    /* A profile the library does not have. */
    kmip_agility_connection connection = KMIP_AGILITY_CONNECTION_INIT;
    connection.host = "localhost";
    connection.certificate_file = "client.pem";
    connection.key_file = "client.key";
    connection.profile_product = "Nothing";
    connection.profile_version = "1.0";
    const char *names[] = {"payments"};
    CHECK(kmip_agility_source_kmip(&connection, names, 1, &source, NULL)
          == KMIP_STATUS_CONFIGURATION);
    connection.profile_product = "Example KMS";
    connection.profile_version = "1.2.0";
    source = NULL;
    CHECK(kmip_agility_source_kmip(&connection, names, 1, &source, NULL) == KMIP_STATUS_OK);
    kmip_agility_source_free(source);
}

static void kmip(void)
{
    kmip_agility_connection connection = KMIP_AGILITY_CONNECTION_INIT;
    connection.host = "localhost";
    connection.port = (uint16_t)atoi(getenv("KMIP_TEST_PORT"));
    connection.ca_file = getenv("KMIP_TEST_CA");
    connection.certificate_file = getenv("KMIP_TEST_CERT");
    connection.key_file = getenv("KMIP_TEST_KEY");
    connection.version = KMIP_VERSION_2_1;
    const char *names[] = {"payments"};
    kmip_agility_source *source = NULL;
    CHECK(kmip_agility_source_kmip(&connection, names, 1, &source, NULL) == KMIP_STATUS_OK);
    kmip_agility_store_options options = KMIP_AGILITY_STORE_OPTIONS_INIT;
    options.when_unavailable = KMIP_AGILITY_UNAVAILABLE_REFUSE;
    kmip_agility_store *store = NULL;
    CHECK(kmip_agility_store_new(source, &options, &store, NULL) == KMIP_STATUS_OK);
    kmip_agility_guard *guard = NULL;
    kmip_agility_error *error = NULL;
    kmip_status status = kmip_agility_store_guard(store, KMIP_AGILITY_MODE_ENFORCE, &guard, &error);
    if (status != KMIP_STATUS_OK) {
        fprintf(stderr, "guard: %s\n", kmip_agility_error_message(error));
        kmip_agility_error_free(error);
    }
    CHECK(status == KMIP_STATUS_OK);
    CHECK(guard != NULL && serial_in_force(guard) == 5);
    kmip_agility_guard_free(guard);
    kmip_agility_store_free(store);
}

/* The whole options of a connection: JSON over HTTPS, with a PKCS #12
 * archive, a user name and a password. */
static void whole(void)
{
    char *archive = read_file(getenv("KMIP_TEST_PKCS12"));
    kmip_options server = KMIP_OPTIONS_INIT;
    server.host = "localhost";
    server.port = (uint16_t)atoi(getenv("KMIP_TEST_HTTPS_PORT"));
    server.ca_file = getenv("KMIP_TEST_CA");
    server.pkcs12.data = (const uint8_t *)archive;
    server.pkcs12.len = (size_t)atoi(getenv("KMIP_TEST_PKCS12_LEN"));
    server.pkcs12_password = "kmipkit test passphrase";
    server.https_path = "/kmip"; /* it turns `https` on */
    server.encoding = KMIP_ENCODING_JSON;
    server.username = "alice";
    server.password = "secret";
    kmip_agility_connection connection = KMIP_AGILITY_CONNECTION_INIT;
    connection.options = &server;
    const char *names[] = {"payments"};
    kmip_agility_source *source = NULL;
    kmip_agility_error *error = NULL;
    kmip_status status = kmip_agility_source_kmip(&connection, names, 1, &source, &error);
    if (status != KMIP_STATUS_OK) {
        fprintf(stderr, "source: %s\n", kmip_agility_error_message(error));
        kmip_agility_error_free(error);
    }
    CHECK(status == KMIP_STATUS_OK);
    /* Copied: what it was made of is not looked at again. */
    memset(archive, 0, server.pkcs12.len);
    server.host = "nowhere.invalid";
    kmip_agility_store *store = NULL;
    CHECK(kmip_agility_store_new(source, NULL, &store, NULL) == KMIP_STATUS_OK);
    kmip_agility_guard *guard = NULL;
    CHECK(kmip_agility_store_guard(store, KMIP_AGILITY_MODE_ENFORCE, &guard, NULL)
          == KMIP_STATUS_OK);
    CHECK(guard != NULL && serial_in_force(guard) == 5);
    kmip_agility_guard_free(guard);
    kmip_agility_store_free(store);

    /* One or the other, and nothing nobody would look at. */
    source = NULL;
    server.pkcs12.data = NULL;
    server.pkcs12.len = 0;
    connection.port = 5696;
    CHECK(kmip_agility_source_central(&connection, &source, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
    connection.port = 0;
    static const uint8_t not_ttlv[] = {1, 2, 3};
    connection.credentials.data = not_ttlv;
    connection.credentials.len = sizeof not_ttlv;
    CHECK(kmip_agility_source_central(&connection, &source, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
    connection.options = NULL;
    CHECK(kmip_agility_source_central(&connection, &source, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
    connection.options = &server;
    /* A null that counts something is a mistake, not nothing given. */
    connection.credentials.data = NULL;
    CHECK(kmip_agility_source_central(&connection, &source, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
    connection.options = NULL;
    connection.host = "localhost";
    CHECK(kmip_agility_source_central(&connection, &source, &error)
          == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(strstr(kmip_agility_error_message(error), "credentials") != NULL);
    kmip_agility_error_free(error);
    error = NULL;
    connection.host = NULL;
    connection.options = &server;
    connection.credentials.len = 0;
    server.vendors.count = 1;
    CHECK(kmip_agility_source_central(&connection, &source, &error)
          == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(strstr(kmip_agility_error_message(error), "vendors") != NULL);
    kmip_agility_error_free(error);
    error = NULL;
    server.vendors.count = 0;
    server.credentials.count = 1;
    CHECK(kmip_agility_source_central(&connection, &source, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
    server.credentials.count = 0;
    CHECK(kmip_agility_source_central(&connection, &source, NULL) == KMIP_STATUS_OK);
    kmip_agility_source_free(source);
    source = NULL;
    server.trace = unused_trace;
    CHECK(kmip_agility_source_central(&connection, &source, &error)
          == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(source == NULL && strstr(kmip_agility_error_message(error), "trace") != NULL);
    kmip_agility_error_free(error);
    server.trace = NULL;
    server.encoding = 9;
    CHECK(kmip_agility_source_central(&connection, &source, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
    server.encoding = 0;
    server.host = NULL;
    CHECK(kmip_agility_source_central(&connection, &source, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
}

/* What the program has for its next connection. */
struct vault {
    int calls;
    const char *password; /* of the archive; null: the vault is closed */
    const char *crl_file;
    const char *crl_pem;
    size_t max_message_items;
    uint16_t port;
    kmip_agility_store *store; /* to misuse */
};

static void from_the_vault(void *user, kmip_agility_connecting *connecting)
{
    struct vault *vault = user;
    vault->calls++;
    kmip_agility_error *error = NULL;
    if (vault->store != NULL) {
        /* It would wait for itself. */
        kmip_agility_changes *changes = NULL;
        kmip_agility_guard *guard = NULL;
        CHECK(kmip_agility_store_refresh(vault->store, &changes, NULL)
              == KMIP_STATUS_INVALID_ARGUMENT);
        CHECK(kmip_agility_store_guard(vault->store, KMIP_AGILITY_MODE_ENFORCE, &guard, NULL)
              == KMIP_STATUS_INVALID_ARGUMENT);
    }
    if (vault->password == NULL) {
        CHECK(kmip_agility_connecting_fail(connecting, "the vault is closed", NULL)
              == KMIP_STATUS_OK);
        return;
    }
    char *archive = read_file(getenv("KMIP_TEST_PKCS12"));
    char password[64];
    snprintf(password, sizeof password, "%s", vault->password);
    kmip_options server = KMIP_OPTIONS_INIT;
    server.host = "localhost";
    server.port = vault->port;
    server.ca_file = getenv("KMIP_TEST_CA");
    server.pkcs12.data = (const uint8_t *)archive;
    server.pkcs12.len = (size_t)atoi(getenv("KMIP_TEST_PKCS12_LEN"));
    server.pkcs12_password = password;
    server.crl_file = vault->crl_file;
    server.crl_pem.data = (const uint8_t *)vault->crl_pem;
    server.crl_pem.len = vault->crl_pem == NULL ? 0 : strlen(vault->crl_pem);
    server.max_message_items = vault->max_message_items;
    server.https = true;
    server.encoding = KMIP_ENCODING_JSON;
    kmip_agility_connection connection = KMIP_AGILITY_CONNECTION_INIT;
    /* What cannot be used is said here; the last one counts. */
    CHECK(kmip_agility_connecting_use(connecting, &connection, &error)
          == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(error != NULL);
    kmip_agility_error_free(error);
    connection.connect = from_the_vault;
    CHECK(kmip_agility_connecting_use(connecting, &connection, NULL)
          == KMIP_STATUS_INVALID_ARGUMENT);
    connection.connect = NULL;
    connection.options = &server;
    CHECK(kmip_agility_connecting_use(connecting, &connection, NULL) == KMIP_STATUS_OK);
    /* Copied: wiped at once. */
    memset(archive, 0, server.pkcs12.len);
    memset(password, 0, sizeof password);
}

static void says_nothing(void *user, kmip_agility_connecting *connecting)
{
    (void)user;
    CHECK(kmip_agility_connecting_fail(connecting, NULL, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(kmip_agility_connecting_fail(NULL, "why", NULL) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(kmip_agility_connecting_use(NULL, NULL, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
}

/* Both: the last one counts. */
static void uses_and_fails(void *user, kmip_agility_connecting *connecting)
{
    from_the_vault(user, connecting);
    CHECK(kmip_agility_connecting_fail(connecting, "on second thought", NULL) == KMIP_STATUS_OK);
}

static void fails_and_uses(void *user, kmip_agility_connecting *connecting)
{
    CHECK(kmip_agility_connecting_fail(connecting, "at first", NULL) == KMIP_STATUS_OK);
    from_the_vault(user, connecting);
}

static void not_even_that(void *user, kmip_agility_connecting *connecting)
{
    (void)user;
    (void)connecting;
}

/* Why the first guard of `store` could not be had. */
static void guard_fails(const kmip_agility_store *store, const char *why)
{
    kmip_agility_guard *guard = NULL;
    kmip_agility_error *error = NULL;
    CHECK(kmip_agility_store_guard(store, KMIP_AGILITY_MODE_ENFORCE, &guard, &error)
          == KMIP_AGILITY_STATUS_UNAVAILABLE);
    const char *message = kmip_agility_error_message(error);
    if (message == NULL || strstr(message, why) == NULL) {
        fprintf(stderr, "%s is not in %s\n", why, message != NULL ? message : "no message");
        failures++;
    }
    kmip_agility_error_free(error);
}

static kmip_agility_store *store_that_asks(kmip_agility_connect_function connect, void *user)
{
    const char *names[] = {"payments"};
    kmip_agility_connection connection = KMIP_AGILITY_CONNECTION_INIT;
    connection.connect = connect;
    connection.connect_user = user;
    kmip_agility_source *source = NULL;
    CHECK(kmip_agility_source_kmip(&connection, names, 1, &source, NULL) == KMIP_STATUS_OK);
    kmip_agility_store *store = NULL;
    CHECK(kmip_agility_store_new(source, NULL, &store, NULL) == KMIP_STATUS_OK);
    return store;
}

/* A function of the program says each connection: the password, then the
 * port, change between two. */
static void asked_each_time(void)
{
    const uint16_t port = (uint16_t)atoi(getenv("KMIP_TEST_HTTPS_PORT"));
    struct vault vault = {.port = port};
    kmip_agility_store *store = store_that_asks(from_the_vault, &vault);
    CHECK(vault.calls == 0);
    vault.store = store;
    guard_fails(store, "the vault is closed");
    vault.password = "of yesterday";
    guard_fails(store, "PKCS#12");
    vault.password = "kmipkit test passphrase";
    vault.port = 1; /* nothing listens there */
    guard_fails(store, "cannot connect");
    vault.port = port;
    vault.crl_file = "no-such.crl";
    guard_fails(store, "no-such.crl");
    vault.crl_file = NULL;
    vault.crl_pem = "not a list";
    guard_fails(store, "there is no list in PEM");
    vault.crl_pem = NULL;
    vault.max_message_items = 2;
    guard_fails(store, "more than 2 items");
    vault.max_message_items = 0;
    kmip_agility_guard *guard = NULL;
    CHECK(kmip_agility_store_guard(store, KMIP_AGILITY_MODE_ENFORCE, &guard, NULL)
          == KMIP_STATUS_OK);
    CHECK(guard != NULL && serial_in_force(guard) == 5);
    CHECK(vault.calls == 7);
    kmip_agility_guard_free(guard);
    kmip_agility_store_free(store);

    vault.store = NULL;
    store = store_that_asks(uses_and_fails, &vault);
    guard_fails(store, "on second thought");
    kmip_agility_store_free(store);
    store = store_that_asks(fails_and_uses, &vault);
    CHECK(kmip_agility_store_guard(store, KMIP_AGILITY_MODE_ENFORCE, &guard, NULL)
          == KMIP_STATUS_OK);
    kmip_agility_guard_free(guard);
    kmip_agility_store_free(store);

    store = store_that_asks(says_nothing, NULL);
    guard_fails(store, "with a reason that could not be read");
    kmip_agility_store_free(store);
    store = store_that_asks(not_even_that, NULL);
    guard_fails(store, "gave no connection");
    kmip_agility_store_free(store);

    /* The whole connection, and nothing beside it. */
    kmip_agility_connection connection = KMIP_AGILITY_CONNECTION_INIT;
    kmip_agility_source *source = NULL;
    connection.connect = from_the_vault;
    connection.port = 5696;
    CHECK(kmip_agility_source_central(&connection, &source, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
    connection.port = 0;
    connection.connect = NULL;
    connection.connect_user = &vault;
    CHECK(kmip_agility_source_central(&connection, &source, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
    /* A source no store took. */
    connection.connect = from_the_vault;
    CHECK(kmip_agility_source_central(&connection, &source, NULL) == KMIP_STATUS_OK);
    kmip_agility_source_free(source);
}

static int freed;

/* Frees its own store, inside a refresh of it. */
static void frees(void *user, const kmip_agility_change *change)
{
    kmip_agility_store **store = user;
    CHECK(change->kind == KMIP_AGILITY_CHANGE_APPLIED);
    freed++;
    kmip_agility_store_free(*store);
    *store = NULL;
}

static void freed_by_its_listener(void)
{
    write_policy(VERSION_1);
    kmip_agility_source *source = NULL;
    CHECK(kmip_agility_source_folder(getenv("KMIP_TEST_FOLDER"), &source, NULL) == KMIP_STATUS_OK);
    kmip_agility_store *store = NULL;
    CHECK(kmip_agility_store_new(source, NULL, &store, NULL) == KMIP_STATUS_OK);
    kmip_agility_guard *guard = NULL;
    CHECK(kmip_agility_store_guard(store, KMIP_AGILITY_MODE_ENFORCE, &guard, NULL)
          == KMIP_STATUS_OK);
    CHECK(kmip_agility_store_on_change(store, frees, &store, NULL) == KMIP_STATUS_OK);
    write_policy(VERSION_2);
    uint32_t kind = 0;
    CHECK(refresh(store, &kind) == 1 && kind == KMIP_AGILITY_CHANGE_APPLIED);
    CHECK(freed == 1 && store == NULL);
    CHECK(serial_in_force(guard) == 2);
    kmip_agility_guard_free(guard);
}

int main(void)
{
    whole();
    freed_by_its_listener();
    asked_each_time();
    folder();
    options();
    mistakes();
    kmip();
    if (failures != 0) {
        fprintf(stderr, "%d checks failed\n", failures);
        return 1;
    }
    printf("store: ok\n");
    return 0;
}
