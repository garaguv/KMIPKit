/*
 * The probe, used from C: run by tests/c.rs.
 *
 *   probe <tls port> <https port> [a line of a scenario]...
 *
 * runs one scenario of crates/kmipkit-probe/tests/scenarios (its README.md
 * says the lines and what is printed) against the server at those ports,
 * whose certificates are in KMIP_TEST_CA, KMIP_TEST_CERT and KMIP_TEST_KEY;
 * tests/c.rs compares what it prints with the file of the scenario.
 *
 *   probe misuse
 *
 * checks what each function says of options that cannot be, and of nothing.
 *
 *   probe stop-from-a-thread <tls port> <https port>
 *
 * stops a run from another thread, and frees the stop while it ends.
 *
 *   probe stop-before|stop-connecting|stop-creating <tls port> <https port>
 *
 * stops a run before it starts, while the server takes its time to accept
 * its connection, or to answer the request that makes its key.
 *
 *   probe cleanup-of-freed <tls port> <https port>
 *
 * cleans up with the options of a run whose other fields point nowhere.
 *
 *   probe no-thread
 *
 * runs where the system gives no thread (Linux).
 */

#define _POSIX_C_SOURCE 200809L

#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>

#include "kmipkit.h"

#define CHECK(condition)                                                      \
    do {                                                                      \
        if (!(condition)) {                                                   \
            fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__,  \
                    #condition);                                              \
            exit(EXIT_FAILURE);                                               \
        }                                                                     \
    } while (0)

static kmip_options connection_to_the_server(void)
{
    kmip_options connection = KMIP_OPTIONS_INIT;
    connection.host = "127.0.0.1";
    connection.server_name = "localhost";
    connection.ca_file = getenv("KMIP_TEST_CA");
    connection.certificate_file = getenv("KMIP_TEST_CERT");
    connection.key_file = getenv("KMIP_TEST_KEY");
    return connection;
}

static const char *or_nothing(const char *text)
{
    return text != NULL ? text : "";
}

/* What a run or a cleanup gave, as the README of the scenarios says. */
static void print(const kmip_probe_result *result)
{
    printf("exit\t%u\n", (unsigned)kmip_probe_result_exit(result));
    printf("stopped\t%s\n", kmip_probe_result_stopped(result) ? "yes" : "no");
    printf("run\t%s\n", kmip_probe_result_run(result));
    for (size_t i = 0; i < kmip_probe_result_problem_count(result); i++) {
        printf("problem\t%s\n", kmip_probe_result_problem_at(result, i));
    }
    printf("identity\t%s\t%s\t%s\t%s\n",
           or_nothing(kmip_probe_result_vendor_identification(result)),
           or_nothing(kmip_probe_result_server_name(result)),
           or_nothing(kmip_probe_result_product_name(result)),
           or_nothing(kmip_probe_result_server_version(result)));
    for (size_t i = 0; i < kmip_probe_result_finding_count(result); i++) {
        const kmip_probe_finding *found = kmip_probe_result_finding_at(result, i);
        CHECK(found->size == sizeof *found);
        printf("finding\t%s\t%u\t%s\t%s\t%s\t", found->setting, (unsigned)found->outcome,
               or_nothing(found->value), or_nothing(found->why), found->text);
        for (size_t n = 0; n < found->evidence.count; n++) {
            printf("%s%u", n == 0 ? "" : ",", (unsigned)found->evidence.items[n]);
        }
        printf("\t");
        for (size_t n = 0; n < found->details.count; n++) {
            printf("%s%s", n == 0 ? "" : " / ", found->details.items[n]);
        }
        printf("\n");
    }
    for (size_t i = 0; i < kmip_probe_result_observation_count(result); i++) {
        const kmip_probe_observation *seen = kmip_probe_result_observation_at(result, i);
        CHECK(seen->size == sizeof *seen);
        printf("observation\t%s\t%u\t%s\t%u\t", seen->subject, (unsigned)seen->transport,
               kmip_version_name(seen->version), (unsigned)seen->verdict);
        for (size_t n = 0; n < seen->evidence.count; n++) {
            printf("%s%u", n == 0 ? "" : ",", (unsigned)seen->evidence.items[n]);
        }
        printf("\t%s\n", seen->text);
    }
    for (size_t i = 0; i < kmip_probe_result_object_count(result); i++) {
        const kmip_probe_object *object = kmip_probe_result_object_at(result, i);
        CHECK(object->size == sizeof *object);
        printf("object\t%s\t%s\t%s\t%u\t%s\t%s\n", object->unique_identifier, object->name,
               object->kind, (unsigned)object->remains, object->remains_text, object->destroyed);
    }
    for (size_t i = 0; i < kmip_probe_result_lost_count(result); i++) {
        const kmip_probe_lost *lost = kmip_probe_result_lost_at(result, i);
        CHECK(lost->size == sizeof *lost);
        printf("lost\t");
        for (size_t n = 0; n < lost->names.count; n++) {
            printf("%s%s", n == 0 ? "" : ",", lost->names.items[n]);
        }
        printf("\t%s\n", lost->why);
    }
    /* tests/c.rs writes here how the server is. */
    printf("server\n");
    if (kmip_probe_result_profile(result) != NULL) {
        printf("profile\n%s", kmip_probe_result_profile(result));
    }
    CHECK(kmip_probe_result_finding_at(result, kmip_probe_result_finding_count(result)) == NULL);
    CHECK(kmip_probe_result_observation_at(result, kmip_probe_result_observation_count(result)) ==
          NULL);
    CHECK(kmip_probe_result_object_at(result, kmip_probe_result_object_count(result)) == NULL);
    CHECK(kmip_probe_result_lost_at(result, kmip_probe_result_lost_count(result)) == NULL);
    CHECK(kmip_probe_result_problem_at(result, kmip_probe_result_problem_count(result)) == NULL);
    CHECK(strncmp(kmip_probe_result_report(result), "# ", 2) == 0);
    CHECK(kmip_probe_result_transcript(result) == NULL);
    CHECK(kmip_probe_result_replay_mismatch(result) == NULL);
}

/* Stops the run at a request that starts with a text. */
struct stopper {
    const char *at;
    kmip_probe_stop *stop;
    uint64_t last;
};

static void stop_at(void *user, uint64_t number, const char *what)
{
    struct stopper *stopper = user;
    CHECK(number > stopper->last);
    stopper->last = number;
    if (stopper->at != NULL && strncmp(what, stopper->at, strlen(stopper->at)) == 0) {
        kmip_probe_stop_now(stopper->stop);
    }
}

/* The text after `name ` if `line` is that line of a scenario. */
static const char *after(const char *line, const char *name)
{
    size_t length = strlen(name);
    return strncmp(line, name, length) == 0 && line[length] == ' ' ? line + length + 1 : NULL;
}

static int scenario(int count, char **arguments)
{
    kmip_options connection = connection_to_the_server();
    kmip_probe_options options = KMIP_PROBE_OPTIONS_INIT;
    options.connection = &connection;
    options.tls_port = (uint16_t)atoi(arguments[0]);
    options.https_port = (uint16_t)atoi(arguments[1]);
    options.run = "ab12cd34";
    options.date = "2026-12-10";
    struct stopper stopper = {NULL, kmip_probe_stop_new(), 0};
    options.progress = stop_at;
    options.progress_user = &stopper;
    options.stop = stopper.stop;
    uint32_t transports[4];
    bool cleanup = false;
    for (int i = 2; i < count; i++) {
        const char *line = arguments[i];
        const char *value;
        if ((value = after(line, "vendor")) != NULL) {
            options.vendor = value;
        } else if ((value = after(line, "product")) != NULL) {
            options.product = value;
        } else if ((value = after(line, "product-version")) != NULL) {
            options.product_version = value;
        } else if ((value = after(line, "product-vendor")) != NULL) {
            options.product_vendor = value;
        } else if (strcmp(line, "read-only") == 0) {
            options.read_only = true;
        } else if ((value = after(line, "transports")) != NULL) {
            size_t transport = 0;
            for (; *value != '\0' && transport < 4; value += value[1] == ',' ? 2 : 1) {
                transports[transport++] = (uint32_t)(*value - '0');
            }
            options.transports.items = transports;
            options.transports.count = transport;
        } else if ((value = after(line, "stop")) != NULL) {
            stopper.at = value;
        } else if (strcmp(line, "cleanup") == 0) {
            cleanup = true;
        } else {
            fprintf(stderr, "not a line of a scenario: %s\n", line);
            return EXIT_FAILURE;
        }
    }
    kmip_probe_result *result = NULL;
    kmip_error *error = NULL;
    kmip_status status = cleanup ? kmip_probe_cleanup(&options, &result, &error)
                                 : kmip_probe_run(&options, &result, &error);
    if (status != KMIP_STATUS_OK) {
        fprintf(stderr, "%s\n", kmip_error_message(error));
        return EXIT_FAILURE;
    }
    print(result);
    kmip_probe_result_free(result);
    kmip_probe_stop_free(stopper.stop);
    return EXIT_SUCCESS;
}

/* A run with these options is refused, and its error says `said`. */
static void refused(const kmip_probe_options *options, const char *said)
{
    kmip_probe_result *result = NULL;
    kmip_error *error = NULL;
    CHECK(kmip_probe_run(options, &result, &error) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(result == NULL);
    if (strstr(kmip_error_message(error), said) == NULL) {
        fprintf(stderr, "not \"%s\": %s\n", said, kmip_error_message(error));
        exit(EXIT_FAILURE);
    }
    CHECK(kmip_error_origin(error) == KMIP_ORIGIN_LIBRARY);
    CHECK(strncmp(kmip_error_message(error), "KMIPKit: ", 9) == 0);
    kmip_error_free(error);
}

static int misuse(void)
{
    kmip_options connection = KMIP_OPTIONS_INIT;
    /* Nothing listens there: what is refused is refused before that. */
    connection.host = "127.0.0.1";
    kmip_probe_options options = KMIP_PROBE_OPTIONS_INIT;
    options.tls_port = 1;
    options.https_port = 1;
    refused(NULL, "required");
    refused(&options, "connection is required");
    options.connection = &connection;

    connection.host = NULL;
    refused(&options, "host is required");
    connection.host = "127.0.0.1";
    connection.port = 5696;
    refused(&options, "connection.port is not for a probe");
    connection.port = 0;
    connection.mask_names = KMIP_MASK_NAMES_NUMBER;
    refused(&options, "connection.mask_names is not for a probe");
    connection.mask_names = 0;
    connection.profile_product = "Cosmian KMS";
    refused(&options, "connection.profile_product is not for a probe");
    connection.profile_product = NULL;
    kmip_header_fields fields = KMIP_HEADER_FIELDS_INIT;
    connection.header_fields = &fields;
    refused(&options, "connection.header_fields is not for a probe");
    connection.header_fields = NULL;
    connection.password = "hunter2";
    refused(&options, "password needs username");
    connection.password = NULL;
    kmip_item *device = kmip_item_structure(KMIP_TAG_CREDENTIAL);
    kmip_item_add(device, kmip_item_enumeration(KMIP_TAG_CREDENTIAL_TYPE,
                                                KMIP_CREDENTIAL_TYPE_DEVICE));
    kmip_item_add(device, kmip_item_structure(KMIP_TAG_CREDENTIAL_VALUE));
    const kmip_item *credentials[] = {device};
    connection.credentials.items = credentials;
    connection.credentials.count = 1;
    connection.username = "alice";
    /* Several credentials are not refused: what is after them is. */
    const uint32_t five = 5;
    options.transports.items = &five;
    options.transports.count = 1;
    refused(&options, "transports: 5");
    connection.username = NULL;
    kmip_item_free(device);
    connection.credentials.items = NULL;
    connection.credentials.count = 0;

    refused(&options, "transports: 5");
    options.transports.count = 0;
    options.vendor = "acme";
    refused(&options, "vendor acme");
    options.vendor = NULL;
    options.run = "a/b";
    refused(&options, "run a/b: letters and digits");
    options.run = NULL;
    options.date = "today";
    refused(&options, "date today: YYYY-MM-DD");
    options.date = NULL;
    options.replay = "not a transcript";
    refused(&options, "replay: ");
    options.replay = NULL;

    kmip_error *error = NULL;
    kmip_probe_result *result = NULL;
    CHECK(kmip_probe_run(&options, NULL, &error) == KMIP_STATUS_INVALID_ARGUMENT);
    kmip_error_free(error);
    /* A cleanup of nothing said, one that could not destroy, and one whose
     * ledger is not there. */
    CHECK(kmip_probe_cleanup(&options, &result, &error) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(strstr(kmip_error_message(error), "neither a ledger") != NULL);
    kmip_error_free(error);
    options.run = "ab12cd34";
    options.read_only = true;
    CHECK(kmip_probe_cleanup(&options, &result, &error) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(strstr(kmip_error_message(error), "read_only") != NULL);
    kmip_error_free(error);
    options.read_only = false;
    options.ledger = "/no/such/ledger";
    CHECK(kmip_probe_cleanup(&options, &result, &error) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(strstr(kmip_error_message(error), "/no/such/ledger") != NULL);
    kmip_error_free(error);

    /* A server that is not there, and a ledger that cannot be written, are
     * results. */
    CHECK(kmip_probe_run(&options, &result, &error) == KMIP_STATUS_OK);
    CHECK(kmip_probe_result_exit(result) == KMIP_PROBE_EXIT_FAILED);
    CHECK(strstr(kmip_probe_result_problem_at(result, 0), "cannot write the ledger") != NULL);
    CHECK(kmip_probe_result_profile(result) == NULL);
    kmip_probe_result_free(result);
    result = NULL;
    options.ledger = NULL;
    CHECK(kmip_probe_run(&options, &result, &error) == KMIP_STATUS_OK);
    CHECK(kmip_probe_result_exit(result) == KMIP_PROBE_EXIT_FAILED);
    CHECK(kmip_probe_result_problem_count(result) > 0);
    CHECK(kmip_probe_result_object_count(result) == 0);
    kmip_probe_result_free(result);

    /* The command: no arguments is an exit code, no place for it an error. */
    int32_t code = -1;
    CHECK(kmip_probe_command(NULL, 0, NULL, NULL, &error) == KMIP_STATUS_INVALID_ARGUMENT);
    kmip_error_free(error);
    CHECK(kmip_probe_command(NULL, 1, NULL, &code, &error) == KMIP_STATUS_INVALID_ARGUMENT);
    kmip_error_free(error);
    const char *const with_null[] = {"--help", NULL};
    CHECK(kmip_probe_command(with_null, 2, NULL, &code, &error) == KMIP_STATUS_INVALID_ARGUMENT);
    kmip_error_free(error);
    CHECK(code == -1);
    CHECK(kmip_probe_command(NULL, 0, NULL, &code, &error) == KMIP_STATUS_OK);
    CHECK(code == 1);
    CHECK(kmip_probe_command(with_null, 1, NULL, &code, &error) == KMIP_STATUS_OK);
    CHECK(code == 0);

    /* Nothing. */
    CHECK(kmip_probe_result_exit(NULL) == KMIP_PROBE_EXIT_FAILED);
    CHECK(kmip_probe_result_run(NULL) == NULL);
    CHECK(kmip_probe_result_report(NULL) == NULL);
    CHECK(kmip_probe_result_finding_count(NULL) == 0);
    CHECK(kmip_probe_result_finding_at(NULL, 0) == NULL);
    CHECK(kmip_probe_result_observation_count(NULL) == 0);
    CHECK(kmip_probe_result_observation_at(NULL, 0) == NULL);
    CHECK(kmip_probe_result_lost_at(NULL, 0) == NULL);
    kmip_probe_result_free(NULL);
    kmip_probe_stop_now(NULL);
    kmip_probe_stop_free(NULL);
    return EXIT_SUCCESS;
}

struct meeting {
    pthread_mutex_t lock;
    pthread_cond_t met;
    bool measuring;
    kmip_probe_stop *stop;
    /* The thread that calls kmip_probe_run: the one that is told. */
    pthread_t caller;
};

static void measuring(void *user, uint64_t number, const char *what)
{
    (void)what;
    struct meeting *meeting = user;
    CHECK(pthread_equal(pthread_self(), meeting->caller));
    if (number == 40) {
        pthread_mutex_lock(&meeting->lock);
        meeting->measuring = true;
        pthread_cond_signal(&meeting->met);
        /* It goes on once the other thread has stopped it and freed the
         * stop. */
        while (meeting->stop != NULL) {
            pthread_cond_wait(&meeting->met, &meeting->lock);
        }
        pthread_mutex_unlock(&meeting->lock);
    }
}

static void *stops(void *user)
{
    struct meeting *meeting = user;
    pthread_mutex_lock(&meeting->lock);
    while (!meeting->measuring) {
        pthread_cond_wait(&meeting->met, &meeting->lock);
    }
    kmip_probe_stop_now(meeting->stop);
    kmip_probe_stop_now(meeting->stop);
    kmip_probe_stop_free(meeting->stop);
    meeting->stop = NULL;
    pthread_cond_signal(&meeting->met);
    pthread_mutex_unlock(&meeting->lock);
    return NULL;
}

static int stop_from_a_thread(char **arguments)
{
    kmip_options connection = connection_to_the_server();
    kmip_probe_options options = KMIP_PROBE_OPTIONS_INIT;
    options.connection = &connection;
    options.tls_port = (uint16_t)atoi(arguments[0]);
    options.https_port = (uint16_t)atoi(arguments[1]);
    struct meeting meeting = {
        PTHREAD_MUTEX_INITIALIZER, PTHREAD_COND_INITIALIZER, false, kmip_probe_stop_new(),
        pthread_self()};
    options.stop = meeting.stop;
    options.progress = measuring;
    options.progress_user = &meeting;
    options.record = true;
    pthread_t other;
    CHECK(pthread_create(&other, NULL, stops, &meeting) == 0);
    kmip_probe_result *result = NULL;
    kmip_error *error = NULL;
    CHECK(kmip_probe_run(&options, &result, &error) == KMIP_STATUS_OK);
    CHECK(pthread_join(other, NULL) == 0);
    CHECK(kmip_probe_result_exit(result) == KMIP_PROBE_EXIT_FAILED);
    CHECK(kmip_probe_result_stopped(result));
    CHECK(strstr(kmip_probe_result_problem_at(result, 0), "interrupted") != NULL);
    CHECK(kmip_probe_result_profile(result) == NULL);
    CHECK(kmip_probe_result_object_count(result) == 1);
    CHECK(strlen(kmip_probe_result_run(result)) == 8);
    CHECK(kmip_probe_result_transcript(result) != NULL);
    kmip_probe_result_free(result);
    return EXIT_SUCCESS;
}

/* The limits of the connection are those of the run: no answer fits. */
static int small_messages(char **arguments)
{
    kmip_options connection = connection_to_the_server();
    connection.max_message_size = 40;
    connection.max_depth = 8;
    kmip_probe_options options = KMIP_PROBE_OPTIONS_INIT;
    options.connection = &connection;
    options.tls_port = (uint16_t)atoi(arguments[0]);
    options.https_port = (uint16_t)atoi(arguments[1]);
    options.read_only = true;
    kmip_probe_result *result = NULL;
    kmip_error *error = NULL;
    CHECK(kmip_probe_run(&options, &result, &error) == KMIP_STATUS_OK);
    CHECK(kmip_probe_result_exit(result) == KMIP_PROBE_EXIT_FAILED);
    CHECK(kmip_probe_result_profile(result) == NULL);
    kmip_probe_result_free(result);
    return EXIT_SUCCESS;
}

/* Stops a run a tenth of a second after it is started. */
struct late {
    kmip_probe_stop *stop;
    pthread_t thread;
    bool started;
    size_t told;
    bool creating;
};

static void *stops_late(void *user)
{
    struct late *late = user;
    struct timespec moment = {0, 100 * 1000 * 1000};
    nanosleep(&moment, NULL);
    kmip_probe_stop_now(late->stop);
    kmip_probe_stop_now(late->stop);
    return NULL;
}

static void start_late(struct late *late)
{
    late->started = true;
    CHECK(pthread_create(&late->thread, NULL, stops_late, late) == 0);
}

static void told_late(void *user, uint64_t number, const char *what)
{
    (void)number;
    struct late *late = user;
    late->told++;
    if (late->creating && strncmp(what, "Create ", 7) == 0) {
        start_late(late);
    }
}

static int stop_at_a_moment(const char *moment, char **arguments)
{
    kmip_options connection = connection_to_the_server();
    kmip_probe_options options = KMIP_PROBE_OPTIONS_INIT;
    options.connection = &connection;
    options.tls_port = (uint16_t)atoi(arguments[0]);
    options.https_port = (uint16_t)atoi(arguments[1]);
    struct late late = {.stop = kmip_probe_stop_new()};
    late.creating = strcmp(moment, "stop-creating") == 0;
    options.stop = late.stop;
    options.progress = told_late;
    options.progress_user = &late;
    if (strcmp(moment, "stop-before") == 0) {
        kmip_probe_stop_now(late.stop);
    } else if (!late.creating) {
        start_late(&late);
    }
    kmip_probe_result *result = NULL;
    kmip_error *error = NULL;
    CHECK(kmip_probe_run(&options, &result, &error) == KMIP_STATUS_OK);
    if (late.started) {
        CHECK(pthread_join(late.thread, NULL) == 0);
    }
    kmip_probe_stop_free(late.stop);
    CHECK(kmip_probe_result_stopped(result));
    CHECK(kmip_probe_result_exit(result) == KMIP_PROBE_EXIT_FAILED);
    CHECK(kmip_probe_result_profile(result) == NULL);
    CHECK(kmip_probe_result_object_count(result) == (late.creating ? 1 : 0));
    CHECK(late.creating == (late.told != 0));
    kmip_probe_result_free(result);
    return EXIT_SUCCESS;
}

static void never_told(void *user, uint64_t number, const char *what)
{
    (void)user, (void)number, (void)what;
    CHECK(false);
}

static int cleanup_of_freed(char **arguments)
{
    kmip_options connection = connection_to_the_server();
    kmip_probe_options options = KMIP_PROBE_OPTIONS_INIT;
    options.connection = &connection;
    options.tls_port = (uint16_t)atoi(arguments[0]);
    options.https_port = (uint16_t)atoi(arguments[1]);
    options.run = "ab12cd34";
    /* Where nothing is: looking there ends the process. */
    char *nowhere = (char *)0x10;
    options.vendor = nowhere;
    options.product = nowhere;
    options.product_version = nowhere;
    options.product_vendor = nowhere;
    options.date = nowhere;
    options.replay = nowhere;
    options.stop = (const kmip_probe_stop *)(void *)nowhere;
    options.progress = never_told;
    options.progress_user = nowhere;
    kmip_probe_result *result = NULL;
    kmip_error *error = NULL;
    CHECK(kmip_probe_cleanup(&options, &result, &error) == KMIP_STATUS_OK);
    CHECK(kmip_probe_result_exit(result) == KMIP_PROBE_EXIT_DONE);
    CHECK(!kmip_probe_result_stopped(result));
    CHECK(kmip_probe_result_object_count(result) == 1);
    kmip_probe_result_free(result);
    return EXIT_SUCCESS;
}

static int no_thread(void)
{
#ifdef __linux__
    kmip_options connection = KMIP_OPTIONS_INIT;
    connection.host = "127.0.0.1";
    kmip_probe_options options = KMIP_PROBE_OPTIONS_INIT;
    options.connection = &connection;
    options.tls_port = 1;
    options.https_port = 1;
    kmip_probe_result *result = NULL;
    kmip_error *error = NULL;
    /* Each thread counts as a process of its user. */
    struct rlimit before;
    CHECK(getrlimit(RLIMIT_NPROC, &before) == 0);
    const struct rlimit none = {0, before.rlim_max};
    CHECK(setrlimit(RLIMIT_NPROC, &none) == 0);
    kmip_status status = kmip_probe_run(&options, &result, &error);
    CHECK(setrlimit(RLIMIT_NPROC, &before) == 0);
    if (status == KMIP_STATUS_OK) {
        /* The superuser has no such limit. */
        kmip_probe_result_free(result);
        printf("no limit\n");
        return EXIT_SUCCESS;
    }
    CHECK(status == KMIP_STATUS_INTERNAL);
    CHECK(kmip_error_nothing_was_sent(error));
    CHECK(strstr(kmip_error_message(error), "no thread") != NULL);
    kmip_error_free(error);
    printf("refused\n");
#endif
    return EXIT_SUCCESS;
}

int main(int count, char **arguments)
{
    CHECK(count > 1);
    if (strcmp(arguments[1], "misuse") == 0) {
        return misuse();
    }
    if (strcmp(arguments[1], "no-thread") == 0) {
        return no_thread();
    }
    CHECK(count > 2);
    if (strcmp(arguments[1], "stop-from-a-thread") == 0) {
        CHECK(count == 4);
        return stop_from_a_thread(arguments + 2);
    }
    if (strcmp(arguments[1], "small-messages") == 0) {
        CHECK(count == 4);
        return small_messages(arguments + 2);
    }
    if (strcmp(arguments[1], "cleanup-of-freed") == 0) {
        CHECK(count == 4);
        return cleanup_of_freed(arguments + 2);
    }
    if (strncmp(arguments[1], "stop-", 5) == 0) {
        CHECK(count == 4);
        return stop_at_a_moment(arguments[1], arguments + 2);
    }
    return scenario(count - 1, arguments + 1);
}
