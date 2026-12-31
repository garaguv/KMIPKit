/*
 * The objects of a server moved to another, through the C ABI (kmip_transfer),
 * between two fake servers of tests/c.rs (fake/moving.rs). The environment is
 * that of abi.c, whose server is the source; KMIP_TEST_TARGET_PORT is the
 * target, KMIP_TEST_JOURNAL a file that does not exist and KMIP_TEST_WAY
 * `import` or `register`.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "kmipkit.h"

static _Atomic int failures = 0;

#define CHECK(condition)                                                      \
    do {                                                                      \
        if (!(condition)) {                                                   \
            fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__,  \
                    #condition);                                              \
            failures++;                                                       \
        }                                                                     \
    } while (0)

#define OK(call)                                                              \
    do {                                                                      \
        kmip_error *error = NULL;                                             \
        kmip_status status = (call);                                          \
        if (status != KMIP_STATUS_OK) {                                       \
            fprintf(stderr, "%s:%d: %s -> %s: %s\n", __FILE__, __LINE__,      \
                    #call, kmip_status_name(status),                          \
                    error ? kmip_error_message(error) : "(no details)");      \
            failures++;                                                       \
        }                                                                     \
        kmip_error_free(error);                                               \
    } while (0)

static const char *env(const char *name)
{
    const char *value = getenv(name);
    if (value == NULL) {
        fprintf(stderr, "%s is not set: run this through `cargo test -p kmipkit-ffi`\n", name);
        exit(2);
    }
    return value;
}

static kmip_client *connected(const char *port)
{
    kmip_options options = KMIP_OPTIONS_INIT;
    options.host = "localhost";
    options.port = (uint16_t)atoi(env(port));
    options.ca_file = env("KMIP_TEST_CA");
    options.certificate_file = env("KMIP_TEST_CERT");
    options.key_file = env("KMIP_TEST_KEY");
    options.timeout_ms = 10000;
    kmip_client *client = NULL;
    OK(kmip_connect(&options, &client, &error));
    if (client == NULL) {
        exit(1);
    }
    return client;
}

static const kmip_transferred_object *find(const kmip_transfer_report *report, const char *id)
{
    for (size_t index = 0; index < kmip_transfer_report_object_count(report); index++) {
        const kmip_transferred_object *object = kmip_transfer_report_object(report, index);
        CHECK(object->size == sizeof *object);
        if (strcmp(object->source_id, id) == 0) {
            return object;
        }
    }
    fprintf(stderr, "%s is not in the report\n", id);
    exit(1);
}

int main(void)
{
    kmip_client *source = connected("KMIP_TEST_PORT");
    kmip_client *target = connected("KMIP_TEST_TARGET_PORT");
    const char *journal = env("KMIP_TEST_JOURNAL");
    const bool import = strcmp(env("KMIP_TEST_WAY"), "import") == 0;
    const uint32_t way = import ? KMIP_TRANSFER_WAY_IMPORT : KMIP_TRANSFER_WAY_REGISTER;

    /* What is wrong in the call: nothing is done, nor given. */
    kmip_transfer_options options = KMIP_TRANSFER_OPTIONS_INIT;
    kmip_transfer_options half = KMIP_TRANSFER_OPTIONS_INIT;
    half.everything = true;
    half.wrapping_key_in_source = "kek-source";
    kmip_transfer_options none = KMIP_TRANSFER_OPTIONS_INIT;
    none.only.count = 1;
    kmip_transfer_options unset = {0};
    kmip_transfer_options other = KMIP_TRANSFER_OPTIONS_INIT;
    other.everything = true;
    other.wrapping_key_in_source = "aes";
    other.wrapping_key_in_target = "kek-target";
    kmip_transfer_options all = KMIP_TRANSFER_OPTIONS_INIT;
    all.everything = true;
    kmip_transfer_report *report = NULL;
    const struct {
        kmip_client *source, *target;
        const char *name, *journal;
        const kmip_transfer_options *options;
        kmip_transfer_report **report;
        kmip_status status;
        const char *says;
    } wrong[] = {
        {source, source, "old", journal, &all, &report, KMIP_STATUS_INVALID_ARGUMENT, "same"},
        {NULL, target, "old", journal, &all, &report, KMIP_STATUS_INVALID_ARGUMENT, "source"},
        {source, NULL, "old", journal, &all, &report, KMIP_STATUS_INVALID_ARGUMENT, "target"},
        {source, target, NULL, journal, &all, &report, KMIP_STATUS_INVALID_ARGUMENT, "source_name"},
        {source, target, "old", NULL, &all, &report, KMIP_STATUS_INVALID_ARGUMENT, "journal"},
        {source, target, "old", journal, &all, NULL, KMIP_STATUS_INVALID_ARGUMENT, ""},
        {source, target, "old", journal, &half, &report, KMIP_STATUS_INVALID_ARGUMENT, "together"},
        {source, target, "old", journal, &none, &report, KMIP_STATUS_INVALID_ARGUMENT, "only"},
        {source, target, "old", journal, &unset, &report, KMIP_STATUS_INVALID_ARGUMENT, "options"},
        {source, target, "old", journal, NULL, &report, KMIP_STATUS_INVALID_ARGUMENT, "everything"},
        {source, target, "a b", journal, &all, &report, KMIP_STATUS_CONFIGURATION, "name"},
        {source, target, "old", journal, &other, &report, KMIP_STATUS_CONFIGURATION, "aes"},
    };
    for (size_t index = 0; index < sizeof wrong / sizeof wrong[0]; index++) {
        kmip_error *error = NULL;
        const kmip_status status =
            kmip_transfer(wrong[index].source, wrong[index].target, wrong[index].name,
                          wrong[index].journal, wrong[index].options, wrong[index].report, &error);
        if (status != wrong[index].status ||
            strstr(kmip_error_message(error), wrong[index].says) == NULL) {
            fprintf(stderr, "case %zu: %s: %s\n", index, kmip_status_name(status),
                    kmip_error_message(error));
            failures++;
        }
        CHECK(report == NULL);
        kmip_error_free(error);
    }

    /* A list of none moves none, and is not every object. */
    const char *const ids[] = {"aes", "hsm-only"};
    options.only.items = ids;
    options.only.count = 0;
    OK(kmip_transfer(source, target, "old", journal, &options, &report, &error));
    CHECK(kmip_transfer_report_object_count(report) == 0);
    CHECK(kmip_transfer_report_complete(report));
    kmip_transfer_report_free(report);

    /* The rehearsal of two. */
    options.only.count = 2;
    options.wrapping_key_in_source = "kek-source";
    options.wrapping_key_in_target = "kek-target";
    options.dry_run = true;
    OK(kmip_transfer(source, target, "old", journal, &options, &report, &error));
    CHECK(kmip_transfer_report_dry_run(report) && !kmip_transfer_report_complete(report));
    CHECK(kmip_transfer_report_object_count(report) == 2);
    CHECK(kmip_transfer_report_object(report, 2) == NULL);
    const kmip_transferred_object *object = find(report, "aes");
    CHECK(object->outcome == KMIP_TRANSFER_OUTCOME_WOULD_MOVE && object->target_id == NULL);
    CHECK(object->way == way);
    object = find(report, "hsm-only");
    CHECK(object->outcome == KMIP_TRANSFER_OUTCOME_NOT_MOVED && object->reason != NULL);
    kmip_transfer_report_free(report);

    /* The run, and its report. */
    options.dry_run = false;
    /* Registered, the target keeps it wrapped, and this one cannot use it so. */
    options.check_use = import;
    OK(kmip_transfer(source, target, "old", journal, &options, &report, &error));
    object = find(report, "aes");
    CHECK(object->outcome == KMIP_TRANSFER_OUTCOME_MOVED && object->reason == NULL);
    CHECK(object->way == way && object->material == KMIP_TRANSFER_MATERIAL_WRAPPED);
    CHECK(strcmp(object->object_type, "Symmetric Key") == 0);
    CHECK((strcmp(object->target_id, "aes") == 0) == import);
    CHECK(object->compared.count > 3 && object->lost.count >= (import ? 0 : 1));
    CHECK(strcmp(kmip_transfer_report_source(report), "old") == 0);
    CHECK(kmip_transfer_report_stopped(report) == NULL);
    CHECK(kmip_transfer_report_note(report, kmip_transfer_report_note_count(report)) == NULL);
    char row[256];
    snprintf(row, sizeof row, "aes,%s,Symmetric Key,", object->target_id);
    CHECK(strstr(kmip_transfer_report_csv(report), row) != NULL);
    CHECK(strstr(kmip_transfer_report_text(report), "1 moved, 1 not moved") != NULL);
    CHECK(strstr(kmip_transfer_report_json(report), "\"outcome\": \"moved\"") != NULL);
    kmip_transfer_report_free(report);

    /* Again: it is there already. */
    options.only.count = 1;
    OK(kmip_transfer(source, target, "old", journal, &options, &report, &error));
    object = find(report, "aes");
    CHECK(object->outcome == KMIP_TRANSFER_OUTCOME_ALREADY_THERE);
    CHECK(kmip_transfer_report_complete(report));
    kmip_transfer_report_free(report);

    CHECK(!kmip_transfer_report_complete(NULL) && kmip_transfer_report_object_count(NULL) == 0);
    CHECK(kmip_transfer_report_json(NULL) == NULL);
    kmip_transfer_report_free(NULL);
    kmip_client_free(source);
    kmip_client_free(target);
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
