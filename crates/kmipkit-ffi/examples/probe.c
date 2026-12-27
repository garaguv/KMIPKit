/*
 * Measure what a server needs beyond the standard, from a program's own
 * code: what the probe found for each setting, the profile it wrote and
 * what became of the objects it made. kmipkit_probe.c is the same as a
 * command.
 *
 *   KMIP_HTTPS_PORT=9998 ./probe
 *
 * The server is the one KMIP_HOST, KMIP_PORT... name, and the same over
 * HTTPS at KMIP_HTTPS_PORT (5696 if not set). KMIP_PROBE_VENDOR names the
 * vendor tables of the product (cosmian), KMIP_PROBE_READ_ONLY makes it
 * send nothing that creates an object. KMIP_PROBE_PRODUCT,
 * KMIP_PROBE_PRODUCT_VERSION and KMIP_PROBE_PRODUCT_VENDOR say what a server
 * does not say of itself: without them such a run fails. It writes profile.yaml and report.md
 * here, and while it runs the ledger kmipkit-probe.ledger, which it removes
 * when nothing is left; if the program is killed, kmip_probe_cleanup reads
 * it.
 */

#include "common.h"

#include <signal.h>

static kmip_probe_stop *stop;

/* Ctrl-C ends the measuring, not the program: the probe then destroys what
 * it made, and says so. A second one does not cut that. */
static void told_to_stop(int number)
{
    signal(number, told_to_stop); /* some systems forget it */
    kmip_probe_stop_now(stop);
}

/* Null is a text the probe could not write: no file. */
static void write_file(const char *name, const char *text)
{
    FILE *file = text != NULL ? fopen(name, "w") : NULL;
    if (file != NULL) {
        fputs(text, file);
        fclose(file);
        printf("wrote %s\n", name);
    }
}

int main(void)
{
    /* Where the server is and who the client is, as for kmip_connect. The
     * ports are the probe's own: it uses both. */
    kmip_options connection = common_standard_options();
    kmip_probe_options options = KMIP_PROBE_OPTIONS_INIT;
    options.connection = &connection;
    options.tls_port = connection.port;
    connection.port = 0;
    connection.trace = NULL;
    const char *port = common_variable("KMIP_HTTPS_PORT");
    if (port != NULL) {
        options.https_port = (uint16_t)strtoul(port, NULL, 10);
    }
    options.vendor = common_variable("KMIP_PROBE_VENDOR");
    options.product = common_variable("KMIP_PROBE_PRODUCT");
    options.product_version = common_variable("KMIP_PROBE_PRODUCT_VERSION");
    options.product_vendor = common_variable("KMIP_PROBE_PRODUCT_VENDOR");
    options.read_only = common_variable("KMIP_PROBE_READ_ONLY") != NULL;
    options.ledger = "kmipkit-probe.ledger";
    stop = kmip_probe_stop_new();
    options.stop = stop;
    signal(SIGINT, told_to_stop);

    kmip_probe_result *result = NULL;
    kmip_error *error = NULL;
    kmip_status status = kmip_probe_run(&options, &result, &error);
    if (status != KMIP_STATUS_OK) {
        return common_report(status, error);
    }
    const char *server = kmip_probe_result_server_name(result);
    const char *version = kmip_probe_result_server_version(result);
    printf("%s %s\n", server != NULL ? server : "a server without a name",
           version != NULL ? version : "");
    for (size_t i = 0; i < kmip_probe_result_finding_count(result); i++) {
        const kmip_probe_finding *found = kmip_probe_result_finding_at(result, i);
        if (found->outcome == KMIP_PROBE_OUTCOME_NEEDS) {
            printf("  %s: %s\n", found->setting, found->value);
        }
    }
    for (size_t i = 0; i < kmip_probe_result_observation_count(result); i++) {
        const kmip_probe_observation *seen = kmip_probe_result_observation_at(result, i);
        if (seen->verdict == KMIP_PROBE_VERDICT_DEVIATES) {
            printf("  departs from KMIP: %s (KMIP %s): %s\n", seen->subject,
                   kmip_version_name(seen->version), seen->text);
        }
    }
    for (size_t i = 0; i < kmip_probe_result_object_count(result); i++) {
        const kmip_probe_object *object = kmip_probe_result_object_at(result, i);
        printf("  made %s and destroyed it%s\n", object->name,
               object->remains == KMIP_PROBE_REMAINS_LEFT ? ": IT MAY STILL BE USABLE" : "");
    }
    for (size_t i = 0; i < kmip_probe_result_problem_count(result); i++) {
        fprintf(stderr, "problem: %s\n", kmip_probe_result_problem_at(result, i));
    }
    /* The profile and the report are texts: the library writes neither. A
     * program can load the first with kmip_profile_load_text. */
    write_file("profile.yaml", kmip_probe_result_profile(result));
    write_file("report.md", kmip_probe_result_report(result));
    uint32_t exit_code = kmip_probe_result_exit(result);
    /* A run that only reads writes no ledger: one that is there is of an
     * earlier run, and says what that one left on the server. */
    if (exit_code != KMIP_PROBE_EXIT_FAILED && !options.read_only) {
        remove(options.ledger);
    }
    kmip_probe_result_free(result);
    return (int)exit_code;
}
