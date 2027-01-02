/*
 * Verifies what a KMIP server does: tries everything KMIP defines against it
 * with KMIPKit, through its C ABI, check by check, and writes what it found
 * as a report.
 *
 *     kmipkit-verify-c --host kms.example.com \
 *         --ca ca.crt --cert client.crt --key client.key
 *
 * --help lists the options (in options.c); every one can be given in the
 * environment too. One run tries every check in each KMIP version
 * (--versions; those the server offers by default) over each transport
 * (--transports; TTLV over TLS by default).
 *
 * Every check is tried two ways. First the standard way: the library as it
 * is by default, which is what KMIP says and nothing else. If that does not
 * pass, the flexible way: with the options the library has to adapt to a
 * server (enumerations in hexadecimal in JSON and XML, unreadable attributes
 * kept instead of failing, the items of the product --vendor names by name).
 * A check that passes either way passes, and the report says which; only one
 * that fails both ways fails.
 *
 * A check never stops the run: its outcome is recorded (pass, the server
 * refuses, the library fails, the result is wrong) and the next one starts.
 * --suite says what is tried (--list-suites): what KMIP defines, by default.
 * Each suite has its own result. A check that needs an option or an operation
 * that is not there is not run, which is no failure.
 * Every object a check creates has a name starting with `kmipkit-interop-`
 * and is destroyed when the check ends.
 *
 * The report is `<name>-results.md` in --output. With --claims, it compares
 * the outcomes with what the server's documentation says, which a file in
 * verifications/vendors holds as data. With --profile, the flexible way is
 * the settings of that profile.
 *
 * The process ends with 0 when the verification was done, whatever the
 * server supports; with 1 when it could not be done (the server cannot be
 * reached, an option is wrong), left objects on the server, or the constraints
 * or the defaults of the server are not those of before.
 *
 * This is the C counterpart of verifications/runners/rust: the same options, the
 * same checks and the same report, so that the two can be compared.
 */

/* mkdir */
#define _POSIX_C_SOURCE 200809L

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "verify.h"

/* The transports --transports names; TTLV over TLS, which every KMIP server
 * has, when it is not set. Returns NULL, or what is wrong (to free). */
static char *selected_transports(transport *selected, size_t *count)
{
    strings keys;
    *count = 0;
    if (!option_list("transports", &keys)) {
        selected[(*count)++] = TRANSPORT_TTLV_TLS;
        return NULL;
    }
    char *problem = NULL;
    for (size_t i = 0; i < keys.count && problem == NULL; i++) {
        int found = -1;
        for (int t = 0; t < TRANSPORT_COUNT; t++) {
            if (strcmp(transport_key((transport)t), keys.items[i]) == 0) {
                found = t;
            }
        }
        if (found < 0) {
            problem = format_text("--transports %s: it is one of ttlv-tls, ttlv-https, "
                                  "json-https, xml-https",
                                  keys.items[i]);
            break;
        }
        bool already = false;
        for (size_t j = 0; j < *count; j++) {
            already = already || selected[j] == (transport)found;
        }
        if (!already) {
            selected[(*count)++] = (transport)found;
        }
    }
    strings_free(&keys);
    return problem;
}

/* The versions --versions names; `count` 0 if it is not set. Returns NULL,
 * or what is wrong (to free). */
static char *asked_versions(uint32_t *versions, size_t *count)
{
    strings names;
    *count = 0;
    if (!option_list("versions", &names)) {
        return NULL;
    }
    char *problem = NULL;
    for (size_t i = 0; i < names.count; i++) {
        uint32_t version = version_from_label(names.items[i]);
        if (version == 0) {
            problem =
                format_text("--versions %s: KMIPKit speaks 2.0, 2.1 and 3.0", names.items[i]);
            break;
        }
        bool already = false;
        for (size_t j = 0; j < *count; j++) {
            already = already || versions[j] == version;
        }
        if (!already) {
            versions[(*count)++] = version;
        }
    }
    strings_free(&names);
    return problem;
}

static void identity_free(server_identity *server)
{
    free(server->name);
    free(server->version);
    free(server->vendor);
    free(server->versions);
}

/* Asks the server who it is and which versions it has. Returns NULL, or why
 * it could not (to free). */
static char *identify(transport t, uint32_t version, server_identity *server)
{
    server->name = copy_text("");
    server->version = copy_text("");
    server->vendor = copy_text("");
    server->versions = copy_text("");
    void *client = NULL;
    char *why = NULL, *hint = NULL;
    if (!connection_open(t, version, WAY_STANDARD, NULL, &client, &why, &hint)) {
        char *problem = format_text("cannot connect over %s: %s%s%s", transport_label(t),
                                    why != NULL ? why : "no details", hint != NULL ? ". " : "",
                                    hint != NULL ? hint : "");
        free(why);
        free(hint);
        return problem;
    }
    connection_identify(client, server);
    connection_close(client);
    return NULL;
}

/* The name of the report file: letters, digits, dots and hyphens. To free. */
static char *file_name(const server_identity *server)
{
    char *name = option("name") != NULL ? copy_text(option("name"))
                                        : format_text("%s %s", server->name, server->version);
    text slug = {0};
    text_add(&slug, "");
    for (const char *c = name; *c != '\0'; c++) {
        if (isalnum((unsigned char)*c) || *c == '.') {
            char lower = (char)tolower((unsigned char)*c);
            text_add_bytes(&slug, &lower, 1);
        } else if (slug.length > 0 && slug.data[slug.length - 1] != '-') {
            text_add(&slug, "-");
        }
    }
    free(name);
    while (slug.length > 0 && slug.data[slug.length - 1] == '-') {
        slug.data[--slug.length] = '\0';
    }
    if (slug.length == 0) {
        free(slug.data);
        return copy_text("kmip-server");
    }
    return slug.data;
}

/* The options that say what was verified, as a command line: no files and
 * no secrets, so that the report can show it. To free. */
static char *command(void)
{
    static const char *const shown[] = {"host",       "transports", "versions",   "tls-port",
                                        "https-port", "https-path", "connection", "vendor",
                                        "name",       "suite",      "file-size",  "concurrency"};
    text parts = {0};
    text_add(&parts, "");
    for (size_t i = 0; i < sizeof shown / sizeof shown[0]; i++) {
        if (option(shown[i]) != NULL) {
            text_addf(&parts, "%s--%s %s", parts.length > 0 ? " " : "", shown[i],
                      option(shown[i]));
        }
    }
    if (option("server-settings") != NULL) {
        text_addf(&parts, "%s--server-settings", parts.length > 0 ? " " : "");
    }
    static const char *const files[] = {"profile", "claims"};
    for (size_t i = 0; i < sizeof files / sizeof files[0]; i++) {
        const char *path = option(files[i]);
        if (path == NULL) {
            continue;
        }
        /* An absolute path says where the files of whoever ran it are. */
        const char *slash = strrchr(path, '/');
        const char *file =
            path[0] == '/' && slash != NULL && slash[1] != '\0' ? slash + 1 : path;
        text_addf(&parts, "%s--%s %s", parts.length > 0 ? " " : "", files[i], file);
    }
    return parts.data;
}

/* The text of a file, to free; NULL, with `problem` set, if it cannot be
 * read. */
static char *read_text(const char *path, char **problem)
{
    FILE *file = fopen(path, "rb");
    if (file == NULL) {
        *problem = format_text("%s: %s", path, strerror(errno));
        return NULL;
    }
    text content = {0};
    text_add(&content, "");
    char chunk[4096];
    size_t got;
    while ((got = fread(chunk, 1, sizeof chunk, file)) > 0) {
        text_add_bytes(&content, chunk, got);
    }
    fclose(file);
    return content.data;
}

/* Creates a directory and the ones above it. */
static bool create_directories(const char *path)
{
    char *copy = copy_text(path);
    for (char *c = copy + 1; *c != '\0'; c++) {
        if (*c == '/') {
            *c = '\0';
            mkdir(copy, 0777);
            *c = '/';
        }
    }
    bool made = mkdir(copy, 0777) == 0 || errno == EEXIST;
    free(copy);
    return made;
}

/* Prints the result of a suite, after `label`. */
static void print_result(const char *label, const records *all, const suite *of,
                         const config *only, bool doubt)
{
    suite_tally tally = tally_of(all, of, only);
    printf("%s%s: %zu of %zu checks pass, %zu of them only the flexible way; %zu not run%s\n",
           of->key, label, tally.pass, tally.pass + tally.fail, tally.flexible, tally.not_run,
           doubt && tally.fail > 0 ? MAY_BE_THEIRS : "");
}

/* The run. Returns 0 if the verification was done, 1 if it left something
 * undone; `problem` (to free) is set if it could not be done at all. */
static int run_verification(char **problem)
{
    if (option("help") != NULL) {
        char *usage = options_usage();
        fputs(usage, stdout);
        free(usage);
        return 0;
    }
    if (option("list-suites") != NULL) {
        char *listed = options_suites();
        fputs(listed, stdout);
        free(listed);
        return 0;
    }
    if (option("host") == NULL) {
        *problem = copy_text("--host is required (--help lists the options)");
        return 1;
    }
    /* The product --vendor names, among those KMIPKit has tables for. */
    const char *product = NULL;
    if (option("vendor") != NULL) {
        product = kmip_vendor_product(option("vendor"));
        if (product == NULL) {
            text known = {0};
            text_add(&known, "");
            for (size_t i = 0; i < kmip_vendor_product_count(); i++) {
                text_addf(&known, "%s%s", i > 0 ? ", " : "", kmip_vendor_product_at(i));
            }
            *problem = format_text("--vendor %s: KMIPKit has tables for %s", option("vendor"),
                                   known.data);
            free(known.data);
            return 1;
        }
    }
    *problem = options_load_profiles();
    if (*problem != NULL) {
        return 1;
    }
    claims *documented = NULL;
    if (option("claims") != NULL) {
        char *file_text = read_text(option("claims"), problem);
        if (file_text == NULL) {
            return 1;
        }
        char *wrong = NULL;
        documented = claims_parse(file_text, &wrong);
        free(file_text);
        if (documented == NULL) {
            *problem = format_text("%s: %s", option("claims"), wrong);
            free(wrong);
            return 1;
        }
    }
    transport transports[TRANSPORT_COUNT];
    size_t transport_count = 0;
    uint32_t versions[VERSION_COUNT];
    size_t version_count = 0;
    server_identity server = {NULL, NULL, NULL, NULL};
    records all = {NULL, 0};
    strings left_behind = {NULL, 0};
    settings had = {{{FOUND_NONE, NULL, NULL}}}, now = {{{FOUND_NONE, NULL, NULL}}};
    told said = {{NULL, 0}, {NULL, 0}};
    int result = 1;

    *problem = selected_transports(transports, &transport_count);
    if (*problem == NULL) {
        *problem = asked_versions(versions, &version_count);
    }
    if (*problem == NULL) {
        *problem = identify(transports[0], version_count > 0 ? versions[0] : 0, &server);
    }
    if (*problem != NULL) {
        goto done;
    }
    printf("server: %s %s\n", server.name, server.version);
    if (version_count == 0) {
        /* Those of the versions KMIPKit speaks that the server offers. */
        for (size_t i = 0; i < VERSION_COUNT; i++) {
            char *wanted = format_text(", %s,", version_label(ALL_VERSIONS[i]));
            char *offered = format_text(", %s,", server.versions);
            if (strstr(offered, wanted) != NULL) {
                versions[version_count++] = ALL_VERSIONS[i];
            }
            free(wanted);
            free(offered);
        }
        if (version_count == 0) {
            *problem = format_text(
                "the server offers no KMIP version KMIPKit speaks (Discover Versions: %s); "
                "--versions says which to try anyway",
                server.versions);
            goto done;
        }
    }

    /* Every version over every transport, in the order of the report. */
    config configs[VERSION_COUNT * TRANSPORT_COUNT];
    size_t config_count = 0;
    for (size_t v = 0; v < version_count; v++) {
        for (size_t t = 0; t < transport_count; t++) {
            configs[config_count].version = versions[v];
            configs[config_count].transport = transports[t];
            config_count++;
        }
    }

    /* Before anything else is asked, whatever the suites. */
    had = settings_look(configs, config_count);
    said = settings_before(&had);
    for (size_t i = 0; i < said.notes.count; i++) {
        printf("%s\n", said.notes.items[i]);
    }
    for (size_t i = 0; i < said.warnings.count; i++) {
        printf("WARNING: %s\n", said.warnings.items[i]);
    }

    for (size_t c = 0; c < config_count; c++) {
        char *label = config_label(configs[c]);
        printf("--- KMIP %s ---\n", label);
        fflush(stdout);
        session s;
        session_init(&s, configs[c]);
        checks_operations(&s);
        checks_messages(&s);
        checks_connection(&s);
        checks_objects(&s);
        checks_algorithms(&s);
        checks_attributes(&s);
        checks_versions(&s);
        checks_agility(&s);
        checks_policies(&s);
        checks_policy_places(&s);
        checks_envelope(&s);
        checks_data(&s);
        checks_signing(&s);
        checks_transfer(&s);
        checks_client(&s);
        checks_vendor(&s);
        char *of_config = format_text(", %s", label);
        for (size_t i = 0; i < SUITE_COUNT; i++) {
            if (asks_suite(SUITES[i].key)) {
                print_result(of_config, &s.records, &SUITES[i], &configs[c], false);
            }
        }
        free(of_config);
        free(label);
        /* The records and what was left behind go to the run. */
        all.items = reallocate(all.items, (all.count + s.records.count) * sizeof *all.items);
        if (s.records.count > 0) {
            memcpy(all.items + all.count, s.records.items, s.records.count * sizeof *all.items);
        }
        all.count += s.records.count;
        free(s.records.items);
        for (size_t i = 0; i < s.left_behind.count; i++) {
            strings_add(&left_behind, s.left_behind.items[i]);
        }
        strings_free(&s.left_behind);
        session_close(&s);
    }

    now = settings_look(configs, config_count);
    size_t before = said.warnings.count;
    settings_changed(&had, &now, &said.warnings);
    bool kept = said.warnings.count == before, doubt = said.warnings.count > 0;
    printf("--- result of each suite ---\n");
    for (size_t i = 0; i < SUITE_COUNT; i++) {
        if (asks_suite(SUITES[i].key)) {
            print_result("", &all, &SUITES[i], NULL, doubt);
        }
    }
    for (size_t i = before; i < said.warnings.count; i++) {
        printf("WARNING: %s\n", said.warnings.items[i]);
    }

    char *command_line = command();
    run r = {.records = &all,
             .configs = configs,
             .config_count = config_count,
             .server = &server,
             .left_behind = &left_behind,
             .settings = &said,
             .doubt = doubt,
             .claims = documented,
             .vendor = product,
             .profile = options_profile(),
             .command = command_line};
    char *document = report_render(&r);
    free(command_line);
    if (option("only") != NULL) {
        printf("partial run (--only): the report is not written\n");
    } else {
        const char *directory = option("output") != NULL ? option("output") : ".";
        char *name = file_name(&server);
        char *path = format_text("%s/%s-results.md", directory, name);
        free(name);
        FILE *file = create_directories(directory) ? fopen(path, "wb") : NULL;
        if (file == NULL || fputs(document, file) == EOF || fclose(file) != 0) {
            *problem = format_text("%s: %s", path, strerror(errno));
            free(path);
            free(document);
            goto done;
        }
        printf("report written to %s\n", path);
        free(path);
    }
    free(document);

    result = kept ? 0 : 1;
    if (left_behind.count > 0) {
        char *left = strings_join(&left_behind, ", ");
        fprintf(stderr, "objects left on the server: %s\n", left);
        free(left);
        result = 1;
    }
    /* A check that could not even reach the server says nothing about it. */
    size_t unreachable = 0;
    for (size_t i = 0; i < all.count; i++) {
        const outcome *o = &all.items[i].outcome;
        if (o->kind == OUTCOME_TRANSPORT && strcmp(o->step, "connect") == 0) {
            unreachable++;
        }
    }
    if (unreachable > 0) {
        fprintf(stderr, "%zu checks could not connect\n", unreachable);
        result = 1;
    }

done:
    records_free(&all);
    strings_free(&left_behind);
    settings_free(&had);
    settings_free(&now);
    strings_free(&said.warnings);
    strings_free(&said.notes);
    identity_free(&server);
    claims_free(documented);
    return result;
}

int main(int count, char **arguments)
{
    char *problem = options_parse(count, arguments);
    int result = 1;
    if (problem == NULL) {
        result = run_verification(&problem);
    }
    if (problem != NULL) {
        fprintf(stderr, VERIFY_PROGRAM ": %s\n", problem);
        free(problem);
        result = 1;
    }
    return result;
}
