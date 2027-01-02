/*
 * The options of a run: flags on the command line, or the same names in the
 * environment (`--tls-port` is `KMIPKIT_INTEROP_TLS_PORT`). A flag wins.
 */

#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <ctype.h>
#include <inttypes.h>
#include <netdb.h>
#include <netinet/in.h>
#include <openssl/crypto.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>

#include "verify.h"

/* One option: its flag, the placeholder of its value (empty for a switch)
 * and what it is for. */
struct flag {
    const char *name;
    const char *value;
    const char *help;
};

/* Every option, in the order --help lists them. */
static const struct flag FLAGS[] = {
    {"host", "HOST", "The server. The only option that is required."},
    {"suite", "LIST",
     "What is tried, separated by commas: kmip (the default), post-quantum, agility, data, "
     "signing, transfer, client, or a part of one (kmip:algorithms). all is every suite but "
     "load. --list-suites says what each one tries and needs."},
    {"list-suites", "",
     "Print the suites, their parts, what each needs of the server and its options."},
    {"transports", "LIST",
     "How to talk to it, separated by commas: ttlv-tls, ttlv-https, json-https, xml-https. "
     "Every check runs once over each. Default: ttlv-tls."},
    {"versions", "LIST",
     "The KMIP versions to verify, separated by commas: 2.0, 2.1, 3.0. Default: those of "
     "them the server lists in Discover Versions."},
    {"tls-port", "PORT", "The port of KMIP over TLS. Default: 5696."},
    {"https-port", "PORT", "The port of KMIP over HTTPS. Default: 5696."},
    {"https-path", "PATH", "The path of KMIP over HTTPS. Default: /kmip."},
    {"ca", "FILE", "The CA certificates the server is verified with (PEM)."},
    {"cert", "FILE", "The client certificate (PEM), with --key."},
    {"key", "FILE", "The client private key (PEM), with --cert."},
    {"pkcs12", "FILE", "The client certificate and key as a PKCS#12 archive."},
    {"pkcs12-password", "TEXT", "The password of the PKCS#12 archive."},
    {"server-name", "NAME", "The name the server certificate is checked against."},
    {"cipher-list", "LIST", "The TLS 1.2 cipher suites, as OpenSSL names them."},
    {"allow-common-name", "", "Take the server certificate by its Common Name, if it has no other name."},
    {"insecure", "", "Do not verify the server certificate."},
    {"ipv6-host", "ADDRESS",
     "An IPv6 address of the server, for the IPv6 check. Default: one --host has."},
    {"connection", "MODE",
     "The connection: persistent (one kept open, the default) or per-request (one for each "
     "request, for a server that closes it after each answer)."},
    {"timeout", "SECONDS",
     "How long to wait for the server in each read and write. Default: 30."},
    {"username", "TEXT", "A Username and Password credential for every request."},
    {"password", "TEXT", "Its password. Better in the environment than as a flag."},
    {"vendor", "NAME",
     "The product, if KMIPKit knows what it adds to KMIP (cosmian). Its own items are "
     "written by name in the flexible way, and the suite vendor runs too."},
    {"profile", "FILE",
     "A server profile (docs/profiles/format.md), as kmipkit-probe writes it: the flexible "
     "way is then its settings, at the newest version it lists, instead of every option "
     "that adapts to a server."},
    {"claims", "FILE",
     "What the server's documentation says it supports, to compare with what is measured "
     "(see verifications/vendors for the format)."},
    {"name", "NAME",
     "The name of the report file. Default: the server's name and version from Query."},
    {"output", "DIR", "Where the report is written. Default: the current directory."},
    {"only", "TEXT", "Run only the rows whose name contains this. No report is written."},
    {"server-settings", "",
     "Also try what changes the whole server for a moment, for every client: Set Constraints "
     "and Set Defaults. What the server says it had is put back after each check, also if the "
     "check fails; not if the run is stopped (Ctrl-C). Not on a server that others use."},
    {"policy", "PATH",
     "agility: policies of your own, a file or a folder, in place of the program's. Keys are "
     "made by their recipes."},
    {"policy-signers", "FILE",
     "agility: the public keys (PEM) that sign the policies of --policy."},
    {"issuer", "ID",
     "agility: the certificate of the authority in the server that issues certificates. The private "
     "key of that authority has to be Active."},
    {"file-size", "BYTES", "data: the size of the large file. Default: 5242881, up to 1073741824."},
    {"pkcs11-module", "FILE",
     "signing: the PKCS#11 module of KMIPKit, for the TLS servers that need it."},
    {"cloud-key", "FILE",
     "transfer: the public key of a real cloud (PEM or DER), to wrap with. Default: one made "
     "here, with which the result is opened and compared."},
    {"to-host", "HOST",
     "transfer: the second server, which gets copies of keys that this program makes, and "
     "destroys them. KMIP in TTLV over TLS."},
    {"to-port", "PORT", "transfer: its port. Default: 5696."},
    {"to-ca", "FILE", "transfer: the CA certificates it is verified with (PEM)."},
    {"to-cert", "FILE", "transfer: the client certificate for it (PEM), with --to-key."},
    {"to-key", "FILE", "transfer: the client private key for it (PEM), with --to-cert."},
    {"to-profile", "FILE", "transfer: its server profile, as --profile."},
    {"concurrency", "NUMBER", "client: how many threads, or calls at once. Default: 8, up to 256."},
    {"listen", "ADDRESS:PORT",
     "client: where to wait for the requests of the server, an address it can reach. The "
     "certificate shown there is that of --cert."},
    {"verbose", "", "Print the checks that pass too."},
    {"help", "", "Print this."},
};

/* What a run may ask of a machine or of a server: past it, an option is
 * refused before anything is done. */
static const struct {
    const char *name;
    uint64_t most;
} NUMBERS[] = {{"file-size", UINT64_C(1) << 30}, {"concurrency", 256}};

/* An option that says nothing without another. */
static const char *const TOGETHER[][2] = {
    {"policy-signers", "policy"}, {"to-port", "to-host"}, {"to-ca", "to-host"},
    {"to-cert", "to-host"},       {"to-key", "to-host"},  {"to-profile", "to-host"},
    {"to-cert", "to-key"},        {"to-key", "to-cert"},
};

/* The suites that only the program of Rust has. */
static const char *const ONLY_RUST[] = {"oasis", "security", "load", "tools"};

#define FLAG_COUNT (sizeof FLAGS / sizeof FLAGS[0])

/* The value each flag was given on the command line, or NULL. */
static char *given[FLAG_COUNT];
/* The values read from the environment, so that option() can return
 * pointers that stay valid. */
static char *from_environment[FLAG_COUNT];

static void forget_options(void)
{
    for (size_t i = 0; i < FLAG_COUNT; i++) {
        free(given[i]);
        free(from_environment[i]);
        given[i] = NULL;
        from_environment[i] = NULL;
    }
}

static int flag_index(const char *name, size_t length)
{
    for (size_t i = 0; i < FLAG_COUNT; i++) {
        if (strlen(FLAGS[i].name) == length && strncmp(FLAGS[i].name, name, length) == 0) {
            return (int)i;
        }
    }
    return -1;
}

static char *variable(const char *name);
static bool is_port(const char *value);
static bool is_ipv6(const char *value);
static int switch_value(const char *value);
static const char *value_of(int index);
static uint64_t whole_number(const char *value);
static bool is_listen_address(const char *value);
static char *check_suites(void);

char *options_parse(int count, char **arguments)
{
    static bool registered = false;
    if (!registered) {
        atexit(forget_options);
        registered = true;
    }
    for (int i = 1; i < count; i++) {
        const char *argument = arguments[i];
        if (strncmp(argument, "--", 2) != 0) {
            return format_text("%s: options start with --", argument);
        }
        const char *body = argument + 2;
        const char *equals = strchr(body, '=');
        size_t length = equals != NULL ? (size_t)(equals - body) : strlen(body);
        int index = flag_index(body, length);
        if (index < 0) {
            return format_text("--%.*s: no such option", (int)length, body);
        }
        const char *value;
        if (FLAGS[index].value[0] == '\0' && equals != NULL) {
            return format_text("--%s takes no value", FLAGS[index].name);
        }
        if (FLAGS[index].value[0] == '\0') {
            value = "yes";
        } else if (equals != NULL) {
            value = equals + 1;
        } else if (i + 1 < count) {
            value = arguments[++i];
        } else {
            return format_text("--%s needs a value", FLAGS[index].name);
        }
        free(given[index]);
        given[index] = copy_text(value);
    }
    /* Whatever is wrong with an option is said before anything is done. */
    for (size_t i = 0; i < FLAG_COUNT; i++) {
        const char *port = strcmp(FLAGS[i].value, "PORT") == 0 ? value_of((int)i) : NULL;
        if (port != NULL && !is_port(port)) {
            return format_text("--%s %s: a port is a number from 1 to 65535", FLAGS[i].name, port);
        }
        const char *value = FLAGS[i].value[0] == '\0' ? value_of((int)i) : NULL;
        if (value != NULL && switch_value(value) < 0) {
            char *name = variable(FLAGS[i].name);
            char *problem = format_text(
                "%s is \"%s\": a switch is 1, true, yes or on, or 0, false, no or off", name,
                value);
            free(name);
            return problem;
        }
    }
    static const char *const LISTS[] = {"suite", "transports", "versions"};
    for (size_t i = 0; i < sizeof LISTS / sizeof LISTS[0]; i++) {
        strings items;
        bool empty = option_list(LISTS[i], &items) && items.count == 0;
        strings_free(&items);
        if (empty) {
            return format_text("--%s %s: the list is empty", LISTS[i], option(LISTS[i]));
        }
    }
    const char *address = option("ipv6-host");
    if (address != NULL && !is_ipv6(address)) {
        return format_text("--ipv6-host %s: not an IPv6 address", address);
    }
    const char *mode = option("connection");
    if (mode != NULL && strcmp(mode, "persistent") != 0 && strcmp(mode, "per-request") != 0) {
        return format_text("--connection %s: persistent or per-request", mode);
    }
    char *problem = check_suites();
    if (problem != NULL) {
        return problem;
    }
    for (size_t i = 0; i < sizeof NUMBERS / sizeof NUMBERS[0]; i++) {
        const char *value = option(NUMBERS[i].name);
        uint64_t number = value != NULL ? whole_number(value) : 1;
        if (number == 0 || number > NUMBERS[i].most) {
            return format_text("--%s %s: a number from 1 to %" PRIu64, NUMBERS[i].name, value,
                               NUMBERS[i].most);
        }
    }
    const char *listen = option("listen");
    if (listen != NULL && !is_listen_address(listen)) {
        return format_text("--listen %s: an IP address and a port", listen);
    }
    for (size_t i = 0; i < sizeof TOGETHER / sizeof TOGETHER[0]; i++) {
        if (option(TOGETHER[i][0]) != NULL && option(TOGETHER[i][1]) == NULL) {
            return format_text("--%s needs --%s", TOGETHER[i][0], TOGETHER[i][1]);
        }
    }
    return NULL;
}

/* The number a text of digits is; 0 if it is not one, or is past 19 digits. */
static uint64_t whole_number(const char *value)
{
    size_t digits = strspn(value, "0123456789");
    return digits > 0 && digits < 20 && value[digits] == '\0' ? strtoull(value, NULL, 10) : 0;
}

/* "127.0.0.1:5696" or "[::1]:5696". */
static bool is_listen_address(const char *value)
{
    const char *colon = strrchr(value, ':');
    if (colon == NULL || !is_port(colon + 1)) {
        return false;
    }
    bool six = value[0] == '[' && colon > value && colon[-1] == ']';
    char *bare = six ? format_text("%.*s", (int)(colon - value) - 2, value + 1)
                     : format_text("%.*s", (int)(colon - value), value);
    struct in6_addr address;
    bool is = inet_pton(six ? AF_INET6 : AF_INET, bare, &address) == 1;
    free(bare);
    return is;
}

/* ---- The suites ------------------------------------------------------------ */

static const suite *suite_called(const char *key, size_t length)
{
    for (size_t i = 0; i < SUITE_COUNT; i++) {
        if (strlen(SUITES[i].key) == length && strncmp(SUITES[i].key, key, length) == 0) {
            return &SUITES[i];
        }
    }
    return NULL;
}

/* What is wrong with one name of --suite (to free), or NULL. */
static char *check_suite(const char *name)
{
    if (strcmp(name, "all") == 0) {
        return NULL;
    }
    size_t length = strcspn(name, ":");
    for (size_t i = 0; i < sizeof ONLY_RUST / sizeof ONLY_RUST[0]; i++) {
        if (strlen(ONLY_RUST[i]) == length && strncmp(ONLY_RUST[i], name, length) == 0) {
            return format_text("--suite %s: only the program of Rust has it (verifications/runners/rust)",
                               name);
        }
    }
    const suite *asked = suite_called(name, length);
    text known = {0};
    if (asked == NULL) {
        for (size_t i = 0; i < SUITE_COUNT; i++) {
            text_addf(&known, "%s%s", i > 0 ? ", " : "", SUITES[i].key);
        }
        char *problem = format_text("--suite %s: it is one of %s, or all", name, known.data);
        free(known.data);
        return problem;
    }
    bool of_products = strcmp(asked->key, "vendor") == 0;
    if (of_products && option("vendor") == NULL) {
        for (const suite_part *part = asked->parts; part->key != NULL; part++) {
            if (strcmp(part->key, "cases") != 0) {
                text_addf(&known, "%s%s", part != asked->parts ? ", " : "", part->key);
            }
        }
        char *problem = format_text("--suite %s needs --vendor NAME: %s", name, known.data);
        free(known.data);
        return problem;
    }
    if (name[length] == '\0') {
        return NULL;
    }
    for (const suite_part *part = asked->parts; part->key != NULL; part++) {
        if (strcmp(part->key, name + length + 1) == 0) {
            free(known.data);
            bool another = of_products && strcmp(part->key, "cases") != 0 && !vendor_is(part->key);
            return another ? format_text("--suite %s needs --vendor %s", name, part->key) : NULL;
        }
        text_addf(&known, "%s%s", part != asked->parts ? ", " : "", part->key);
    }
    char *problem =
        format_text("--suite %s: the parts of %s are %s", name, asked->key, known.data);
    free(known.data);
    return problem;
}

/* Whether the run is asked for a part of a suite, of `length` characters; or
 * for something of the suite, if `part` is NULL. */
static bool asks_part(const char *suite_key, const char *part, size_t length)
{
    strings names;
    if (!option_list("suite", &names)) {
        return strcmp(suite_key, "kmip") == 0 ||
               (strcmp(suite_key, "vendor") == 0 && option("vendor") != NULL);
    }
    bool asked = false;
    for (size_t i = 0; i < names.count && !asked; i++) {
        const char *name = names.items[i];
        size_t key = strcspn(name, ":");
        if (strcmp(name, "all") == 0) {
            asked = strcmp(suite_key, "vendor") != 0 || option("vendor") != NULL;
        } else if (strlen(suite_key) == key && strncmp(suite_key, name, key) == 0) {
            asked = name[key] == '\0' || part == NULL ||
                    (strlen(name + key + 1) == length &&
                     strncmp(name + key + 1, part, length) == 0);
        }
    }
    strings_free(&names);
    return asked;
}

bool asks_suite(const char *suite_key)
{
    return asks_part(suite_key, NULL, 0);
}

bool vendor_is(const char *product)
{
    const char *named = option("vendor") != NULL ? kmip_vendor_product(option("vendor")) : NULL;
    return named != NULL && strncasecmp(named, product, strlen(product)) == 0;
}

bool asks_in(const char *suite_key, const table *t, const char *row)
{
    /* Of the products, only the one the server is. */
    if (strcmp(t->suite, "vendor") == 0 && strcmp(t->part, "cases") != 0 && !vendor_is(t->part)) {
        return false;
    }
    place found[MAX_PLACES];
    size_t count = places(t, row, found);
    for (size_t i = 0; i < count; i++) {
        if (strcmp(found[i].suite, suite_key) == 0 &&
            asks_part(suite_key, found[i].part, found[i].length)) {
            return true;
        }
    }
    return false;
}

bool asks(area a, const char *row)
{
    const char *only = option("only");
    if (only != NULL && strstr(row, only) == NULL) {
        return false;
    }
    for (size_t i = 0; i < SUITE_COUNT; i++) {
        if (asks_in(SUITES[i].key, table_of(a), row)) {
            return true;
        }
    }
    return false;
}

/* What is wrong with --suite, or with an option of a suite that was not asked
 * for (to free); NULL if nothing. */
static char *check_suites(void)
{
    strings names;
    char *problem = NULL;
    option_list("suite", &names);
    for (size_t i = 0; i < names.count && problem == NULL; i++) {
        problem = check_suite(names.items[i]);
    }
    strings_free(&names);
    for (size_t i = 0; i < SUITE_COUNT && problem == NULL; i++) {
        for (const char *const *own = SUITES[i].options; *own != NULL && problem == NULL; own++) {
            /* No two suites of this program share an option. */
            if (option(*own) != NULL && !asks_suite(SUITES[i].key)) {
                problem = format_text("--%s is only for --suite %s", *own, SUITES[i].key);
            }
        }
    }
    return problem;
}

uint64_t option_number(const char *name, uint64_t fallback)
{
    const char *value = option(name);
    return value != NULL ? whole_number(value) : fallback;
}

char *options_suites(void)
{
    text out = {0};
    text_add(&out, "The suites of --suite LIST, separated by commas. SUITE:PART runs one part.\n"
                   "The default is kmip, and vendor too with --vendor. all is every suite but load, "
                   "and has\nvendor only with --vendor.\n");
    for (size_t i = 0; i < SUITE_COUNT; i++) {
        const suite *one = &SUITES[i];
        text_addf(&out, "\n%s\n  %s\n  Needs of the server: %s.\n", one->key, one->tries,
                  one->needs);
        for (const char *const *own = one->options; *own != NULL; own++) {
            text_addf(&out, "%s --%s", own == one->options ? "  Options of its own:" : "", *own);
        }
        text_add(&out, one->options[0] != NULL ? "\n" : "");
        for (const suite_part *part = one->parts; part->key != NULL; part++) {
            text_addf(&out, "    %s: %s\n", part->key, part->tries);
        }
    }
    return out.data;
}

/* The variable of the environment of an option, to free. */
static char *variable(const char *name)
{
    text variable = {0};
    text_add(&variable, "KMIPKIT_INTEROP_");
    for (const char *c = name; *c != '\0'; c++) {
        char upper = *c == '-' ? '_' : (char)toupper((unsigned char)*c);
        text_add_bytes(&variable, &upper, 1);
    }
    return variable.data;
}

static bool is_port(const char *value)
{
    size_t digits = strspn(value, "0123456789");
    unsigned long port = strtoul(value, NULL, 10);
    return digits != 0 && value[digits] == '\0' && port >= 1 && port <= 65535;
}

/* Whether it is an IPv6 address, and not IPv4 written as one. */
static bool is_ipv6(const char *value)
{
    /* Without the zone of a link-local address, which is the system's. */
    char *bare = format_text("%.*s", (int)strcspn(value, "%"), value);
    struct in6_addr address;
    bool is = inet_pton(AF_INET6, bare, &address) == 1 && !IN6_IS_ADDR_V4MAPPED(&address);
    free(bare);
    return is;
}

/* What the value of a switch says: 1 yes, 0 no, -1 nothing. */
static int switch_value(const char *value)
{
    static const char *const SAID[] = {"0", "1", "false", "true", "no", "yes", "off", "on"};
    while (isspace((unsigned char)*value)) {
        value++;
    }
    size_t length = strlen(value);
    while (length > 0 && isspace((unsigned char)value[length - 1])) {
        length--;
    }
    for (size_t i = 0; i < sizeof SAID / sizeof SAID[0]; i++) {
        size_t same = 0;
        while (same < length && tolower((unsigned char)value[same]) == SAID[i][same]) {
            same++;
        }
        if (same == length && SAID[i][same] == '\0') {
            return (int)(i % 2);
        }
    }
    return -1;
}

/* What an option was given, on the command line or in the environment; NULL
 * if nothing. */
static const char *value_of(int index)
{
    const char *value = given[index];
    if (value == NULL) {
        char *name = variable(FLAGS[index].name);
        const char *found = getenv(name);
        free(name);
        if (found != NULL) {
            /* Copied: what getenv returns may not outlive the next call. */
            free(from_environment[index]);
            from_environment[index] = copy_text(found);
            value = from_environment[index];
        }
    }
    return value != NULL && value[0] != '\0' ? value : NULL;
}

const char *option(const char *name)
{
    int index = flag_index(name, strlen(name));
    const char *value = index < 0 ? NULL : value_of(index);
    if (value != NULL && FLAGS[index].value[0] == '\0' && switch_value(value) != 1) {
        return NULL;
    }
    return value;
}

bool option_list(const char *name, strings *items)
{
    const char *value = option(name);
    items->items = NULL;
    items->count = 0;
    if (value == NULL) {
        return false;
    }
    const char *start = value;
    for (;;) {
        const char *end = strchr(start, ',');
        size_t length = end != NULL ? (size_t)(end - start) : strlen(start);
        while (length > 0 && isspace((unsigned char)start[0])) {
            start++;
            length--;
        }
        while (length > 0 && isspace((unsigned char)start[length - 1])) {
            length--;
        }
        if (length > 0) {
            char *item = allocate(length + 1);
            memcpy(item, start, length);
            strings_add(items, item);
            free(item);
        }
        if (end == NULL) {
            break;
        }
        start = end + 1;
    }
    return true;
}

/* Whether the version `a` of a product ("8.50.0") is later than `b`. */
static bool is_later(const char *a, const char *b)
{
    for (;;) {
        char *rest_a = NULL, *rest_b = NULL;
        unsigned long part_a = strtoul(a, &rest_a, 10), part_b = strtoul(b, &rest_b, 10);
        if (part_a != part_b) {
            return part_a > part_b;
        }
        if (*rest_a != '.' || *rest_b != '.') {
            return false;
        }
        a = rest_a + 1;
        b = rest_b + 1;
    }
}

/* What --profile and --to-profile gave. The library owns them. */
static const kmip_profile *loaded_profile = NULL, *loaded_to_profile = NULL;

static char *load_profile(const char *name, const kmip_profile **loaded)
{
    const char *path = option(name);
    if (path == NULL) {
        return NULL;
    }
    kmip_error *error = NULL;
    if (kmip_profile_load_file(path, NULL, NULL, &error) != KMIP_STATUS_OK) {
        char *problem = format_text("--%s %s: %s", name, path, kmip_error_message(error));
        kmip_error_free(error);
        return problem;
    }
    /* The C ABI gives the profile of a file at a version, and does not list
     * the versions of the file: each version the library knows is asked of
     * it, those of the file among them now. */
    for (size_t i = 0; i < kmip_profile_count(); i++) {
        const char *version = kmip_profile_version(kmip_profile_at(i));
        const kmip_profile *found = NULL;
        if (kmip_profile_load_file(path, version, &found, NULL) == KMIP_STATUS_OK &&
            (*loaded == NULL ||
             is_later(kmip_profile_version(found), kmip_profile_version(*loaded)))) {
            *loaded = found;
        }
    }
    return *loaded != NULL ? NULL : format_text("--%s %s: it lists no version", name, path);
}

char *options_load_profiles(void)
{
    char *problem = load_profile("profile", &loaded_profile);
    return problem != NULL ? problem : load_profile("to-profile", &loaded_to_profile);
}

const kmip_profile *options_profile(void)
{
    return loaded_profile;
}

const kmip_profile *options_to_profile(void)
{
    return loaded_to_profile;
}

char *options_usage(void)
{
    text usage = {0};
    text_add(&usage,
             VERIFY_PROGRAM ": tries everything KMIP defines against a server and writes what it "
             "found as a report.\n\n"
             "Usage: " VERIFY_PROGRAM " --host HOST [options]\n\n"
             "Every option can also be given in the environment: --tls-port is "
             "KMIPKIT_INTEROP_TLS_PORT. A switch is then 1, true, yes or on, or 0, false, no "
             "or off.\n\n");
    for (size_t i = 0; i < FLAG_COUNT; i++) {
        if (FLAGS[i].value[0] == '\0') {
            text_addf(&usage, "  --%s\n      %s\n", FLAGS[i].name, FLAGS[i].help);
        } else {
            text_addf(&usage, "  --%s %s\n      %s\n", FLAGS[i].name, FLAGS[i].value,
                      FLAGS[i].help);
        }
    }
    return usage.data;
}

/* The first IPv6 address the name `host` has, in `buffer`; false if there is
 * none. */
static bool resolve_ipv6(const char *host, char *buffer, size_t size)
{
    struct addrinfo hints;
    memset(&hints, 0, sizeof hints);
    /* Every address of the name, as when connecting, and the first of IPv6:
     * asking for IPv6 only would make some up (::1 for localhost). */
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo *found = NULL;
    if (getaddrinfo(host, NULL, &hints, &found) != 0) {
        return false;
    }
    bool ok = false;
    for (const struct addrinfo *one = found; one != NULL && !ok; one = one->ai_next) {
        if (one->ai_family == AF_INET6) {
            const struct sockaddr_in6 *six = (const struct sockaddr_in6 *)(const void *)one->ai_addr;
            ok = inet_ntop(AF_INET6, &six->sin6_addr, buffer, (socklen_t)size) != NULL;
        }
    }
    freeaddrinfo(found);
    return ok;
}

const char *ipv6_address(void)
{
    const char *given = option("ipv6-host");
    if (given != NULL) {
        return given;
    }
    static char address[INET6_ADDRSTRLEN];
    const char *host = option("host");
    struct in6_addr six;
    struct in_addr four;
    if (host != NULL && inet_pton(AF_INET6, host, &six) == 1) {
        return host;
    }
    if (host != NULL && inet_pton(AF_INET, host, &four) != 1 &&
        resolve_ipv6(host, address, sizeof address)) {
        return address;
    }
    return NULL;
}

bool hybrid_group_available(void)
{
    return OpenSSL_version_num() >= 0x30500000UL;
}
