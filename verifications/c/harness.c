/*
 * The machinery of the suite: running one check without letting it stop the
 * run, recording what happened, and cleaning up. What it asks the server goes
 * through connection.c.
 */

/* getpid */
#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "verify.h"

/* ---- Transports ---------------------------------------------------------- */

const char *transport_label(transport t)
{
    switch (t) {
    case TRANSPORT_TTLV_TLS:
        return "TTLV/TLS";
    case TRANSPORT_TTLV_HTTPS:
        return "TTLV/HTTPS";
    case TRANSPORT_JSON_HTTPS:
        return "JSON/HTTPS";
    default:
        return "XML/HTTPS";
    }
}

const char *transport_key(transport t)
{
    switch (t) {
    case TRANSPORT_TTLV_TLS:
        return "ttlv-tls";
    case TRANSPORT_TTLV_HTTPS:
        return "ttlv-https";
    case TRANSPORT_JSON_HTTPS:
        return "json-https";
    default:
        return "xml-https";
    }
}

/* The number an option holds, or `fallback` if it is not set. A value that
 * is not a number from 0 to `maximum` ends the program: the run cannot say
 * anything true about a server it did not reach as asked. */
static long number_option(const char *name, long fallback, long maximum, const char *what)
{
    const char *value = option(name);
    if (value == NULL) {
        return fallback;
    }
    char *end = NULL;
    long number = strtol(value, &end, 10);
    if (end == value || *end != '\0' || number < 0 || number > maximum) {
        fprintf(stderr, VERIFY_PROGRAM ": --%s %s: %s\n", name, value, what);
        exit(1);
    }
    return number;
}

/* What --connection says: a connection kept open unless told otherwise. */
uint32_t connection_option(void)
{
    const char *value = option("connection");
    if (value == NULL || strcmp(value, "persistent") == 0) {
        return KMIP_CONNECTION_PERSISTENT;
    }
    if (strcmp(value, "per-request") == 0) {
        return KMIP_CONNECTION_PER_REQUEST;
    }
    fprintf(stderr, VERIFY_PROGRAM ": --connection %s: persistent or per-request\n", value);
    exit(1);
}

uint16_t port_option(const char *name, uint16_t fallback)
{
    return (uint16_t)number_option(name, fallback, 65535, "a port is a number");
}

int64_t timeout_option(void)
{
    return option("timeout") == NULL
               ? 0
               : 1000 * (int64_t)number_option("timeout", 30, 86400, "a number of seconds");
}

const char *https_path(void)
{
    const char *path = option("https-path");
    return path != NULL ? path : "/kmip";
}

uint16_t transport_port(transport t)
{
    return t == TRANSPORT_TTLV_TLS ? port_option("tls-port", 5696)
                                   : port_option("https-port", 5696);
}

char *transport_address(transport t)
{
    if (t == TRANSPORT_TTLV_TLS) {
        return format_text("port %u", (unsigned)transport_port(t));
    }
    return format_text("port %u, path `%s`", (unsigned)transport_port(t), https_path());
}

uint8_t *read_file(const char *path, size_t *length)
{
    FILE *file = fopen(path, "rb");
    if (file == NULL) {
        return NULL;
    }
    uint8_t *data = NULL;
    size_t size = 0;
    for (;;) {
        data = reallocate(data, size + 4096);
        size_t got = fread(data + size, 1, 4096, file);
        size += got;
        if (got < 4096) {
            break;
        }
    }
    fclose(file);
    *length = size;
    return data;
}

char *config_label(config c)
{
    return format_text("%s %s", version_label(c.version), transport_label(c.transport));
}

bool config_equal(config a, config b)
{
    return a.version == b.version && a.transport == b.transport;
}

/* ---- Outcomes ------------------------------------------------------------- */

bool outcome_is_pass(const outcome *o)
{
    return o->kind == OUTCOME_PASS || o->kind == OUTCOME_FLEXIBLE;
}

bool outcome_is_standard_pass(const outcome *o)
{
    return o->kind == OUTCOME_PASS;
}

bool outcome_counts(const outcome *o)
{
    return o->kind != OUTCOME_NOT_RUN && o->kind != OUTCOME_NOT_IN_VERSION;
}

const char *outcome_kind_name(outcome_kind kind)
{
    switch (kind) {
    case OUTCOME_PASS:
        return "pass";
    case OUTCOME_REFUSED:
        return "server refuses";
    case OUTCOME_LIBRARY:
        return "library error";
    case OUTCOME_WRONG:
        return "wrong result";
    case OUTCOME_NOT_IN_VERSION:
        return "not in this version";
    case OUTCOME_TRANSPORT:
        return "transport error";
    case OUTCOME_NOT_RUN:
        return "not run";
    default:
        return "pass, flexible only";
    }
}

static void outcome_free(outcome *o)
{
    free(o->step);
    free(o->reason);
    free(o->text);
    memset(o, 0, sizeof *o);
}

static outcome outcome_copy(const outcome *o)
{
    outcome copy = {o->kind, NULL, NULL, copy_text(o->text)};
    if (o->step != NULL) {
        copy.step = copy_text(o->step);
    }
    if (o->reason != NULL) {
        copy.reason = copy_text(o->reason);
    }
    return copy;
}

static bool outcome_equal(const outcome *a, const outcome *b)
{
    return a->kind == b->kind && strcmp(a->text, b->text) == 0;
}

static outcome outcome_pass(void)
{
    outcome o = {OUTCOME_PASS, NULL, NULL, copy_text("pass")};
    return o;
}

static outcome outcome_wrong(char *what)
{
    outcome o = {OUTCOME_WRONG, NULL, NULL, format_text("wrong result: %s", what)};
    free(what);
    return o;
}

static outcome outcome_at(outcome_kind kind, const char *step, const char *what,
                          const char *error)
{
    outcome o = {kind, copy_text(step), NULL,
                 format_text("%s at %s: %s", what, step, error)};
    return o;
}

/* The server refused `step`: `reason` is its Result Reason (0: none) and
 * `said` its Result Message (may be NULL). */
static outcome outcome_refused(const char *step, uint32_t reason, const char *said)
{
    const char *name = kmip_value_name(KMIP_TAG_RESULT_REASON, reason);
    outcome o = {OUTCOME_REFUSED, copy_text(step), NULL, NULL};
    if (reason == 0) {
        o.reason = copy_text("no Result Reason");
    } else if (name != NULL) {
        o.reason = copy_text(name);
    } else {
        o.reason = format_text("0x%08X", (unsigned)reason);
    }
    o.text = format_text("server refuses %s: %s: %s%s", step, o.reason, said != NULL ? said : "",
                         /* The one reason that says whose it is (KMIP 2.1, 11.48.2). */
                         reason == KMIP_RESULT_REASON_CONSTRAINT_VIOLATION
                             ? " (a constraint set in the server, and not a fault of it)"
                             : "");
    return o;
}

bool is_transport_failure(kmip_status status)
{
    return status == KMIP_STATUS_CONFIGURATION || status == KMIP_STATUS_CONNECTION ||
           status == KMIP_STATUS_TIMEOUT || status == KMIP_STATUS_TLS ||
           status == KMIP_STATUS_HTTP;
}

outcome classify(const char *step, const failure *f)
{
    const char *message = f->message;
    if (message == NULL) {
        message = kmip_status_name(f->status) != NULL ? kmip_status_name(f->status) : "no details";
    }
    if (f->status == KMIP_STATUS_SERVER) {
        return outcome_refused(step, f->result_reason, f->result_message);
    }
    if (f->status == KMIP_STATUS_INVALID_REQUEST && f->not_in_version) {
        outcome o = {OUTCOME_NOT_IN_VERSION, NULL, NULL,
                     format_text("not in this version: %s", message)};
        return o;
    }
    if (is_transport_failure(f->status)) {
        return outcome_at(OUTCOME_TRANSPORT, step, "transport error", message);
    }
    char *what;
    if (f->status == KMIP_STATUS_INVALID_REQUEST || f->status == KMIP_STATUS_INVALID_ARGUMENT) {
        /* Nothing was sent. */
        what = format_text("the request cannot be encoded: %s", message);
    } else if (f->detail != NULL) {
        /* The detail says where in the answer, and what was found. */
        what = format_text("the response cannot be read: %s (%s)", message, f->detail);
    } else {
        what = format_text("the response cannot be read: %s", message);
    }
    outcome o = outcome_at(OUTCOME_LIBRARY, step, "library error", what);
    free(what);
    return o;
}

outcome unreadable(const char *step, const char *what)
{
    return outcome_at(OUTCOME_LIBRARY, step, "library error", what);
}

void records_free(records *list)
{
    for (size_t i = 0; i < list->count; i++) {
        record *r = &list->items[i];
        free(r->row);
        free(r->variant);
        free(r->sent);
        outcome_free(&r->outcome);
        strings_free(&r->notes);
    }
    free(list->items);
    list->items = NULL;
    list->count = 0;
}

/* ---- What the session keeps for an attempt ------------------------------- */

static void keep(session *s, kept entry)
{
    s->kept = reallocate(s->kept, (s->kept_count + 1) * sizeof *s->kept);
    s->kept[s->kept_count++] = entry;
}

/* Frees what the attempt that just ended handed to the session, the last
 * thing first. */
static void release_kept(session *s)
{
    while (s->kept_count > 0) {
        kept entry = s->kept[--s->kept_count];
        switch (entry.kind) {
        case KEPT_MEMORY:
            free(entry.pointer);
            break;
        case KEPT_STRING:
            kmip_string_free(entry.pointer);
            break;
        case KEPT_ITEM:
            kmip_item_free(entry.pointer);
            break;
        case KEPT_ATTRIBUTES:
            kmip_attributes_free(entry.pointer);
            break;
        case KEPT_RESPONSE: {
            /* Every kmip_*_response starts with its size and its owner,
             * which is all kmip_response_free reads: this stands for any
             * of them. */
            struct {
                size_t size;
                kmip_owner *owner;
            } response = {sizeof response, entry.pointer};
            kmip_response_free(&response);
            break;
        }
        case KEPT_BUFFER: {
            kmip_buffer buffer = {sizeof buffer, entry.pointer, entry.length};
            kmip_buffer_free(&buffer);
            break;
        }
        case KEPT_BATCH:
            kmip_batch_free(entry.pointer);
            break;
        case KEPT_RESULTS:
            kmip_batch_results_free(entry.pointer);
            break;
        case KEPT_OTHER:
            entry.release(entry.pointer);
            break;
        }
    }
    free(s->kept);
    s->kept = NULL;
}

void *keep_memory(session *s, void *allocated)
{
    kept entry = {KEPT_MEMORY, allocated, 0, NULL};
    keep(s, entry);
    return allocated;
}

void *keep_new(session *s, size_t size)
{
    return keep_memory(s, allocate(size));
}

char *keep_text(session *s, const char *source)
{
    return keep_memory(s, copy_text(source));
}

char *keep_format(session *s, const char *format, ...)
{
    va_list arguments;
    va_start(arguments, format);
    char *result = format_text_v(format, arguments);
    va_end(arguments);
    return keep_memory(s, result);
}

kmip_bytes keep_bytes(session *s, const uint8_t *data, size_t length)
{
    uint8_t *copy = keep_new(s, length);
    if (length > 0) {
        memcpy(copy, data, length);
    }
    kmip_bytes bytes = {copy, length};
    return bytes;
}

char *keep_string(session *s, char *from_library)
{
    kept entry = {KEPT_STRING, from_library, 0, NULL};
    keep(s, entry);
    return from_library;
}

kmip_item *keep_item(session *s, kmip_item *root)
{
    kept entry = {KEPT_ITEM, root, 0, NULL};
    keep(s, entry);
    return root;
}

kmip_attributes *keep_attributes(session *s)
{
    kept entry = {KEPT_ATTRIBUTES, kmip_attributes_new(), 0, NULL};
    keep(s, entry);
    return entry.pointer;
}

kmip_bytes keep_buffer(session *s, kmip_buffer buffer)
{
    kept entry = {KEPT_BUFFER, buffer.data, buffer.len, NULL};
    keep(s, entry);
    kmip_bytes bytes = {buffer.data, buffer.len};
    return bytes;
}

kmip_batch *keep_batch(session *s, kmip_batch *batch)
{
    kept entry = {KEPT_BATCH, batch, 0, NULL};
    keep(s, entry);
    return batch;
}

kmip_batch_results *keep_results(session *s, kmip_batch_results *results)
{
    kept entry = {KEPT_RESULTS, results, 0, NULL};
    keep(s, entry);
    return results;
}

void keep_response(session *s, void *response)
{
    /* Every response structure starts with its size, then its owner. */
    const struct {
        size_t size;
        kmip_owner *owner;
    } *head = response;
    kmip_owner *owner = head->size >= sizeof *head ? head->owner : NULL;
    if (owner != NULL) {
        kept entry = {KEPT_RESPONSE, owner, 0, NULL};
        keep(s, entry);
    }
}

void keep_other(session *s, void *pointer, void (*release)(void *))
{
    kept entry = {KEPT_OTHER, pointer, 0, release};
    keep(s, entry);
}

/* ---- The session ----------------------------------------------------------- */

void session_init(session *s, config c)
{
    memset(s, 0, sizeof *s);
    s->config = c;
    s->way = WAY_STANDARD;
}

static void drop_client(session *s)
{
    connection_close(s->client);
    s->client = NULL;
}

/* Whether `r` changes nothing of the options of the run. */
static bool reach_is_the_run(const reach *r)
{
    return r->minimum_tls == 0 && r->maximum_tls == 0 && r->address == NULL && r->port == 0 &&
           !r->no_credential && r->groups == NULL;
}

void session_close(session *s)
{
    release_kept(s);
    drop_client(s);
    strings_free(&s->created);
    strings_free(&s->system);
    strings_free(&s->notes);
    strings_free(&s->operations);
    if (s->failed) {
        outcome_free(&s->failure);
        s->failed = false;
    }
}

uint32_t session_version(const session *s)
{
    return s->config.version;
}

bool server_is(const session *s, const char *product)
{
    (void)s;
    const char *vendor = option("vendor");
    if (vendor == NULL || strlen(vendor) != strlen(product)) {
        return false;
    }
    for (size_t i = 0; product[i] != '\0'; i++) {
        char a = vendor[i], b = product[i];
        a = a >= 'A' && a <= 'Z' ? (char)(a - 'A' + 'a') : a;
        b = b >= 'A' && b <= 'Z' ? (char)(b - 'A' + 'a') : b;
        if (a != b) {
            return false;
        }
    }
    return true;
}

void set_failure(session *s, outcome failed)
{
    if (s->failed) {
        outcome_free(&failed);
        return;
    }
    s->failed = true;
    s->failure = failed;
}

void *session_client(session *s)
{
    char *problem = NULL;
    if (s->client == NULL && !connection_open(s->config.transport, s->config.version, s->way,
                                              &s->reach, &s->client, &problem, NULL)) {
        /* A check that reaches the server in another way may fail to
         * connect without the server being out of reach. */
        const char *step = reach_is_the_run(&s->reach) ? "connect" : "connect as the check asks";
        set_failure(s, outcome_at(OUTCOME_TRANSPORT, step, "transport error",
                                  problem != NULL ? problem : "no details"));
        free(problem);
        s->client = NULL;
    }
    return s->client;
}

void session_reconnect(session *s)
{
    drop_client(s);
}

void session_reach(session *s, reach r)
{
    s->reach = r;
    drop_client(s);
}

/* Back to the options of the run, after a check that changed them. */
static void reach_as_the_run(session *s)
{
    if (!reach_is_the_run(&s->reach)) {
        memset(&s->reach, 0, sizeof s->reach);
        drop_client(s);
    }
}

bool fail_refused(session *s, const char *step, uint32_t reason, const char *message)
{
    set_failure(s, outcome_refused(step, reason, message));
    return false;
}

bool fail_not_in_version(session *s, const char *what)
{
    outcome o = {OUTCOME_NOT_IN_VERSION, NULL, NULL, format_text("not in this version: %s", what)};
    set_failure(s, o);
    return false;
}

bool fail_not_run(session *s, const char *why)
{
    outcome o = {OUTCOME_NOT_RUN, NULL, NULL, format_text("not run: %s", why)};
    set_failure(s, o);
    return false;
}

bool session_flexible(const session *s)
{
    return s->way == WAY_FLEXIBLE;
}

bool fail_wrong(session *s, const char *format, ...)
{
    va_list arguments;
    va_start(arguments, format);
    char *what = format_text_v(format, arguments);
    va_end(arguments);
    set_failure(s, outcome_wrong(what));
    return false;
}

bool ensure(session *s, bool condition, const char *format, ...)
{
    if (!condition) {
        va_list arguments;
        va_start(arguments, format);
        char *what = format_text_v(format, arguments);
        va_end(arguments);
        set_failure(s, outcome_wrong(what));
    }
    return condition;
}

bool was_refused(const session *s)
{
    return s->failed && s->failure.kind == OUTCOME_REFUSED;
}

const char *refusal_reason(session *s)
{
    return was_refused(s) ? keep_text(s, s->failure.reason) : "";
}

const char *refusal_message(session *s)
{
    if (!was_refused(s)) {
        return "";
    }
    /* The text of a refusal is "server refuses <step>: <reason>: <message>". */
    size_t before = strlen("server refuses ") + strlen(s->failure.step) + strlen(": ") +
                    strlen(s->failure.reason) + strlen(": ");
    return strlen(s->failure.text) >= before ? keep_text(s, s->failure.text + before) : "";
}

bool was_wrong(const session *s)
{
    return s->failed && s->failure.kind == OUTCOME_WRONG;
}

const char *failure_text(session *s)
{
    return s->failed ? keep_text(s, s->failure.text) : "";
}

bool was_library_error(const session *s)
{
    return s->failed && s->failure.kind == OUTCOME_LIBRARY;
}

void forgive(session *s)
{
    if (s->failed) {
        outcome_free(&s->failure);
        s->failed = false;
    }
}

outcome set_aside(session *s)
{
    outcome aside = {OUTCOME_PASS, NULL, NULL, NULL};
    if (s->failed) {
        aside = s->failure;
        memset(&s->failure, 0, sizeof s->failure);
        s->failed = false;
    }
    return aside;
}

void drop_aside(outcome aside)
{
    outcome_free(&aside);
}

bool fail_again(session *s, outcome aside)
{
    if (aside.kind != OUTCOME_PASS) {
        set_failure(s, aside);
    }
    return false;
}

const char *new_name(session *s)
{
    char *label = config_label(s->config);
    /* The label without what a name is better without: "21TTLVTLS". */
    size_t kept_characters = 0;
    for (size_t i = 0; label[i] != '\0'; i++) {
        if (label[i] != ' ' && label[i] != '/' && label[i] != '.') {
            label[kept_characters++] = label[i];
        }
    }
    label[kept_characters] = '\0';
    s->counter++;
    char *name = keep_format(s, "kmipkit-interop-%ld-%s-%u", (long)getpid(), label, s->counter);
    free(label);
    return name;
}

const char *enum_name(session *s, uint32_t tag, uint32_t value)
{
    const char *name = kmip_value_name(tag, value);
    return name != NULL ? name : keep_format(s, "0x%08X", (unsigned)value);
}

const char *tag_label(session *s, uint32_t tag)
{
    const char *name = kmip_tag_name(tag);
    return name != NULL ? name : keep_format(s, "0x%06X", (unsigned)tag);
}

void track(session *s, const char *id)
{
    if (id != NULL) {
        strings_add(&s->created, id);
    }
}

void track_system(session *s, const char *id)
{
    if (id != NULL) {
        strings_add(&s->system, id);
    }
}

void note(session *s, const char *format, ...)
{
    va_list arguments;
    va_start(arguments, format);
    char *text = format_text_v(format, arguments);
    va_end(arguments);
    strings_add(&s->notes, text);
    free(text);
}

/* Says that these objects are still on the server. */
static void leave_behind(session *s, const strings *ids)
{
    for (size_t i = 0; i < ids->count; i++) {
        strings_add(&s->left_behind, ids->items[i]);
    }
}

bool connection_destroy_all(void *client, const strings *ids, strings *left)
{
    for (size_t i = ids->count; i > 0; i--) {
        const char *id = ids->items[i - 1];
        kmip_status status = connection_destroy(client, id);
        if (status == KMIP_STATUS_SERVER) {
            /* Destroyed already, with its key pair or by the check, or
             * refused and still there. */
            if (connection_exists(client, id)) {
                strings_add(left, id);
            }
        } else if (status != KMIP_STATUS_OK) {
            for (size_t untried = 0; untried < i; untried++) {
                /* Nor were the ones before it destroyed. */
                strings_add(left, ids->items[untried]);
            }
            return false;
        }
    }
    return true;
}

/* Destroys the objects of the check that just ended, whatever state they
 * are in. */
static void clean_up(session *s)
{
    strings created = s->created, system = s->system;
    memset(&s->created, 0, sizeof s->created);
    memset(&s->system, 0, sizeof s->system);
    if (created.count == 0 && system.count == 0) {
        return;
    }
    /* A check may have left credentials on the connection, or broken it. */
    char *problem = NULL;
    if (s->client == NULL && !connection_open(s->config.transport, s->config.version, s->way, NULL,
                                              &s->client, &problem, NULL)) {
        free(problem);
        s->client = NULL;
        leave_behind(s, &created);
        leave_behind(s, &system);
        strings_free(&created);
        strings_free(&system);
        return;
    }
    if (!connection_destroy_all(s->client, &created, &s->left_behind)) {
        leave_behind(s, &system);
        drop_client(s);
    }
    /* The last one made first: a user before its credential. */
    for (size_t i = s->client != NULL ? system.count : 0; i > 0; i--) {
        if (!connection_obliterate(s->client, system.items[i - 1])) {
            strings_add(&s->left_behind, system.items[i - 1]);
        }
    }
    strings_free(&created);
    strings_free(&system);
}

/* Runs the body once and says how it went; frees what it kept. */
static outcome attempt(session *s, check_body *body, const void *argument)
{
    forgive(s);
    bool passed = body(s, argument);
    reach_as_the_run(s);
    outcome result;
    if (passed) {
        result = outcome_pass();
        forgive(s);
    } else if (s->failed) {
        result = s->failure;
        s->failed = false;
        memset(&s->failure, 0, sizeof s->failure);
    } else {
        result = outcome_wrong(copy_text("the check failed without saying why"));
    }
    kmip_error_free(s->error);
    s->error = NULL;
    release_kept(s);
    return result;
}

/* Adds the record of a check, with the notes of the session. Takes `result`. */
static void record_check(session *s, area a, const char *row, const char *variant,
                         const char *sent, outcome result)
{
    s->records.items =
        reallocate(s->records.items, (s->records.count + 1) * sizeof *s->records.items);
    record *r = &s->records.items[s->records.count++];
    r->area = a;
    r->row = copy_text(row);
    r->variant = copy_text(variant);
    r->sent = copy_text(sent);
    r->config = s->config;
    r->outcome = result;
    r->notes = s->notes;
    memset(&s->notes, 0, sizeof s->notes);
}

static void print_outcome(const session *s, const char *row, const char *variant,
                          const outcome *result)
{
    char *label = config_label(s->config);
    printf("[%s] %s / %s: %s\n", label, row, variant, result->text);
    fflush(stdout);
    free(label);
}

void not_run(session *s, area a, const char *row, const char *variant, const char *sent,
             const char *why)
{
    s->ran = asks(a, row);
    if (!s->ran) {
        return;
    }
    outcome result = {OUTCOME_NOT_RUN, NULL, NULL, format_text("not run: %s", why)};
    print_outcome(s, row, variant, &result);
    strings_free(&s->notes);
    record_check(s, a, row, variant, sent, result);
}

/* What is not there of what a check needs, as a sentence to free: the options
 * first, since whoever runs this can give them. NULL if all is there. */
static char *lacks(session *s, const char *const *needs)
{
    strings missing = {NULL, 0};
    bool operations = false;
    for (const char *const *need = needs; need != NULL && *need != NULL; need++) {
        if (strncmp(*need, "--", 2) != 0) {
            operations = true;
        } else if (option(*need + 2) == NULL) {
            strings_add(&missing, *need);
        }
    }
    bool of_the_run = missing.count > 0;
    if (!of_the_run && operations) {
        if (!s->operations_asked) {
            void *client = NULL;
            char *problem = NULL;
            s->operations_asked = true;
            if (connection_open(s->config.transport, s->config.version, WAY_FLEXIBLE, NULL,
                                &client, &problem, NULL)) {
                connection_operations(client, &s->operations);
                connection_close(client);
            }
            free(problem);
        }
        /* A server that does not say is tried. */
        for (const char *const *need = needs; *need != NULL && s->operations.count > 0; need++) {
            if (strncmp(*need, "--", 2) != 0 && !strings_contain(&s->operations, *need)) {
                strings_add(&missing, *need);
            }
        }
    }
    char *why = NULL;
    if (missing.count > 0) {
        char *joined = strings_join(&missing, of_the_run ? " and " : ", no ");
        why = of_the_run ? format_text("needs %s", joined)
                         : format_text("the server has no %s, as Query says", joined);
        free(joined);
    }
    strings_free(&missing);
    return why;
}

void check(session *s, area a, const char *row, const char *variant, const char *sent,
           check_body *body, const void *argument)
{
    check_if(s, a, row, variant, sent, NULL, body, argument);
}

void check_if(session *s, area a, const char *row, const char *variant, const char *sent,
              const char *const *needs, check_body *body, const void *argument)
{
    s->ran = asks(a, row);
    if (!s->ran) {
        return;
    }
    char *why = lacks(s, needs);
    if (why != NULL) {
        not_run(s, a, row, variant, sent, why);
        free(why);
        return;
    }
    strings_free(&s->notes);
    size_t left = s->left_behind.count;
    outcome result = attempt(s, body, argument);
    /* What the standard does not have in this version, no option adds; nor
     * what the server lacks. Nor what was left other than it was: a second time
     * would take it for what there was. */
    if (!outcome_is_pass(&result) && outcome_counts(&result) && s->left_behind.count == left) {
        clean_up(s);
        strings_free(&s->notes);
        s->way = WAY_FLEXIBLE;
        drop_client(s);
        outcome flexible = attempt(s, body, argument);
        if (outcome_is_pass(&flexible)) {
            outcome passed = {OUTCOME_FLEXIBLE, NULL, NULL,
                              format_text("pass only the flexible way; the standard way: %s",
                                          result.text)};
            outcome_free(&result);
            outcome_free(&flexible);
            result = passed;
        } else {
            /* Both ways fail: the record is the flexible way's, the furthest
             * the check got, and the standard way's failure a note if it was
             * another. */
            if (!outcome_equal(&flexible, &result)) {
                note(s, "the standard way: %s", result.text);
            }
            outcome_free(&result);
            result = flexible;
        }
        clean_up(s);
        s->way = WAY_STANDARD;
        drop_client(s);
    }
    if (option("verbose") != NULL || !outcome_is_pass(&result)) {
        print_outcome(s, row, variant, &result);
    }
    record_check(s, a, row, variant, sent, result);
    clean_up(s);
}

void also(session *s, area a, const char *row)
{
    bool asked = false;
    for (size_t i = 0; i < SUITE_COUNT; i++) {
        asked = asked || asks_in(SUITES[i].key, table_of(a), row);
    }
    if (!s->ran || !asked || s->records.count == 0) {
        return;
    }
    s->records.items =
        reallocate(s->records.items, (s->records.count + 1) * sizeof *s->records.items);
    const record *last = &s->records.items[s->records.count - 1];
    record *r = &s->records.items[s->records.count];
    r->area = a;
    r->row = copy_text(row);
    r->variant = copy_text(last->variant);
    r->sent = copy_text(last->sent);
    r->config = last->config;
    r->outcome = outcome_copy(&last->outcome);
    r->notes.items = NULL;
    r->notes.count = 0;
    for (size_t i = 0; i < last->notes.count; i++) {
        strings_add(&r->notes, last->notes.items[i]);
    }
    s->records.count++;
}
