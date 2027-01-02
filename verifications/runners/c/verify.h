/*
 * kmipkit-verify-c: what the files of the program share.
 *
 * The program is the C counterpart of verifications/runners/rust, built on the C ABI
 * of KMIPKit (kmipkit.h): the same options, the same checks, the same report.
 * Each file has the name and the job of its Rust counterpart:
 *
 *   options.c    the command line and the environment
 *   claims.c     what a server's documentation says, read from a .claims file
 *   catalogue.c  the tables of the report and their rows
 *   harness.c    running one check, recording its outcome, cleaning up
 *   connection.c the connection to the server, and what the run itself asks it
 *   kit.c        small steps most checks share
 *   local.c      cryptography done on this side with OpenSSL (see local.h)
 *   report.c     the results document
 *   settings.c   the constraints and the defaults of the server
 *   checks_*.c   the checks, by the part of KMIP they try
 *   main.c       the run
 *
 * The C++ program (verifications/runners/cpp) compiles these files too, all but
 * connection.c, kit.c and checks_*.c: what uses the library is its own.
 *
 * HOW A CHECK IS WRITTEN
 *
 *   A check is a function `bool body(session *s, const void *argument)` given
 *   to check(). It returns true if the check passes. Every step that can fail
 *   returns false after recording why in the session (the first failure is
 *   the one that counts), so a body is a chain of
 *
 *       if (!step(s, ...)) {
 *           return false;
 *       }
 *
 *   MEMORY: a body never frees anything. Whatever it allocates is handed to
 *   the session with a keep_*() function (or comes from a function of this
 *   header that already did so) and is freed when the attempt ends, however
 *   it ends. Pointers got during an attempt are not to be used after it.
 */

#ifndef KMIPKIT_VERIFY_H
#define KMIPKIT_VERIFY_H

#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "kmipkit.h"

#ifdef __cplusplus
extern "C" {
#endif

/* The folder of the program in verifications/, and the end of its name. */
#ifndef VERIFY_LANGUAGE
#define VERIFY_LANGUAGE "c"
#endif
#define VERIFY_PROGRAM "kmipkit-verify-" VERIFY_LANGUAGE

#if defined(__GNUC__)
#define PRINTF_LIKE(format_index, first_argument) \
    __attribute__((format(printf, format_index, first_argument)))
#else
#define PRINTF_LIKE(format_index, first_argument)
#endif

/* ---- Text (util.c) ------------------------------------------------------ */

/* A string that grows. `data` is always a C string once something was added;
 * the owner frees it with free(). */
typedef struct text {
    char *data;
    size_t length;
    size_t capacity;
} text;

void text_add(text *out, const char *more);
void text_add_bytes(text *out, const char *more, size_t length);
void text_addf(text *out, const char *format, ...) PRINTF_LIKE(2, 3);

/* A new string, for the caller to free(). */
char *format_text(const char *format, ...) PRINTF_LIKE(1, 2);
char *format_text_v(const char *format, va_list arguments);
char *copy_text(const char *source);

/* A list of strings the list owns. */
typedef struct strings {
    char **items;
    size_t count;
} strings;

/* The `data` lines of a case of tests/common/cases.txt, without that word; none if the file is not
 * where it was when the program was built. */
strings common_data(const char *name);

/* Adds a copy of `item`. */
void strings_add(strings *list, const char *item);
bool strings_contain(const strings *list, const char *item);
/* The items with `separator` between them, for the caller to free(). */
char *strings_join(const strings *list, const char *separator);
void strings_free(strings *list);

/* malloc and realloc that end the program if there is no memory: nothing
 * in a verification can go on without it. */
void *allocate(size_t size);
void *reallocate(void *pointer, size_t size);

/* ---- Options (options.c) ------------------------------------------------ */

/* Reads the command line. Returns NULL, or what is wrong in it (to free). */
char *options_parse(int count, char **arguments);
/* The value of an option, from its flag or from the environment
 * (`--tls-port` is KMIPKIT_INTEROP_TLS_PORT; a flag wins). NULL if it is
 * not set, is empty, or is a switch that says no. */
const char *option(const char *name);
/* The items of an option that is a list separated by commas; false if the
 * option is not set. The caller frees the list. */
bool option_list(const char *name, strings *items);
/* Loads the server profiles in the files that --profile and --to-profile name,
 * each at the newest version it lists, for options_profile() and
 * options_to_profile(). Returns NULL, or what is wrong (to free); without the
 * options it does nothing. */
char *options_load_profiles(void);
/* Those profiles, which live as long as the program; NULL without the option. */
const kmip_profile *options_profile(void);
const kmip_profile *options_to_profile(void);
/* The text of --help, to free. */
char *options_usage(void);
/* The text of --list-suites, that of verifications/catalog/suites.txt, to free. */
char *options_suites(void);
/* Whether the run is asked for something of this suite. */
bool asks_suite(const char *suite);
/* Whether --vendor names this product, a part of the suite vendor
 * ("cosmian"). */
bool vendor_is(const char *product);
/* A number given in an option, which was checked when they were read. */
uint64_t option_number(const char *name, uint64_t fallback);

/* ---- KMIP versions ------------------------------------------------------ */

#define VERSION_COUNT 3
/* The versions KMIPKit speaks (KMIP_VERSION_*), oldest first. */
extern const uint32_t ALL_VERSIONS[VERSION_COUNT];
/* "2.0", "2.1", "3.0". */
const char *version_label(uint32_t version);
/* The version with that label, or 0. */
uint32_t version_from_label(const char *label);

/* ---- Transports and configurations (harness.c) -------------------------- */

/* How messages travel to the server. */
typedef enum transport {
    TRANSPORT_TTLV_TLS,   /* TTLV straight over TLS (--tls-port, 5696) */
    TRANSPORT_TTLV_HTTPS, /* TTLV in HTTPS requests (--https-port, 5696) */
    TRANSPORT_JSON_HTTPS, /* JSON in HTTPS requests */
    TRANSPORT_XML_HTTPS,  /* XML in HTTPS requests */
    TRANSPORT_COUNT
} transport;

/* "TTLV/TLS"... */
const char *transport_label(transport t);
/* The name of the transport in --transports: "ttlv-tls"... */
const char *transport_key(transport t);
/* The port and, over HTTPS, the path the transport uses in this run; to free. */
char *transport_address(transport t);

/* How the library behaves in a check. Every check is tried the standard way
 * first, and the flexible way only if that does not pass. */
typedef enum way {
    /* The library as it is by default: what KMIP says and nothing else. */
    WAY_STANDARD,
    /* With the options it has to adapt to a server turned on: enumerations
     * in hexadecimal in JSON and XML, the attributes of a response that
     * cannot be read kept instead of failing, and the items of the product
     * --vendor names, by name. With --profile, the settings of that profile
     * instead. */
    WAY_FLEXIBLE
} way;

/* One way of talking to the server: every check runs once per configuration. */
typedef struct config {
    uint32_t version; /* KMIP_VERSION_* */
    enum transport transport;
} config;

/* "2.1 TTLV/TLS", to free. */
char *config_label(config c);
bool config_equal(config a, config b);

/* How a check about the connection itself reaches the server: the options of
 * the run, changed. All zero changes nothing. */
typedef struct reach {
    uint32_t minimum_tls; /* KMIP_TLS_*: the oldest TLS accepted; 0: as the run */
    uint32_t maximum_tls; /* KMIP_TLS_*: the newest TLS offered; 0: as the run */
    /* Another address of the server, kept by the caller; NULL: --host. Its
     * certificate is still checked against --server-name or --host. */
    const char *address;
    uint16_t port;      /* another port; 0: that of the run */
    bool no_credential; /* no credential, even if --username gives one */
    /* The TLS key exchange groups to offer, in OpenSSL's syntax, kept by the
     * caller; NULL: OpenSSL's list. */
    const char *groups;
} reach;

/* What the options of the connection say, each as it is by default if it is
 * not set. One that cannot be read ends the program. */
uint16_t port_option(const char *name, uint16_t fallback);
/* The port of the server for this transport. */
uint16_t transport_port(transport t);
int64_t timeout_option(void);     /* in milliseconds; 0: not set */
uint32_t connection_option(void); /* KMIP_CONNECTION_* */
/* An IPv6 address of the server: --ipv6-host, or one --host is or has. NULL
 * if there is none. */
const char *ipv6_address(void);
/* Whether this OpenSSL has X25519MLKEM768, the hybrid post-quantum group:
 * since 3.5. */
bool hybrid_group_available(void);
const char *https_path(void);
/* The whole of a file, for the caller to free(); NULL if it cannot be
 * read. */
uint8_t *read_file(const char *path, size_t *length);

/* ---- Outcomes and records (harness.c) ----------------------------------- */

/* The table of the report a check belongs to. */
typedef enum area {
    AREA_OPERATION,
    AREA_MESSAGE,
    AREA_CONNECTION,
    AREA_OBJECT_TYPE,
    AREA_BASE_OBJECT,
    AREA_TRANSPARENT_KEY,
    AREA_KEY_FORMAT,
    AREA_KEY_GENERATION,
    AREA_KEY_PAIR,
    AREA_ENCRYPTION,
    AREA_SIGNATURE,
    AREA_MAC,
    AREA_HASH,
    AREA_DERIVATION,
    AREA_WRAPPING,
    AREA_ATTRIBUTE,
    AREA_VERSION,
    AREA_ROTATION,
    AREA_POLICIES,
    AREA_ROTATE,
    AREA_MIGRATE,
    AREA_INVENTORY,
    AREA_CERTIFICATES,
    AREA_STORE,
    AREA_CENTRAL,
    AREA_ENVELOPE,
    AREA_FIELDS,
    AREA_BLIND_INDEX,
    AREA_SECRETS,
    AREA_TOKENS,
    AREA_PLATFORM_KEYS,
    AREA_CLOUD,
    AREA_SERVERS,
    AREA_POOL,
    AREA_ASYNC,
    AREA_CANCEL,
    AREA_BATCHES,
    AREA_RETRY,
    AREA_HOOKS,
    AREA_ERRORS,
    AREA_CALLS,
    AREA_LISTENER,
    AREA_PROFILE,
    AREA_VENDOR_COSMIAN,
    AREA_VENDOR_CASES,
    AREA_COUNT
} area;

/* What a check found. */
typedef enum outcome_kind {
    /* The server did it and the result is right. */
    OUTCOME_PASS,
    /* The server refused or failed: Result Status other than Success. */
    OUTCOME_REFUSED,
    /* The library could not write the request or read the response. */
    OUTCOME_LIBRARY,
    /* Everything was exchanged, and the result is not what it must be. */
    OUTCOME_WRONG,
    /* The library says the request does not exist in this KMIP version. */
    OUTCOME_NOT_IN_VERSION,
    /* The message could not be exchanged. */
    OUTCOME_TRANSPORT,
    /* The check passes only the flexible way; `text` keeps the outcome of
     * the standard way. */
    OUTCOME_FLEXIBLE,
    /* Nothing was tried, and `text` says why: an option of the run, or
     * something of the server, that the check needs and is not there. It is
     * no failure. */
    OUTCOME_NOT_RUN
} outcome_kind;

typedef struct outcome {
    outcome_kind kind;
    /* The step that failed (REFUSED, LIBRARY, TRANSPORT); else NULL. */
    char *step;
    /* The name of the Result Reason (REFUSED); else NULL. */
    char *reason;
    /* The outcome in one line, as the report shows it. */
    char *text;
} outcome;

/* The check passes, the standard way or the flexible one. */
bool outcome_is_pass(const outcome *o);
/* The check passes with the library as it is by default. */
bool outcome_is_standard_pass(const outcome *o);
/* Whether it says something of the server: neither what was not run nor what
 * the version of KMIP does not have is in a total. */
bool outcome_counts(const outcome *o);
/* A short name of the kind of outcome: "pass", "server refuses"... */
const char *outcome_kind_name(outcome_kind kind);

/* One check, in one configuration. */
typedef struct record {
    enum area area;
    char *row;     /* the row of the table: an operation, an algorithm... */
    char *variant; /* what is tried for that row */
    char *sent;    /* the requests of the check, for the detail list */
    struct config config;
    struct outcome outcome;
    strings notes; /* facts worth showing next to the outcome */
} record;

typedef struct records {
    record *items;
    size_t count;
} records;

void records_free(records *list);

/* ---- The session (harness.c) -------------------------------------------- */

/* What the session frees when an attempt ends. */
typedef enum kept_kind {
    KEPT_MEMORY,     /* free() */
    KEPT_STRING,     /* kmip_string_free() */
    KEPT_ITEM,       /* kmip_item_free() */
    KEPT_ATTRIBUTES, /* kmip_attributes_free() */
    KEPT_RESPONSE,   /* the owner of a response: kmip_response_free() */
    KEPT_BUFFER,     /* the bytes of a kmip_buffer: kmip_buffer_free() */
    KEPT_BATCH,      /* kmip_batch_free() */
    KEPT_RESULTS,    /* kmip_batch_results_free() */
    KEPT_OTHER       /* a function the keeper gave */
} kept_kind;

typedef struct kept {
    kept_kind kind;
    void *pointer;
    size_t length;           /* KEPT_BUFFER */
    void (*release)(void *); /* KEPT_OTHER */
} kept;

/* A connection in one configuration, and what the checks did with it. Checks
 * use the functions below, not the fields. */
typedef struct session {
    struct config config;
    enum way way;         /* how the library behaves in the running attempt */
    void *client;         /* of connection_open(); NULL until a step needs it */
    struct reach reach;   /* how the running check reaches the server */
    struct records records;
    strings created;     /* objects to destroy when the check ends */
    strings system;      /* users, groups and credentials (KMIP 3.0),
                          * destroyed after the rest */
    strings notes;       /* of the running check */
    unsigned counter;    /* for names */
    bool ran;            /* whether the last check ran (--suite and --only skip some) */
    bool operations_asked; /* whether `operations` was asked for */
    strings operations;  /* the operations of Query; none if it does not say */
    strings left_behind; /* objects that could not be destroyed */
    bool failed;         /* whether the running attempt has a failure */
    outcome failure;     /* that failure */
    kmip_error *error;   /* where GO() receives the details of a failure */
    struct kept *kept;   /* what to free when the attempt ends */
    size_t kept_count;
} session;

void session_init(session *s, config c);
/* Closes the connection and frees everything but `records` and
 * `left_behind`, which the caller takes. */
void session_close(session *s);

/* The body of a check: true if it passes. `argument` is what check() was
 * given, for bodies that serve several rows. */
typedef bool check_body(session *s, const void *argument);

/* Runs one check and records its outcome; whatever it created is destroyed
 * afterwards.
 *
 * The check is tried the standard way. If it does not pass, it is tried
 * again the flexible way, from the start and on a new connection: passing
 * either way is passing (the record says which), and only failing both is
 * failing. Then the record is the flexible way's, the furthest the check got
 * (the server could read what it was sent), and the standard way's failure is
 * a note if it was another. */
void check(session *s, area a, const char *row, const char *variant, const char *sent,
           check_body *body, const void *argument);

/* A check that cannot be done without some `needs`, each an option of the run
 * ("--to-host") or an operation of the server ("Re-key"), the last NULL. If
 * one is not there it is not run, and the record says which. */
void check_if(session *s, area a, const char *row, const char *variant, const char *sent,
              const char *const *needs, check_body *body, const void *argument);
/* Records that a check was not run, and why. */
void not_run(session *s, area a, const char *row, const char *variant, const char *sent,
             const char *why);

/* Records, for another row, the outcome the last check had: one exchange can
 * be the evidence for two tables. */
void also(session *s, area a, const char *row);

/* The KMIP version of the session (KMIP_VERSION_*). */
uint32_t session_version(const session *s);
/* Whether --vendor says the server is this product ("cosmian"). */
bool server_is(const session *s, const char *product);

/* The client, connecting first if there is no connection. NULL, with the
 * failure recorded, if it cannot connect. */
void *session_client(session *s);
/* Forgets the connection, so that the next request opens a clean one. */
void session_reconnect(session *s);
/* Reaches the server as `r` says until the check ends, on a new connection.
 * `r->address` must last as long as the check. */
void session_reach(session *s, reach r);
/* Sends every request from now on with `credential` (a Credential
 * structure) too, on a new connection that the next check does not inherit. */
bool session_with_credential(session *s, const kmip_item *credential);

/*
 * Sends one operation and settles its result: GO(s, "Get", kmip_get,
 * &request, &response) is true if the server did it. The response (start
 * it as {0}) is then filled and kept by the session, which frees it when the
 * attempt ends. If it is false the failure is recorded, with `step` naming
 * the request, and the response is untouched.
 *
 * It is a macro only so that the compiler checks that the request and the
 * response are those of the operation.
 */
#define GO(s, step, operation, request, response)                             \
    (session_client(s) != NULL &&                                             \
     session_settle((s), (step),                                              \
                    operation((s)->client, (request), (response), &(s)->error), \
                    (response)))

/* The second half of GO(): what `status` (and the error in s->error) means
 * for the check. `response` may be NULL. */
bool session_settle(session *s, const char *step, kmip_status status, void *response);

/* What a failed call of the library says. */
typedef struct failure {
    kmip_status status;
    const char *message;        /* may be NULL */
    const char *detail;         /* may be NULL */
    uint32_t result_reason;     /* of a refusal; 0: none */
    const char *result_message; /* of a refusal; may be NULL */
    bool not_in_version;
} failure;

/* What it means for the check that made the call, at `step`. Free it with
 * drop_aside(), or give it to set_failure(). */
outcome classify(const char *step, const failure *f);
/* A response the check reads itself, and cannot: `what` is why. */
outcome unreadable(const char *step, const char *what);
/* Whether `status` is a failure of the transport: the message could not be
 * exchanged. */
bool is_transport_failure(kmip_status status);
/* Records the failure of the running attempt. Only the first one counts:
 * what comes after it is its consequence. Takes ownership of `failed`. */
void set_failure(session *s, outcome failed);

/* Records what a failed call means, for the checks that talk to the client
 * themselves (batches). Frees `error`. Always returns false. */
bool fail_step(session *s, const char *step, kmip_status status, kmip_error *error);
/* Records that the server refused `step` with this Result Reason (0: none)
 * and Result Message (may be NULL), for the checks that read the response
 * message themselves. Always returns false. */
bool fail_refused(session *s, const char *step, uint32_t reason, const char *message);
/* Fails the check: everything was exchanged and the result is not what it
 * must be. Always returns false. */
bool fail_wrong(session *s, const char *format, ...) PRINTF_LIKE(2, 3);
/* Fails the check: what it sends does not exist in the KMIP version of the
 * session. Always returns false. */
bool fail_not_in_version(session *s, const char *what);
/* Ends the check as one that was not run: what it needs is not there, as `why`
 * says. Always returns false. */
bool fail_not_run(session *s, const char *why);
/* Whether the check is running the flexible way (WAY_FLEXIBLE). */
bool session_flexible(const session *s);
/* Fails the check with fail_wrong() unless `condition` holds; returns
 * `condition`. */
bool ensure(session *s, bool condition, const char *format, ...) PRINTF_LIKE(3, 4);

/* Whether the running attempt failed because the server refused a request. */
bool was_refused(const session *s);
/* The name of the Result Reason of that refusal, kept by the session. */
const char *refusal_reason(session *s);
/* The Result Message of that refusal, kept by the session. */
const char *refusal_message(session *s);
/* Whether it failed because the result is not what it must be. */
bool was_wrong(const session *s);
/* The failure of the running attempt in one line, kept by the session. */
const char *failure_text(session *s);
/* Whether the running attempt failed in the library, not at the server. */
bool was_library_error(const session *s);
/* Forgets the failure of the running attempt: a check that expected it goes
 * on. */
void forgive(session *s);

/* Sets the failure of the running attempt aside (of kind OUTCOME_PASS if
 * there is none), for a check that must still undo something at the server
 * and tell which of the two failures counts. Give it to fail_again(). */
outcome set_aside(session *s);
/* Records what set_aside() gave, unless the attempt has failed since: that
 * failure then counts. Always returns false. */
bool fail_again(session *s, outcome aside);
/* Forgets what set_aside() gave: the check went on and it does not count. */
void drop_aside(outcome aside);

/* A name no other object of this run has, kept by the session. */
const char *new_name(session *s);
/* Remembers an object to destroy when the check ends. */
void track(session *s, const char *id);
/* Remembers a user, a group or a credential to remove when the check ends.
 * The standard does not say that Destroy does it, so where it is refused
 * Obliterate is tried; one that neither removes is reported as left on the
 * server, because it may let somebody in. */
void track_system(session *s, const char *id);
/* Adds a fact to the record of the running check. */
void note(session *s, const char *format, ...) PRINTF_LIKE(2, 3);

/* Hand something to the session, which frees it when the attempt ends. Each
 * returns what it was given (or the copy it made). */
char *keep_text(session *s, const char *source);                /* a copy */
char *keep_format(session *s, const char *format, ...) PRINTF_LIKE(2, 3);
void *keep_memory(session *s, void *allocated);                 /* from malloc */
void *keep_new(session *s, size_t size);                        /* zeroed memory */
kmip_bytes keep_bytes(session *s, const uint8_t *data, size_t length); /* a copy */
char *keep_string(session *s, char *from_library);              /* kmip_string_free */
kmip_item *keep_item(session *s, kmip_item *root);              /* an item with no parent */
kmip_attributes *keep_attributes(session *s);                   /* a new, empty list */
kmip_bytes keep_buffer(session *s, kmip_buffer buffer);
kmip_batch *keep_batch(session *s, kmip_batch *batch);
kmip_batch_results *keep_results(session *s, kmip_batch_results *results);
void keep_response(session *s, void *response);
void keep_other(session *s, void *pointer, void (*release)(void *));

/* ---- Names (harness.c) --------------------------------------------------- */

/* The name the specification gives to `value` of the enumeration that tag
 * `tag` holds ("Operation Not Supported"), or the number as 0x00000000 when
 * the value has no name; kept by the session. This is how the Rust library
 * prints an enumeration value. */
const char *enum_name(session *s, uint32_t tag, uint32_t value);
/* The name of a tag, or its number as 0x000000; kept by the session. */
const char *tag_label(session *s, uint32_t tag);

/* ---- The catalogue (catalogue.c) ---------------------------------------- */

/* One suite of --suite (docs/decisions/0082-the-verification-in-suites.md). */
typedef struct suite_part {
    const char *key; /* NULL after the last */
    const char *tries;
} suite_part;
typedef struct suite {
    const char *key;
    const char *tries;
    const char *needs;          /* of the server */
    const char *const *options; /* only for it; ends with NULL */
    const suite_part *parts;
} suite;

/* Every suite, in the order of the report. */
extern const suite SUITES[];
extern const size_t SUITE_COUNT;

/* One table of the report. */
typedef struct table {
    enum area area;
    const char *suite;   /* the suite it is of, and its part */
    const char *part;
    const char *key;     /* the name of the table in a claims file */
    const char *title;
    const char *heading; /* of the column of row names */
    const char *const *rows; /* ends with NULL */
} table;

extern const table TABLES[];
extern const size_t TABLE_COUNT;
bool table_has_row(const table *t, const char *row);
/* The table of an area. */
const table *table_of(area a);

/* A suite and a part a row counts in: its own, and post-quantum if it is one
 * of its rows. */
typedef struct place {
    const char *suite;
    const char *part; /* `length` characters */
    size_t length;
} place;
#define MAX_PLACES 2
size_t places(const table *t, const char *row, place found[MAX_PLACES]);

/* Whether a row counts in this suite, in a part that the run asks for
 * (options.c). */
bool asks_in(const char *suite, const table *t, const char *row);
/* Whether the run is asked for a row: some suite of it is, and --only does not
 * leave it out (options.c). */
bool asks(area a, const char *row);

/* ---- Claims (claims.c) -------------------------------------------------- */

/* What the documentation says about one row, for one KMIP version. */
typedef enum claim {
    CLAIM_YES,            /* supported */
    CLAIM_NO,             /* not implemented */
    CLAIM_NOT_APPLICABLE, /* not defined in that KMIP version */
    CLAIM_UNLISTED,       /* not mentioned */
    /* Not covered: the file says nothing of that KMIP version, or has no
     * section for the table. Nothing is compared. */
    CLAIM_NOT_COVERED
} claim;

typedef struct claims claims;

/* Reads a claims file's text. NULL, and `problem` (to free) saying the line
 * that is wrong, if it is not well formed. */
claims *claims_parse(const char *file_text, char **problem);
void claims_free(claims *c);
const char *claims_product(const claims *c);
const char *claims_source(const claims *c);
/* What is claimed about a row in a KMIP version: CLAIM_NOT_COVERED if the
 * file does not have the version or a section for the table; CLAIM_UNLISTED if the file
 * does not have the row or the version. */
claim claims_claim(const claims *c, area a, const char *row, uint32_t version);
/* The remark about a row; empty if there is none. */
const char *claims_remark(const claims *c, area a, const char *row);
/* Where the claims of a table were read, or NULL. */
const char *claims_source_of(const claims *c, area a);

/* ---- The report (report.c) ---------------------------------------------- */

/* What the server said about itself, for the header. */
typedef struct server_identity {
    char *name;
    char *version;
    char *vendor;
    char *versions;
} server_identity;

/* ---- The connection (connection.c) --------------------------------------- */

/* Connects as the options say, changed as `r` says (NULL: unchanged), over
 * `t`, in `version` (0: the one the library negotiates), with the library
 * behaving the `way` asked. If it cannot it returns false, with `problem` and
 * `hint` saying why (both to free; NULL: not given). `hint` may be NULL. */
bool connection_open(transport t, uint32_t version, way w, const reach *r, void **client,
                     char **problem, char **hint);
/* Closes it; NULL does nothing. */
void connection_close(void *client);
/* Asks the server who it is and which versions it has: what it answers is
 * put in the place of what `server` has, which is freed. */
void connection_identify(void *client, server_identity *server);
/* Revokes an object, whatever the server says to that, and destroys it.
 * Returns what came of Destroy. */
kmip_status connection_destroy(void *client, const char *id);
/* Destroys them, the last one made first (harness.c). Those that the server still
 * has are added to `left`; if the connection is lost it returns false, and
 * those that were not tried are there too. */
bool connection_destroy_all(void *client, const strings *ids, strings *left);
/* Whether the server still has an object it did not destroy: it answers for
 * it with a State other than the destroyed ones, or does not say that it has
 * it no more. */
bool connection_exists(void *client, const char *id);
/* Destroys an object or, if that fails, obliterates it. Returns whether
 * either did it. */
bool connection_obliterate(void *client, const char *id);

/* The operations the server lists in Query, by their names in KMIP, added to
 * `listed`; none if it does not say. */
void connection_operations(void *client, strings *listed);

/* ---- The settings of the server (settings.c) ----------------------------- */

/* What the server applies to every request without being asked. */
typedef enum setting { SETTING_CONSTRAINTS, SETTING_DEFAULTS, SETTING_COUNT } setting;

/* "constraints" and "defaults". */
extern const char *const SETTING_NAMES[SETTING_COUNT];

typedef enum found_kind {
    FOUND_NONE,        /* the server says that it has none */
    FOUND_SOME,
    FOUND_NO_FUNCTION, /* it has no such function, or no version of the run has it */
    FOUND_NOT_IN_VERSION, /* only of connection_look() */
    FOUND_UNREADABLE   /* nobody knows */
} found_kind;

typedef struct found {
    found_kind kind;
    char *words; /* FOUND_SOME: to be shown; FOUND_UNREADABLE: why */
    char *whole; /* FOUND_SOME: to be compared, and never shown */
} found;

/* Asks the server for one of them, in the version and the way of `client`
 * (connection.c). */
found connection_look(void *client, setting what);

typedef struct settings {
    found of[SETTING_COUNT];
} settings;

/* What the screen and the report say of them. */
typedef struct told {
    strings warnings; /* what may change the results, or did change */
    strings notes;    /* that they were looked at, with nothing to warn of */
} told;

/* Asks the server for both, in the newest version of the run that has each. */
settings settings_look(const config *configs, size_t count);
void settings_free(settings *s);
/* What to say before the checks. */
told settings_before(const settings *s);
/* After the checks: one warning for each that is not what it was. What was
 * not known before cannot be compared. */
void settings_changed(const settings *before, const settings *now, strings *warnings);

/* ---- The results of a suite (report.c) ------------------------------------ */

/* What goes next to the result of a suite with failures, if the server has
 * constraints or defaults of its own, or nobody knows. */
#define MAY_BE_THEIRS " (see the WARNING: a failure may be of the server's settings)"

/* What a suite came to: never added to that of another. */
typedef struct suite_tally {
    size_t pass; /* with those that pass only the flexible way */
    size_t flexible;
    size_t fail;
    size_t not_run;
} suite_tally;

/* Of the records of a suite, in one configuration or in all (NULL). */
suite_tally tally_of(const records *all, const suite *of, const config *only);

/* A run, as the report tells it. */
typedef struct run {
    const struct records *records;
    const config *configs; /* the configurations the checks ran in */
    size_t config_count;
    const server_identity *server;
    const strings *left_behind; /* objects the suite could not destroy */
    const told *settings;       /* what was found of the server's settings */
    bool doubt;                 /* whether a failure may be of them */
    const struct claims *claims; /* NULL without --claims */
    const char *vendor;         /* the product --vendor named, or NULL */
    const kmip_profile *profile; /* what --profile gave: what the flexible
                                  * way was; NULL without it */
    const char *command;        /* the options that say what was verified */
} run;

/* Builds the whole results document, for the caller to free(). */
char *report_render(const run *r);

/* ---- The checks (checks_*.c) -------------------------------------------- */

void checks_operations(session *s);
void checks_messages(session *s);
void checks_connection(session *s);
void checks_objects(session *s);
void checks_algorithms(session *s);
void checks_attributes(session *s);
void checks_versions(session *s);
void checks_agility(session *s);
void checks_policies(session *s);
void checks_envelope(session *s);
void checks_policy_places(session *s);
void checks_data(session *s);
void checks_signing(session *s);
void checks_transfer(session *s);
void checks_client(session *s);
void checks_vendor(session *s);

#ifdef __cplusplus
}
#endif

#endif /* KMIPKIT_VERIFY_H */
