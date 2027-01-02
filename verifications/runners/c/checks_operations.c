/*
 * One or more checks for every operation of KMIP 2.0 and 2.1, the ones the
 * server says it does not support included. Those KMIP 3.0 adds are in
 * checks_versions.c.
 *
 * The counterpart of verifications/runners/rust/src/checks/operations.rs: the same
 * checks, in the same order, with the same rows, variants and texts.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/obj_mac.h>
#include <openssl/x509.h>

#include "checks.h"

#define OP AREA_OPERATION

/* ---- What the checks of this file share ------------------------------------ */

/* An identifier that is the text a server gave. */
static kmip_id id_of(const char *text)
{
    kmip_id id = {text, KMIP_ID_TEXT, 0};
    return id;
}

/* Data of a cryptographic operation that is these bytes. */
static kmip_data data_of(kmip_bytes bytes)
{
    kmip_data data = {bytes.data, bytes.len, KMIP_DATA_BYTES, 0};
    return data;
}

/* No bytes at all, which is not "absent": additional data that is empty. */
static kmip_bytes no_bytes(void)
{
    return bytes_of("", 0);
}

/* The items of a list, with `separator` between them; kept by the session. */
static const char *joined(session *s, const strings *list, const char *separator)
{
    return keep_memory(s, strings_join(list, separator));
}

/* A list of texts as Rust prints one for debugging: ["a", "b"]. */
static const char *quoted(session *s, const strings *list)
{
    text line = {0};
    text_add(&line, "[");
    for (size_t i = 0; i < list->count; i++) {
        text_addf(&line, "%s\"%s\"", i > 0 ? ", " : "", list->items[i]);
    }
    text_add(&line, "]");
    return keep_memory(s, line.data);
}

/* The identifiers of a response as the Rust verifier prints them:
 * [Id("a"), Id("b")]. */
static const char *ids_line(session *s, kmip_id_list ids)
{
    text line = {0};
    text_add(&line, "[");
    for (size_t i = 0; i < ids.count; i++) {
        text_addf(&line, "%sId(\"%s\")", i > 0 ? ", " : "",
                  ids.items[i].text != NULL ? ids.items[i].text : "");
    }
    text_add(&line, "]");
    return keep_memory(s, line.data);
}

/* Whether the identifiers are this one and no other. */
static bool only_id(kmip_id_list ids, const char *id)
{
    return ids.count == 1 && ids.items[0].text != NULL && strcmp(ids.items[0].text, id) == 0;
}

/* Whether the two lists have the same identifiers, in any order. */
static bool same_ids(kmip_id_list found, kmip_id_list expected)
{
    bool same = found.count == expected.count;
    for (size_t i = 0; i < expected.count && same; i++) {
        bool there = false;
        for (size_t j = 0; j < found.count && !there; j++) {
            there = found.items[j].text != NULL &&
                    strcmp(found.items[j].text, expected.items[i].text) == 0;
        }
        same = there;
    }
    return same;
}

/* An item that may be absent, as Rust prints an Option: Some(...) or None. */
static const char *maybe_line(session *s, const kmip_item *item)
{
    return item == NULL ? "None" : keep_format(s, "Some(%s)", item_line(s, item));
}

const char *maybe_enum(session *s, uint32_t tag, uint32_t value)
{
    return value == 0 ? "None" : keep_format(s, "Some(%s)", enum_name(s, tag, value));
}

/* Whether the items are this one and no other. */
static bool only_item(item_array items, const kmip_item *item)
{
    return items.count == 1 && item_equal(items.items[0], item);
}

kmip_item *gcm(session *s)
{
    return kit_mode(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_AES, KMIP_BLOCK_CIPHER_MODE_GCM, 0);
}

kmip_item *gcm_random_iv(session *s)
{
    static const bool random_iv = true;
    static const int32_t tag_length = 16;
    const crypto_parameters parameters = {
        .block_cipher_mode = KMIP_BLOCK_CIPHER_MODE_GCM,
        .cryptographic_algorithm = KMIP_CRYPTOGRAPHIC_ALGORITHM_AES,
        .random_iv = &random_iv,
        .tag_length = &tag_length,
    };
    return kit_parameters(s, &parameters);
}

bool create_aes(session *s, int32_t bits, const char *name, kmip_item *extra, const char **id)
{
    kmip_attributes *attributes = keep_attributes(s);
    kmip_attributes_add_enumeration(attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                    KMIP_CRYPTOGRAPHIC_ALGORITHM_AES);
    kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, bits);
    if (name != NULL) {
        kmip_attributes_add_name(attributes, name, 0);
    }
    kmip_attributes_add_mask(attributes, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK, CIPHER_USAGE);
    if (extra != NULL) {
        kmip_attributes_add_item(attributes, extra);
    }
    kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
    request.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    request.attributes = attributes;
    kmip_create_response created = KMIP_CREATE_RESPONSE_INIT;
    if (!GO(s, "Create", kmip_create, &request, &created)) {
        return false;
    }
    track(s, created.unique_identifier.text);
    *id = created.unique_identifier.text;
    return true;
}

bool query(session *s, const char *step, const uint32_t *functions, size_t count,
           kmip_query_response *answer)
{
    kmip_query_request request = KMIP_QUERY_REQUEST_INIT;
    request.query_functions.items = functions;
    request.query_functions.count = count;
    return GO(s, step, kmip_query, &request, answer);
}

/* ---- Discover Versions, Query, Ping, Log ---------------------------------------- */

/* "2.1" for a Protocol Version structure; kept by the session. */
static const char *protocol_version_label(session *s, const kmip_item *version)
{
    int32_t major = 0, minor = 0;
    kmip_item_get_integer(kmip_item_child(version, KMIP_TAG_PROTOCOL_VERSION_MAJOR), &major);
    kmip_item_get_integer(kmip_item_child(version, KMIP_TAG_PROTOCOL_VERSION_MINOR), &minor);
    return keep_format(s, "%d.%d", (int)major, (int)minor);
}

static bool discover_without_list(session *s, const void *argument)
{
    (void)argument;
    kmip_discover_versions_request request = KMIP_DISCOVER_VERSIONS_REQUEST_INIT;
    kmip_discover_versions_response answer = KMIP_DISCOVER_VERSIONS_RESPONSE_INIT;
    if (!GO(s, "Discover Versions", kmip_discover_versions, &request, &answer)) {
        return false;
    }
    const char *version = version_label(session_version(s));
    strings listed = {0};
    bool among = false;
    for (size_t i = 0; i < answer.protocol_versions.count; i++) {
        const char *label = protocol_version_label(s, answer.protocol_versions.items[i]);
        strings_add(&listed, label);
        among = among || strcmp(label, version) == 0;
    }
    const char *plain = joined(s, &listed, ", ");
    const char *debug = quoted(s, &listed);
    strings_free(&listed);
    note(s, "versions: %s", plain);
    return ensure(s, among, "%s is not among %s", version, debug);
}

/* Protocol Versions as Rust prints a list of pairs: [(2, 1), (2, 0)]. With
 * `spoken`, only those the library speaks. Kept by the session. */
static const char *version_pairs(session *s, kmip_item_list versions, bool spoken)
{
    text line = {0};
    text_add(&line, "[");
    for (size_t i = 0; i < versions.count; i++) {
        const kmip_item *version = versions.items[i];
        if (spoken && version_from_label(protocol_version_label(s, version)) == 0) {
            continue;
        }
        int32_t major = 0, minor = 0;
        kmip_item_get_integer(kmip_item_child(version, KMIP_TAG_PROTOCOL_VERSION_MAJOR), &major);
        kmip_item_get_integer(kmip_item_child(version, KMIP_TAG_PROTOCOL_VERSION_MINOR), &minor);
        text_addf(&line, "%s(%d, %d)", line.length > 1 ? ", " : "", (int)major, (int)minor);
    }
    text_add(&line, "]");
    return keep_memory(s, line.data);
}

static bool discover_with_list(session *s, const void *argument)
{
    (void)argument;
    /* Every version the library speaks, the newest first. */
    const kmip_item *versions[VERSION_COUNT];
    for (size_t i = 0; i < VERSION_COUNT; i++) {
        int major = 0, minor = 0;
        sscanf(version_label(ALL_VERSIONS[VERSION_COUNT - 1 - i]), "%d.%d", &major, &minor);
        kmip_item *version = keep_item(s, kmip_item_structure(KMIP_TAG_PROTOCOL_VERSION));
        kmip_item_add(version, kmip_item_integer(KMIP_TAG_PROTOCOL_VERSION_MAJOR, major));
        kmip_item_add(version, kmip_item_integer(KMIP_TAG_PROTOCOL_VERSION_MINOR, minor));
        versions[i] = version;
    }
    kmip_discover_versions_request request = KMIP_DISCOVER_VERSIONS_REQUEST_INIT;
    request.protocol_versions.items = versions;
    request.protocol_versions.count = VERSION_COUNT;
    kmip_discover_versions_response answer = KMIP_DISCOVER_VERSIONS_RESPONSE_INIT;
    if (!GO(s, "Discover Versions", kmip_discover_versions, &request, &answer)) {
        return false;
    }
    const char *listed = version_pairs(s, answer.protocol_versions, false);
    /* Those of the list the server also says it has without one. */
    kmip_discover_versions_request without = KMIP_DISCOVER_VERSIONS_REQUEST_INIT;
    kmip_discover_versions_response all = KMIP_DISCOVER_VERSIONS_RESPONSE_INIT;
    if (!GO(s, "Discover Versions", kmip_discover_versions, &without, &all)) {
        return false;
    }
    const char *shared = version_pairs(s, all.protocol_versions, true);
    return ensure(s, answer.protocol_versions.count > 0 && strcmp(listed, shared) == 0,
                  "the server answered %s, expected the versions shared: %s", listed, shared);
}

static bool query_main(session *s, const void *argument)
{
    (void)argument;
    static const uint32_t functions[] = {
        KMIP_QUERY_FUNCTION_QUERY_OPERATIONS,
        KMIP_QUERY_FUNCTION_QUERY_OBJECTS,
        KMIP_QUERY_FUNCTION_QUERY_SERVER_INFORMATION,
    };
    kmip_query_response answer = KMIP_QUERY_RESPONSE_INIT;
    if (!query(s, "Query", functions, sizeof functions / sizeof functions[0], &answer)) {
        return false;
    }
    strings names = {0};
    for (size_t i = 0; i < answer.operations.count; i++) {
        strings_add(&names, enum_name(s, KMIP_TAG_OPERATION, answer.operations.items[i]));
    }
    note(s, "operations: %s", joined(s, &names, ", "));
    strings_free(&names);
    for (size_t i = 0; i < answer.object_types.count; i++) {
        strings_add(&names, enum_name(s, KMIP_TAG_OBJECT_TYPE, answer.object_types.items[i]));
    }
    note(s, "object types: %s", joined(s, &names, ", "));
    strings_free(&names);
    if (answer.vendor_identification != NULL) {
        note(s, "vendor: Some(\"%s\")", answer.vendor_identification);
    } else {
        note(s, "vendor: None");
    }
    return ensure(s, answer.operations.count > 0, "no operations") &&
           ensure(s, answer.object_types.count > 0, "no object types") &&
           ensure(s, answer.server_information != NULL, "no Server Information");
}

/* One of the other things Query can be asked, and the base object its
 * answer carries (NULL: none of the catalogue). */
typedef struct query_function {
    uint32_t function;
    const char *label;
    const char *base_object;
} query_function;

static const query_function OTHER_QUERIES[] = {
    {KMIP_QUERY_FUNCTION_QUERY_APPLICATION_NAMESPACES, "Query Application Namespaces", NULL},
    {KMIP_QUERY_FUNCTION_QUERY_EXTENSION_LIST, "Query Extension List", "Extension Information"},
    {KMIP_QUERY_FUNCTION_QUERY_EXTENSION_MAP, "Query Extension Map", "Extension Information"},
    {KMIP_QUERY_FUNCTION_QUERY_ATTESTATION_TYPES, "Query Attestation Types", NULL},
    {KMIP_QUERY_FUNCTION_QUERY_RNGS, "Query RNGs", "RNG Parameters"},
    {KMIP_QUERY_FUNCTION_QUERY_VALIDATIONS, "Query Validations", "Validation Information"},
    {KMIP_QUERY_FUNCTION_QUERY_PROFILES, "Query Profiles", "Profile Information"},
    {KMIP_QUERY_FUNCTION_QUERY_CAPABILITIES, "Query Capabilities", "Capability Information"},
    {KMIP_QUERY_FUNCTION_QUERY_CLIENT_REGISTRATION_METHODS, "Query Client Registration Methods",
     NULL},
    {KMIP_QUERY_FUNCTION_QUERY_DEFAULTS_INFORMATION, "Query Defaults Information", NULL},
    {KMIP_QUERY_FUNCTION_QUERY_STORAGE_PROTECTION_MASKS, "Query Storage Protection Masks", NULL},
};

static bool query_other(session *s, const void *argument)
{
    const query_function *asked = argument;
    kmip_query_response answer = KMIP_QUERY_RESPONSE_INIT;
    return query(s, "Query", &asked->function, 1, &answer);
}

static bool query_base_object(session *s, const void *argument)
{
    const query_function *asked = argument;
    kmip_query_response answer = KMIP_QUERY_RESPONSE_INIT;
    if (!query(s, "Query", &asked->function, 1, &answer)) {
        return false;
    }
    size_t count;
    switch (asked->function) {
    case KMIP_QUERY_FUNCTION_QUERY_EXTENSION_LIST:
    case KMIP_QUERY_FUNCTION_QUERY_EXTENSION_MAP:
        count = answer.extension_information.count;
        break;
    case KMIP_QUERY_FUNCTION_QUERY_RNGS:
        count = answer.rng_parameters.count;
        break;
    case KMIP_QUERY_FUNCTION_QUERY_VALIDATIONS:
        count = answer.validation_information.count;
        break;
    case KMIP_QUERY_FUNCTION_QUERY_PROFILES:
        count = answer.profile_information.count;
        break;
    default:
        count = answer.capability_information.count;
        break;
    }
    /* It has none to tell of, which is an answer. */
    return count > 0 ||
           fail_not_run(s, keep_format(s, "the server offers no %s", asked->base_object));
}

static bool ping_plain(session *s, const void *argument)
{
    (void)argument;
    kmip_ping_request request = KMIP_PING_REQUEST_INIT;
    kmip_ping_response answer = KMIP_PING_RESPONSE_INIT;
    return GO(s, "Ping", kmip_ping, &request, &answer);
}

static bool log_message(session *s, const void *argument)
{
    (void)argument;
    kmip_log_request request = KMIP_LOG_REQUEST_INIT;
    request.log_message = "kmipkit-interop: a line for the server's log";
    kmip_log_response answer = KMIP_LOG_RESPONSE_INIT;
    return GO(s, "Log", kmip_log, &request, &answer);
}

static void discovery(session *s)
{
    /* [operations/discover-versions/without-a-list]
     * The server says every version it has, and that of this connection is one of them.
     * KMIP: Discover Versions (6.1.16 in 2.0 and 2.1, 6.1.21 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="DiscoverVersions"/>
     *   <RequestPayload/> */
    check(s, OP, "Discover Versions", "without a list",
          "Discover Versions with no Protocol Version", discover_without_list, NULL);
    /* [operations/discover-versions/with-the-client-s-list]
     * Asked for three versions, the server answers with those of the three that it has, in its
     * order of preference, and no other.
     * KMIP: Discover Versions (6.1.16 in 2.0 and 2.1, 6.1.21 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="DiscoverVersions"/>
     *   <RequestPayload>
     *     <ProtocolVersion>
     *       <ProtocolVersionMajor type="Integer" value="3"/>
     *       <ProtocolVersionMinor type="Integer" value="0"/>
     *     </ProtocolVersion>
     *     <ProtocolVersion>
     *       <ProtocolVersionMajor type="Integer" value="2"/>
     *       <ProtocolVersionMinor type="Integer" value="1"/>
     *     </ProtocolVersion>
     *     <ProtocolVersion>
     *       <ProtocolVersionMajor type="Integer" value="2"/>
     *       <ProtocolVersionMinor type="Integer" value="0"/>
     *     </ProtocolVersion>
     *   </RequestPayload> */
    check(s, OP, "Discover Versions", "with the client's list",
          "Discover Versions with Protocol Version 3.0, 2.1, 2.0", discover_with_list, NULL);

    /* [operations/query/operations-objects-server]
     * The server says its operations, its types of object and who it is: none of the three may be
     * missing.
     * It makes 2 checks: Query | Server Information.
     * KMIP: Query (6.1.37 in 2.0, 6.1.40 in 2.1, 6.1.47 in 3.0); Server Information (7.31 in 2.0,
     * 7.37 in 2.1, 7.38 in 3.0).
     * It sends, in KMIP 2.1, for Query:
     *   <Operation type="Enumeration" value="Query"/>
     *   <RequestPayload>
     *     <QueryFunction type="Enumeration" value="QueryOperations"/>
     *     <QueryFunction type="Enumeration" value="QueryObjects"/>
     *     <QueryFunction type="Enumeration" value="QueryServerInformation"/>
     *   </RequestPayload> */
    check(s, OP, "Query", "operations, objects, server information",
          "Query with Query Operations, Query Objects, Query Server Information", query_main,
          NULL);
    also(s, AREA_BASE_OBJECT, "Server Information");

    for (size_t i = 0; i < sizeof OTHER_QUERIES / sizeof OTHER_QUERIES[0]; i++) {
        const query_function *asked = &OTHER_QUERIES[i];
        char *sent = format_text("Query with %s", asked->label);
        /* The operation works when the server answers; the base object
         * counts as supported only if the answer carries it. */
        /* [operations/query/other-functions]
         * The server answers each of the other functions of Query. What it answers is looked at in
         * the base objects.
         * It makes 11 checks: Query Application Namespaces | Query Extension List | Query Extension
         * Map | Query Attestation Types | and more.
         * KMIP: Query (6.1.37 in 2.0, 6.1.40 in 2.1, 6.1.47 in 3.0).
         * It sends, in KMIP 2.1, for Query Application Namespaces (in the others change
         * QueryFunction):
         *   <Operation type="Enumeration" value="Query"/>
         *   <RequestPayload>
         *     <QueryFunction type="Enumeration" value="QueryApplicationNamespaces"/>
         *   </RequestPayload> */
        check(s, OP, "Query", asked->label, sent, query_other, asked);
        if (asked->base_object != NULL) {
            char *variant = format_text("returned by %s", asked->label);
            /* [base-objects/of-query]
             * The answer to that function has the structure it asks for. One of a server that has
             * nothing to tell of is not run, and is no failure.
             * It makes 6 checks: Extension Information: returned by Query Extension List |
             * Extension Information: returned by Query Extension Map | RNG Parameters: returned by
             * Query RNGs | Validation Information: returned by Query Validations | and more.
             * KMIP: Query (6.1.37 in 2.0, 6.1.40 in 2.1, 6.1.47 in 3.0).
             * It sends, in KMIP 2.1, for RNG Parameters: returned by Query RNGs:
             *   <Operation type="Enumeration" value="Query"/>
             *   <RequestPayload>
             *     <QueryFunction type="Enumeration" value="QueryRNGs"/>
             *   </RequestPayload> */
            check(s, AREA_BASE_OBJECT, asked->base_object, variant, sent, query_base_object,
                  asked);
            free(variant);
        }
        free(sent);
    }

    /* [operations/ping/plain]
     * The server answers a request that has nothing in it.
     * KMIP: Ping (6.1.36 in 2.1, 6.1.43 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Ping"/>
     *   <RequestPayload/> */
    check(s, OP, "Ping", "plain", "Ping", ping_plain, NULL);
    /* [operations/log/a-message]
     * The server takes a line for its log.
     * KMIP: Log (6.1.28 in 2.0, 6.1.29 in 2.1, 6.1.35 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Log"/>
     *   <RequestPayload>
     *     <LogMessage type="TextString" value="kmipkit-interop: a line for the server's log"/>
     *   </RequestPayload> */
    check(s, OP, "Log", "a message", "Log with a Log Message", log_message, NULL);
}

/* ---- Create, Activate, Revoke, Destroy, Locate, Check ---------------------------- */

static bool create_aes_256(session *s, const void *argument)
{
    (void)argument;
    const char *id = NULL;
    kmip_bytes key;
    if (!kit_create_aes(s, 256, CIPHER_USAGE, &id) || !kit_get_bytes(s, id, &key)) {
        return false;
    }
    if (!ensure(s, key.len == 32, "the key has %zu bytes", key.len)) {
        return false;
    }
    return kit_expect_state(s, id, KMIP_STATE_PRE_ACTIVE);
}

/* Get of a key that was revoked: `argument` says with which reason. */
typedef struct revoked_get {
    uint32_t reason;
    uint32_t state;
} revoked_get;

static const revoked_get GET_DEACTIVATED = {KMIP_REVOCATION_REASON_CODE_CESSATION_OF_OPERATION,
                                            KMIP_STATE_DEACTIVATED};
static const revoked_get GET_COMPROMISED = {KMIP_REVOCATION_REASON_CODE_KEY_COMPROMISE,
                                            KMIP_STATE_COMPROMISED};

/* Leaves the key as `how` says: KMIP 3.0 has Deactivate for what is no compromise. */
static bool stop_key(session *s, const char *id, const revoked_get *how)
{
    if (how->state != KMIP_STATE_DEACTIVATED || session_version(s) < KMIP_VERSION_3_0) {
        return kit_revoke(s, id, how->reason);
    }
    kmip_deactivate_request request = KMIP_DEACTIVATE_REQUEST_INIT;
    request.unique_identifier.text = id;
    kmip_deactivate_response answer = KMIP_DEACTIVATE_RESPONSE_INIT;
    return GO(s, "Deactivate", kmip_deactivate, &request, &answer);
}

static bool get_revoked(session *s, const void *argument)
{
    const revoked_get *how = argument;
    const char *id = NULL;
    kmip_bytes key;
    if (!kit_active_aes(s, 256, CIPHER_USAGE, &id) || !stop_key(s, id, how) ||
        !kit_expect_state(s, id, how->state) || !kit_get_bytes(s, id, &key)) {
        return false;
    }
    return ensure(s, key.len == 32, "the key has %zu bytes", key.len);
}

static bool activate_pre_active(session *s, const void *argument)
{
    (void)argument;
    const char *id = NULL;
    return kit_create_aes(s, 256, CIPHER_USAGE, &id) && kit_activate(s, id) &&
           kit_expect_state(s, id, KMIP_STATE_ACTIVE);
}

static bool revoke_cessation(session *s, const void *argument)
{
    (void)argument;
    const char *id = NULL;
    return kit_active_aes(s, 256, CIPHER_USAGE, &id) &&
           kit_revoke(s, id, KMIP_REVOCATION_REASON_CODE_CESSATION_OF_OPERATION) &&
           /* KMIP 3.0 (6.1.51): Compromised, whatever the reason is. */
           kit_expect_state(s, id,
                            session_version(s) >= KMIP_VERSION_3_0 ? KMIP_STATE_COMPROMISED
                                                                   : KMIP_STATE_DEACTIVATED);
}

static bool revoke_compromise_date(session *s, const void *argument)
{
    (void)argument;
    const char *id = NULL;
    if (!kit_active_aes(s, 256, CIPHER_USAGE, &id)) {
        return false;
    }
    /* The reason alone, with no message. */
    kmip_item *reason = keep_item(s, kmip_item_structure(KMIP_TAG_REVOCATION_REASON));
    kmip_item_add(reason, kmip_item_enumeration(KMIP_TAG_REVOCATION_REASON_CODE,
                                                KMIP_REVOCATION_REASON_CODE_KEY_COMPROMISE));
    kmip_revoke_request request = KMIP_REVOKE_REQUEST_INIT;
    request.unique_identifier.text = id;
    request.revocation_reason = reason;
    request.compromise_occurrence_date = &(int64_t){1700000000};
    kmip_revoke_response revoked = KMIP_REVOKE_RESPONSE_INIT;
    if (!GO(s, "Revoke", kmip_revoke, &request, &revoked)) {
        return false;
    }
    return kit_expect_state(s, id, KMIP_STATE_COMPROMISED);
}

/* Destroy. */
static bool destroy(session *s, const char *id)
{
    kmip_destroy_request request = KMIP_DESTROY_REQUEST_INIT;
    request.unique_identifier.text = id;
    kmip_destroy_response destroyed = KMIP_DESTROY_RESPONSE_INIT;
    return GO(s, "Destroy", kmip_destroy, &request, &destroyed);
}

static bool destroy_pre_active(session *s, const void *argument)
{
    (void)argument;
    const char *id = NULL;
    kmip_bytes key;
    /* Without this Get, a server that refuses every Get would pass. */
    if (!kit_create_aes(s, 256, CIPHER_USAGE, &id) || !kit_get_bytes(s, id, &key) ||
        !destroy(s, id)) {
        return false;
    }
    const kmip_item *object = NULL;
    if (kit_get(s, id, &object)) {
        return fail_wrong(s, "Get returns the key after Destroy");
    }
    if (!was_refused(s)) {
        return false;
    }
    note(s, "Get after Destroy: %s", refusal_reason(s));
    forgive(s);

    uint32_t state = 0;
    if (kit_state(s, id, &state)) {
        return ensure(s, state == KMIP_STATE_DESTROYED, "the State after Destroy is %s",
                      enum_name(s, KMIP_TAG_STATE, state));
    }
    /* A server may forget a destroyed object altogether, and says so. */
    if (!was_gone(s)) {
        return false;
    }
    note(s, "Get Attributes after Destroy: %s", refusal_reason(s));
    forgive(s);
    return true;
}

static bool destroy_active(session *s, const void *argument)
{
    (void)argument;
    const char *id = NULL;
    if (!kit_active_aes(s, 256, CIPHER_USAGE, &id)) {
        return false;
    }
    if (destroy(s, id)) {
        return fail_wrong(s, "an Active key was destroyed");
    }
    if (!was_refused(s)) {
        return false;
    }
    note(s, "refused with %s", refusal_reason(s));
    forgive(s);
    return true;
}

bool locate(session *s, const kmip_attributes *attributes, const int32_t *maximum_items,
            const int32_t *offset_items, kmip_locate_response *found)
{
    kmip_locate_request request = KMIP_LOCATE_REQUEST_INIT;
    request.maximum_items = maximum_items;
    request.offset_items = offset_items;
    request.attributes = attributes;
    return GO(s, "Locate", kmip_locate, &request, found);
}

/* A list of attributes that starts with this Name. */
static kmip_attributes *named(session *s, const char *name)
{
    kmip_attributes *attributes = keep_attributes(s);
    kmip_attributes_add_name(attributes, name, 0);
    return attributes;
}

static bool locate_by_name(session *s, const void *argument)
{
    (void)argument;
    const char *name = new_name(s);
    const char *id = NULL;
    kmip_locate_response found = KMIP_LOCATE_RESPONSE_INIT;
    if (!create_aes(s, 128, name, NULL, &id) || !locate(s, named(s, name), NULL, NULL, &found)) {
        return false;
    }
    return ensure(s, only_id(found.unique_identifiers, id), "Locate found %s, expected [%s]",
                  ids_line(s, found.unique_identifiers), id);
}

static bool locate_by_several(session *s, const void *argument)
{
    (void)argument;
    const char *name = new_name(s);
    const char *id = NULL;
    if (!create_aes(s, 192, name, NULL, &id)) {
        return false;
    }
    kmip_attributes *all = named(s, name);
    kmip_attributes_add_enumeration(all, KMIP_TAG_OBJECT_TYPE, KMIP_OBJECT_TYPE_SYMMETRIC_KEY);
    kmip_attributes_add_enumeration(all, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                    KMIP_CRYPTOGRAPHIC_ALGORITHM_AES);
    kmip_attributes_add_integer(all, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 192);
    kmip_locate_response found = KMIP_LOCATE_RESPONSE_INIT;
    if (!locate(s, all, NULL, NULL, &found)) {
        return false;
    }
    if (!ensure(s, only_id(found.unique_identifiers, id), "Locate found %s, expected [%s]",
                ids_line(s, found.unique_identifiers), id)) {
        return false;
    }
    const kmip_item *others[] = {
        keep_item(s, kmip_item_enumeration(KMIP_TAG_OBJECT_TYPE, KMIP_OBJECT_TYPE_SECRET_DATA)),
        keep_item(s, kmip_item_enumeration(KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                           KMIP_CRYPTOGRAPHIC_ALGORITHM_3DES)),
        keep_item(s, kmip_item_integer(KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256)),
    };
    for (size_t i = 0; i < sizeof others / sizeof others[0]; i++) {
        kmip_attributes *other = named(s, name);
        kmip_attributes_add_item(other, kmip_item_clone(others[i]));
        kmip_locate_response none = KMIP_LOCATE_RESPONSE_INIT;
        if (!locate(s, other, NULL, NULL, &none) ||
            !ensure(s, none.unique_identifiers.count == 0, "Locate with %s still found %s",
                    item_line(s, others[i]), ids_line(s, none.unique_identifiers))) {
            return false;
        }
    }
    return true;
}

/* The Application Specific Information that marks the keys of locate_pages(). */
static kmip_item *paging_mark(const char *namespace_)
{
    kmip_item *mark = kmip_item_structure(KMIP_TAG_APPLICATION_SPECIFIC_INFORMATION);
    kmip_item_add(mark, kmip_item_text(KMIP_TAG_APPLICATION_NAMESPACE, namespace_));
    kmip_item_add(mark, kmip_item_text(KMIP_TAG_APPLICATION_DATA, "paging"));
    return mark;
}

static bool locate_pages(session *s, const void *argument)
{
    (void)argument;
    /* What marks the three keys is an attribute a client makes up and every
     * version has. An Object Group, which this used, is on some servers a
     * group somebody has to create first. */
    const char *namespace_ = new_name(s);
    kmip_id made[3];
    for (int i = 0; i < 3; i++) {
        const char *id = NULL;
        if (!create_aes(s, 128, NULL, paging_mark(namespace_), &id)) {
            return false;
        }
        made[i] = id_of(id);
    }
    const kmip_id_list ids = {made, 3};
    kmip_attributes *by_group = keep_attributes(s);
    kmip_attributes_add_item(by_group, paging_mark(namespace_));

    kmip_locate_response all = KMIP_LOCATE_RESPONSE_INIT;
    if (!locate(s, by_group, NULL, NULL, &all)) {
        return false;
    }
    if (!ensure(s, same_ids(all.unique_identifiers, ids),
                "Locate (the attribute) found %s, expected %s",
                ids_line(s, all.unique_identifiers), ids_line(s, ids))) {
        return false;
    }
    kmip_locate_response first = KMIP_LOCATE_RESPONSE_INIT;
    if (!locate(s, by_group, &(int32_t){2}, NULL, &first)) {
        return false;
    }
    if (!ensure(s, first.unique_identifiers.count == 2, "Maximum Items 2 returned %zu",
                first.unique_identifiers.count)) {
        return false;
    }
    if (first.located_items != NULL) {
        note(s, "Located Items: Some(%d)", (int)*first.located_items);
    } else {
        note(s, "Located Items: None");
    }
    kmip_locate_response rest = KMIP_LOCATE_RESPONSE_INIT;
    if (!locate(s, by_group, &(int32_t){2}, &(int32_t){2}, &rest)) {
        return false;
    }
    if (!ensure(s, rest.unique_identifiers.count == 1, "Offset Items 2 returned %zu",
                rest.unique_identifiers.count)) {
        return false;
    }
    const kmip_id both[3] = {first.unique_identifiers.items[0], first.unique_identifiers.items[1],
                             rest.unique_identifiers.items[0]};
    const kmip_id_list pages = {both, 3};
    return ensure(s, same_ids(pages, ids), "the two pages are %s, expected %s",
                  ids_line(s, pages), ids_line(s, ids));
}

static bool locate_server_limit(session *s, const void *argument)
{
    (void)argument;
    kmip_attributes *any = keep_attributes(s);
    kmip_locate_response all = KMIP_LOCATE_RESPONSE_INIT;
    if (!locate(s, any, NULL, NULL, &all)) {
        return false;
    }
    size_t returned = all.unique_identifiers.count;
    if (all.located_items == NULL) {
        note(s, "%zu identifiers, without Located Items: a limit of the server cannot be seen",
             returned);
        return true;
    }
    if (!ensure(s, *all.located_items >= 0, "Located Items is %d", (int)*all.located_items)) {
        return false;
    }
    size_t located = (size_t)*all.located_items;
    if (!ensure(s, located >= returned, "Located Items is %zu, and %zu identifiers came back",
                located, returned)) {
        return false;
    }
    if (located == returned) {
        note(s, "every object came back: %zu", returned);
        return true;
    }
    note(s, "without Maximum Items the server returns %zu of %zu (Located Items)", returned,
         located);
    int32_t offset = returned > INT32_MAX ? INT32_MAX : (int32_t)returned;
    kmip_locate_response next = KMIP_LOCATE_RESPONSE_INIT;
    if (!locate(s, any, NULL, &offset, &next)) {
        return false;
    }
    if (!ensure(s, next.unique_identifiers.count > 0, "Offset Items %zu returned nothing, of %zu",
                returned, located)) {
        return false;
    }
    bool repeated = false;
    for (size_t i = 0; i < next.unique_identifiers.count && !repeated; i++) {
        const char *one = next.unique_identifiers.items[i].text;
        for (size_t j = 0; one != NULL && j < returned && !repeated; j++) {
            const char *seen = all.unique_identifiers.items[j].text;
            repeated = seen != NULL && strcmp(one, seen) == 0;
        }
    }
    return ensure(s, !repeated, "Offset Items returned identifiers of the first answer");
}

static bool locate_by_state(session *s, const void *argument)
{
    (void)argument;
    const char *name = new_name(s);
    const char *id = NULL;
    if (!create_aes(s, 128, name, NULL, &id) || !kit_activate(s, id)) {
        return false;
    }
    kmip_attributes *in_active = named(s, name);
    kmip_attributes_add_enumeration(in_active, KMIP_TAG_STATE, KMIP_STATE_ACTIVE);
    kmip_locate_response active = KMIP_LOCATE_RESPONSE_INIT;
    if (!locate(s, in_active, NULL, NULL, &active)) {
        return false;
    }
    if (!ensure(s, only_id(active.unique_identifiers, id), "Locate (Active) found %s",
                ids_line(s, active.unique_identifiers))) {
        return false;
    }
    kmip_attributes *in_pre_active = named(s, name);
    kmip_attributes_add_enumeration(in_pre_active, KMIP_TAG_STATE, KMIP_STATE_PRE_ACTIVE);
    kmip_locate_response pre = KMIP_LOCATE_RESPONSE_INIT;
    if (!locate(s, in_pre_active, NULL, NULL, &pre)) {
        return false;
    }
    return ensure(s, pre.unique_identifiers.count == 0, "Locate (Pre-Active) found %s",
                  ids_line(s, pre.unique_identifiers));
}

static bool check_usage_mask(session *s, const void *argument)
{
    (void)argument;
    const char *id = NULL;
    if (!kit_active_aes(s, 256, CIPHER_USAGE, &id)) {
        return false;
    }
    kmip_check_request request = KMIP_CHECK_REQUEST_INIT;
    request.unique_identifier.text = id;
    request.cryptographic_usage_mask = &(uint32_t){KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT};
    kmip_check_response allowed = KMIP_CHECK_RESPONSE_INIT;
    if (!GO(s, "Check", kmip_check, &request, &allowed)) {
        return false;
    }
    const char *answered = allowed.unique_identifier.text;
    if (!ensure(s, answered != NULL && strcmp(answered, id) == 0, "Check answered for %s",
                answered != NULL ? answered : "")) {
        return false;
    }
    /* KMIP 2.1 §6.1.8: if the client may not use the object so, the server
     * does not return the Unique Identifier, and returns the attribute that
     * caused the denial. */
    request.cryptographic_usage_mask = &(uint32_t){KMIP_CRYPTOGRAPHIC_USAGE_MASK_SIGN};
    kmip_check_response answer = KMIP_CHECK_RESPONSE_INIT;
    if (GO(s, "Check", kmip_check, &request, &answer)) {
        if (answer.cryptographic_usage_mask != NULL) {
            const char *bits =
                keep_string(s, kmip_mask_describe(KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK,
                                                  *answer.cryptographic_usage_mask));
            note(s, "Check (Sign) on an Encrypt|Decrypt key succeeded, returning mask Some(%s)",
                 bits != NULL ? bits : "");
        } else {
            note(s, "Check (Sign) on an Encrypt|Decrypt key succeeded, returning mask None");
        }
        return ensure(s,
                      answer.unique_identifier.kind == KMIP_ID_TEXT &&
                          answer.unique_identifier.text == NULL &&
                          answer.cryptographic_usage_mask != NULL,
                      "Check allows Sign on a key that cannot sign");
    }
    if (!was_refused(s)) {
        return false;
    }
    note(s, "Check (Sign) refused with %s", refusal_reason(s));
    forgive(s);
    return true;
}

static void life_cycle(session *s)
{
    /* [operations/create/aes-256-symmetric-key]
     * The server makes an AES key: Get gives 32 bytes, and its State is Pre-Active because no
     * Activation Date was asked for.
     * KMIP: Create (6.1.8); State (4.50 in 2.0, 4.57 in 2.1, 4.67 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Create"/>
     *   <RequestPayload>
     *     <ObjectType type="Enumeration" value="SymmetricKey"/>
     *     <Attributes>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <CryptographicLength type="Integer" value="256"/>
     *       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
     *       <Name>
     *         <NameValue type="TextString" value="$NAME_0"/>
     *         <NameType type="Enumeration" value="UninterpretedTextString"/>
     *       </Name>
     *     </Attributes>
     *   </RequestPayload> */
    check(s, OP, "Create", "AES-256 symmetric key",
          "Create (Symmetric Key, AES, 256, Encrypt|Decrypt, Name); Get; Get Attributes (State)",
          create_aes_256, NULL);

    /* [operations/get/a-deactivated-key]
     * The server still gives a key that is Deactivated: somebody may have to decrypt what it
     * encrypted.
     * KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); State (4.50 in 2.0, 4.57 in 2.1, 4.67 in
     * 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Get"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *   </RequestPayload> */
    check(s, OP, "Get", "a Deactivated key",
          "Create; Activate; Revoke (Cessation of Operation), or Deactivate in KMIP 3.0; Get", get_revoked,
          &GET_DEACTIVATED);
    /* [operations/get/a-compromised-key]
     * The server still gives a key that is Compromised: somebody may have to decrypt what it
     * encrypted.
     * KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); State (4.50 in 2.0, 4.57 in 2.1, 4.67 in
     * 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Get"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *   </RequestPayload> */
    check(s, OP, "Get", "a Compromised key", "Create; Activate; Revoke (Key Compromise); Get",
          get_revoked, &GET_COMPROMISED);

    /* [operations/activate/a-pre-active-key]
     * A key that is Pre-Active is Active after it.
     * KMIP: Activate (6.1.1); State (4.50 in 2.0, 4.57 in 2.1, 4.67 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Activate"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *   </RequestPayload> */
    check(s, OP, "Activate", "a Pre-Active key", "Create; Activate; Get Attributes (State)",
          activate_pre_active, NULL);

    /* [operations/revoke/cessation-of-operation]
     * An Active key that is revoked because it is no longer used stops being Active: it is
     * Deactivated in KMIP 2.x, and Compromised in 3.0, which has Deactivate for the other.
     * KMIP: Revoke (6.1.40 in 2.0, 6.1.44 in 2.1, 6.1.51 in 3.0); Revocation Reason (4.47 in 2.0
     * and 2.1, 4.53 in 3.0); State (4.50 in 2.0, 4.57 in 2.1, 4.67 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Revoke"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <RevocationReason>
     *       <RevocationReasonCode type="Enumeration" value="CessationOfOperation"/>
     *       <RevocationMessage type="TextString" value="kmipkit interoperability test"/>
     *     </RevocationReason>
     *   </RequestPayload> */
    check(s, OP, "Revoke", "Cessation of Operation",
          "Create; Activate; Revoke (Cessation of Operation); Get Attributes (State)",
          revoke_cessation, NULL);
    /* [operations/revoke/key-compromise-with-a-compromise]
     * An Active key that is revoked because somebody else may have it is Compromised, and the
     * server takes the date since when.
     * KMIP: Revoke (6.1.40 in 2.0, 6.1.44 in 2.1, 6.1.51 in 3.0); Compromise Occurrence Date
     * (4.11); State (4.50 in 2.0, 4.57 in 2.1, 4.67 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Revoke"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <RevocationReason>
     *       <RevocationReasonCode type="Enumeration" value="KeyCompromise"/>
     *     </RevocationReason>
     *     <CompromiseOccurrenceDate type="DateTime" value="2023-11-14T22:13:20+00:00"/>
     *   </RequestPayload> */
    check(s, OP, "Revoke", "Key Compromise with a Compromise Occurrence Date",
          "Create; Activate; Revoke (Key Compromise, Compromise Occurrence Date); Get Attributes "
          "(State)",
          revoke_compromise_date, NULL);

    /* [operations/destroy/a-pre-active-key]
     * After it, Get of the key fails; if the server still has its record, the State is Destroyed.
     * KMIP: Destroy (6.1.15 in 2.0 and 2.1, 6.1.20 in 3.0); State (4.50 in 2.0, 4.57 in 2.1, 4.67
     * in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Destroy"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *   </RequestPayload> */
    check(s, OP, "Destroy", "a Pre-Active key",
          "Create; Get; Destroy; Get (must fail); Get Attributes (State)", destroy_pre_active,
          NULL);
    /* [operations/destroy/an-active-key-is-refused]
     * An Active key cannot be destroyed: the server refuses. That is what passes.
     * KMIP: Destroy (6.1.15 in 2.0 and 2.1, 6.1.20 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Destroy"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *   </RequestPayload> */
    check(s, OP, "Destroy", "an Active key is refused", "Create; Activate; Destroy (must fail)",
          destroy_active, NULL);

    /* [operations/locate/by-name]
     * Locate by a Name gives the one object that has it.
     * KMIP: Locate (6.1.27 in 2.0, 6.1.28 in 2.1, 6.1.34 in 3.0); Name (4.32 in 2.0 and 2.1, 4.36
     * in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Locate"/>
     *   <RequestPayload>
     *     <Attributes>
     *       <Name>
     *         <NameValue type="TextString" value="$NAME_0"/>
     *         <NameType type="Enumeration" value="UninterpretedTextString"/>
     *       </Name>
     *     </Attributes>
     *   </RequestPayload> */
    check(s, OP, "Locate", "by Name", "Create with a Name; Locate (Name)", locate_by_name, NULL);
    /* [operations/locate/by-several-attributes]
     * Every attribute has to match: Locate finds the key by four of them, and nothing when any of
     * the last three has another value.
     * KMIP: Locate (6.1.27 in 2.0, 6.1.28 in 2.1, 6.1.34 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Locate"/>
     *   <RequestPayload>
     *     <Attributes>
     *       <Name>
     *         <NameValue type="TextString" value="$NAME_0"/>
     *         <NameType type="Enumeration" value="UninterpretedTextString"/>
     *       </Name>
     *       <ObjectType type="Enumeration" value="SymmetricKey"/>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <CryptographicLength type="Integer" value="192"/>
     *     </Attributes>
     *   </RequestPayload> */
    check(s, OP, "Locate", "by several attributes",
          "Create; Locate (Name, Object Type, Cryptographic Algorithm, Cryptographic Length); "
          "Locate (Name and another value of each of the other three in turn, which must find "
          "nothing)",
          locate_by_several, NULL);
    /* [operations/locate/maximum-items-and-offset-items]
     * Of three keys, Maximum Items 2 gives two, and Offset Items 2 the one that is left: together,
     * the three.
     * KMIP: Locate (6.1.27 in 2.0, 6.1.28 in 2.1, 6.1.34 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Locate"/>
     *   <RequestPayload>
     *     <MaximumItems type="Integer" value="2"/>
     *     <Attributes>
     *       <ApplicationSpecificInformation>
     *         <ApplicationNamespace type="TextString" value="$NAME_0"/>
     *         <ApplicationData type="TextString" value="paging"/>
     *       </ApplicationSpecificInformation>
     *     </Attributes>
     *   </RequestPayload> */
    check(s, OP, "Locate", "Maximum Items and Offset Items",
          "Create three keys with one Application Specific Information; Locate (the attribute) "
          "with Maximum Items 2, then Offset Items 2",
          locate_pages, NULL);
    /* [operations/locate/without-maximum-items-the-server-s]
     * A server that gives fewer objects than it says it found gives others from the Offset Items
     * on. Located Items is never less than what it gave.
     * KMIP: Locate (6.1.27 in 2.0, 6.1.28 in 2.1, 6.1.34 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Locate"/>
     *   <RequestPayload>
     *     <Attributes/>
     *   </RequestPayload> */
    check(s, OP, "Locate", "without Maximum Items: the server's own limit, and Offset Items past it",
          "Locate (no attributes, no Maximum Items); if fewer than Located Items came back, "
          "Locate again with Offset Items",
          locate_server_limit, NULL);
    /* [operations/locate/by-state]
     * An Active key is found by its Name and the State Active, and not by the State Pre-Active.
     * KMIP: Locate (6.1.27 in 2.0, 6.1.28 in 2.1, 6.1.34 in 3.0); State (4.50 in 2.0, 4.57 in 2.1,
     * 4.67 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Locate"/>
     *   <RequestPayload>
     *     <Attributes>
     *       <Name>
     *         <NameValue type="TextString" value="$NAME_0"/>
     *         <NameType type="Enumeration" value="UninterpretedTextString"/>
     *       </Name>
     *       <State type="Enumeration" value="Active"/>
     *     </Attributes>
     *   </RequestPayload> */
    check(s, OP, "Locate", "by State",
          "Create; Activate; Locate (Name, State Active), then (Name, State Pre-Active)",
          locate_by_state, NULL);

    /* [operations/check/cryptographic-usage-mask]
     * A key that may encrypt passes a Check for Encrypt. For Sign the server refuses, or gives the
     * mask that is not met and no identifier.
     * KMIP: Check (6.1.7); Cryptographic Usage Mask (4.17 in 2.0 and 2.1, 4.19 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Check"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <CryptographicUsageMask type="Integer" value="Encrypt"/>
     *   </RequestPayload> */
    check(s, OP, "Check", "Cryptographic Usage Mask",
          "Create (Encrypt|Decrypt); Activate; Check (Encrypt); Check (Sign, must fail, or "
          "return a mask and no Unique Identifier)",
          check_usage_mask, NULL);
}

/* ---- Register, Get, Export, Import ------------------------------------------------ */

static bool register_aes_256(session *s, const void *argument)
{
    (void)argument;
    kmip_bytes material = kit_bytes(s, 1, 32);
    const char *id = NULL;
    kmip_bytes got;
    if (!kit_register_symmetric(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_AES, material, CIPHER_USAGE,
                                &id) ||
        !kit_get_bytes(s, id, &got)) {
        return false;
    }
    return ensure(s, bytes_equal(got, material), "Get returned other key material");
}

/* Export of a symmetric key with its attributes: `argument` points to
 * whether the response is read tolerantly. */
static const bool AS_THE_LIBRARY_READS = false;
static const bool TOLERANT = true;

static bool export_symmetric(session *s, const void *argument)
{
    bool tolerant = *(const bool *)argument;
    kmip_bytes material = kit_bytes(s, 2, 32);
    const char *id = NULL;
    if (!kit_register_symmetric(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_AES, material, CIPHER_USAGE,
                                &id)) {
        return false;
    }
    kmip_export_request request = KMIP_EXPORT_REQUEST_INIT;
    request.unique_identifier.text = id;
    const kmip_item *object = NULL;
    item_array attributes = {NULL, 0};
    if (tolerant) {
        exported out;
        if (!kit_export(s, &request, &out)) {
            return false;
        }
        object = out.object;
        attributes = out.attributes;
    } else {
        kmip_export_response answer = KMIP_EXPORT_RESPONSE_INIT;
        if (!GO(s, "Export", kmip_export, &request, &answer)) {
            return false;
        }
        object = answer.object;
        attributes = kit_attribute_array(s, answer.attributes);
    }
    kmip_bytes key;
    if (!ensure(s, kit_key_bytes(s, object, &key) && bytes_equal(key, material),
                "Export returned %s", kit_describe(s, object))) {
        return false;
    }
    static const uint32_t expected[] = {
        KMIP_TAG_STATE,
        KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
        KMIP_TAG_CRYPTOGRAPHIC_LENGTH,
        KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK,
        KMIP_TAG_NAME,
    };
    strings missing = {0};
    for (size_t i = 0; i < sizeof expected / sizeof expected[0]; i++) {
        if (items_get(attributes, expected[i]) == NULL) {
            strings_add(&missing, tag_label(s, expected[i]));
        }
    }
    const char *lacking = joined(s, &missing, ", ");
    bool complete = missing.count == 0;
    strings_free(&missing);
    return ensure(s, complete, "the exported attributes lack %s", lacking);
}

/* Import: stores `object` under the identifier `id`. */
static bool import(session *s, const char *step, const char *id, const kmip_item *object,
                   const kmip_attributes *attributes, const bool *replace_existing,
                   kmip_import_response *imported)
{
    kmip_import_request request = KMIP_IMPORT_REQUEST_INIT;
    request.unique_identifier.text = id;
    request.object_type = kit_object_type(object);
    request.replace_existing = replace_existing;
    request.attributes = attributes;
    request.object = object;
    return GO(s, step, kmip_import, &request, imported);
}

static bool import_exported(session *s, const void *argument)
{
    (void)argument;
    kmip_bytes material = kit_bytes(s, 3, 32);
    const char *id = NULL;
    if (!kit_register_symmetric(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_AES, material, CIPHER_USAGE,
                                &id)) {
        return false;
    }
    kmip_export_request request = KMIP_EXPORT_REQUEST_INIT;
    request.unique_identifier.text = id;
    exported out;
    if (!kit_export(s, &request, &out)) {
        return false;
    }
    const char *new_id = new_name(s);
    /* The attributes that describe the object, not the ones that
     * identify the original. */
    kmip_attributes *attributes = keep_attributes(s);
    for (size_t i = 0; i < out.attributes.count; i++) {
        switch (kmip_item_tag(out.attributes.items[i])) {
        case KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM:
        case KMIP_TAG_CRYPTOGRAPHIC_LENGTH:
        case KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK:
        case KMIP_TAG_STATE:
        case KMIP_TAG_ACTIVATION_DATE:
            kmip_attributes_add_item(attributes, kmip_item_clone(out.attributes.items[i]));
            break;
        default:
            break;
        }
    }
    kmip_import_response imported = KMIP_IMPORT_RESPONSE_INIT;
    if (!import(s, "Import", new_id, out.object, attributes, NULL, &imported)) {
        return false;
    }
    const char *stored = imported.unique_identifier.text;
    track(s, stored);
    if (!ensure(s, stored != NULL && strcmp(stored, new_id) == 0,
                "Import stored the object as %s instead of %s", stored != NULL ? stored : "",
                new_id)) {
        return false;
    }
    kmip_bytes got;
    if (!kit_get_bytes(s, stored, &got)) {
        return false;
    }
    if (!ensure(s, bytes_equal(got, material), "Get returned other key material")) {
        return false;
    }
    return kit_expect_state(s, stored, KMIP_STATE_ACTIVE);
}

/* An AES-256 key whose bytes come from `seed`, and the attributes to import
 * it with. */
static const kmip_item *seeded_key(session *s, uint8_t seed)
{
    return kit_symmetric_key(s, kit_bytes(s, seed, 32), KMIP_CRYPTOGRAPHIC_ALGORITHM_AES, 256);
}

static kmip_attributes *aes_256_attributes(session *s)
{
    return kit_key_attributes(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_AES, 256, CIPHER_USAGE);
}

/* What marks an object as that of another server (docs/transfer.md). */
static const kmip_item *alternative_name(session *s)
{
    kmip_item *name = kmip_item_structure(KMIP_TAG_ALTERNATIVE_NAME);
    kmip_item_add(name, kmip_item_text(KMIP_TAG_ALTERNATIVE_NAME_VALUE, new_name(s)));
    kmip_item_add(name,
                  kmip_item_enumeration(KMIP_TAG_ALTERNATIVE_NAME_TYPE,
                                        KMIP_ALTERNATIVE_NAME_TYPE_UNINTERPRETED_TEXT_STRING));
    return keep_item(s, name);
}

enum { MOST_GIVEN = 5 };

/* Whether the object has these attributes as they were given. */
static bool kept_as_given(session *s, const char *step, const char *id,
                          const kmip_item *const *given, size_t count)
{
    uint32_t tags[MOST_GIVEN] = {0};
    for (size_t i = 0; i < count; i++) {
        tags[i] = kmip_item_tag(given[i]);
    }
    item_array found;
    if (!kit_attributes(s, id, tags, count, &found)) {
        return false;
    }
    strings lost = {0};
    for (size_t i = 0; i < count; i++) {
        if (!items_contain(found, given[i])) {
            strings_add(&lost, tag_label(s, tags[i]));
        }
    }
    const char *lacking = joined(s, &lost, ", ");
    bool all = lost.count == 0;
    strings_free(&lost);
    return ensure(s, all, "%s did not keep %s", step, lacking);
}

static kmip_attributes *aes_256_with(session *s, const kmip_item *const *given, size_t count)
{
    kmip_attributes *attributes = aes_256_attributes(s);
    for (size_t i = 0; i < count; i++) {
        kmip_attributes_add_item(attributes, kmip_item_clone(given[i]));
    }
    return attributes;
}

static bool import_of_another_server(session *s, const void *argument)
{
    (void)argument;
    const char *new_id = new_name(s);
    const kmip_item *given[MOST_GIVEN] = {
        keep_item(s, kmip_item_enumeration(KMIP_TAG_STATE, KMIP_STATE_DEACTIVATED)),
        keep_item(s, kmip_item_date_time(KMIP_TAG_INITIAL_DATE, 1500000000)),
        keep_item(s, kmip_item_date_time(KMIP_TAG_ACTIVATION_DATE, 1500000100)),
        keep_item(s, kmip_item_date_time(KMIP_TAG_DEACTIVATION_DATE, 1600000000)),
        alternative_name(s),
    };
    kmip_import_response imported = KMIP_IMPORT_RESPONSE_INIT;
    if (!import(s, "Import", new_id, seeded_key(s, 6), aes_256_with(s, given, MOST_GIVEN), NULL,
                &imported)) {
        return false;
    }
    track(s, imported.unique_identifier.text);
    return kept_as_given(s, "Import", imported.unique_identifier.text, given, MOST_GIVEN);
}

static bool register_of_another_server(session *s, const void *argument)
{
    (void)argument;
    const kmip_item *given[] = {
        keep_item(s, kmip_item_date_time(KMIP_TAG_ACTIVATION_DATE, 1500000100)),
        keep_item(s, kmip_item_date_time(KMIP_TAG_ORIGINAL_CREATION_DATE, 1500000000)),
        alternative_name(s),
    };
    const char *id = NULL;
    if (!kit_register(s, seeded_key(s, 7), aes_256_with(s, given, 3), &id) ||
        !kept_as_given(s, "Register", id, given, 3)) {
        return false;
    }
    kmip_attributes *marked = keep_attributes(s);
    kmip_attributes_add_item(marked, kmip_item_clone(given[2]));
    kmip_locate_response found = KMIP_LOCATE_RESPONSE_INIT;
    if (!locate(s, marked, NULL, NULL, &found)) {
        return false;
    }
    /* Others found with it are the fault of Locate, whose own checks say so. */
    bool there = false;
    for (size_t i = 0; i < found.unique_identifiers.count && !there; i++) {
        const char *text = found.unique_identifiers.items[i].text;
        there = text != NULL && strcmp(text, id) == 0;
    }
    return ensure(s, there, "Locate did not find [%s]", id);
}

static bool import_replace_existing(session *s, const void *argument)
{
    (void)argument;
    const char *new_id = new_name(s);
    kmip_import_response first = KMIP_IMPORT_RESPONSE_INIT;
    if (!import(s, "Import", new_id, seeded_key(s, 4), aes_256_attributes(s), NULL, &first)) {
        return false;
    }
    track(s, first.unique_identifier.text);
    kmip_import_response again = KMIP_IMPORT_RESPONSE_INIT;
    if (import(s, "Import again without Replace Existing", new_id, seeded_key(s, 5),
               aes_256_attributes(s), NULL, &again)) {
        return fail_wrong(
            s, "Import over an existing identifier without Replace Existing succeeded");
    }
    if (!was_refused(s)) {
        return false;
    }
    note(s, "a second Import without Replace Existing: %s", refusal_reason(s));
    forgive(s);

    kmip_import_response replaced = KMIP_IMPORT_RESPONSE_INIT;
    if (!import(s, "Import with Replace Existing", new_id, seeded_key(s, 5),
                aes_256_attributes(s), &(bool){true}, &replaced)) {
        return false;
    }
    kmip_bytes got;
    if (!kit_get_bytes(s, first.unique_identifier.text, &got)) {
        return false;
    }
    return ensure(s, bytes_equal(got, kit_bytes(s, 5, 32)),
                  "Get returned the material of the first Import");
}

static void storing(session *s)
{
    /* [operations/register/aes-256-symmetric-key]
     * Get gives the same bytes that were registered.
     * It makes 4 checks: Register | Get | Key Block | Key Value.
     * KMIP: Register (6.1.39 in 2.0, 6.1.43 in 2.1, 6.1.50 in 3.0).
     * It sends, in KMIP 2.1, for Register:
     *   <Operation type="Enumeration" value="Register"/>
     *   <RequestPayload>
     *     <ObjectType type="Enumeration" value="SymmetricKey"/>
     *     <Attributes>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <CryptographicLength type="Integer" value="256"/>
     *       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
     *       <Name>
     *         <NameValue type="TextString" value="$NAME_0"/>
     *         <NameType type="Enumeration" value="UninterpretedTextString"/>
     *       </Name>
     *     </Attributes>
     *     <SymmetricKey>
     *       <KeyBlock>
     *         <KeyFormatType type="Enumeration" value="Raw"/>
     *         <KeyValue>
     *           <KeyMaterial type="ByteString" value="(32 bytes)"/>
     *         </KeyValue>
     *         <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *         <CryptographicLength type="Integer" value="256"/>
     *       </KeyBlock>
     *     </SymmetricKey>
     *   </RequestPayload> */
    check(s, OP, "Register", "AES-256 symmetric key",
          "Register (Symmetric Key, Raw key block); Get", register_aes_256, NULL);
    also(s, OP, "Get");
    also(s, AREA_BASE_OBJECT, "Key Block");
    also(s, AREA_BASE_OBJECT, "Key Value");

    /* Cosmian KMS sends Short Unique Identifier as a Text String, which the
     * library rejects; the second variant reads the response accepting it,
     * to check the rest. */
    /* [operations/export/attributes]
     * Export gives the bytes of the key and its attributes. The second check takes a Short Unique
     * Identifier that comes as text, which KMIP does not say, so that the rest can be read.
     * It makes 2 checks: a symmetric key with its attributes, as the library reads it | a symmetric
     * key with its attributes, accepting a Text String as Short Unique Identifier.
     * KMIP: Export (6.1.18 in 2.0 and 2.1, 6.1.24 in 3.0); Short Unique Identifier (4.49 in 2.0,
     * 4.56 in 2.1, 4.62 in 3.0).
     * It sends, in KMIP 2.1, for a symmetric key with its attributes, as the library reads it:
     *   <Operation type="Enumeration" value="Export"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *   </RequestPayload> */
    check(s, OP, "Export", "a symmetric key with its attributes, as the library reads it",
          "Register (AES-256); Activate; Export", export_symmetric, &AS_THE_LIBRARY_READS);
    /* [operations/export/attributes]
     * Export gives the bytes of the key and its attributes. The second check takes a Short Unique
     * Identifier that comes as text, which KMIP does not say, so that the rest can be read.
     * It makes 2 checks: a symmetric key with its attributes, as the library reads it | a symmetric
     * key with its attributes, accepting a Text String as Short Unique Identifier.
     * KMIP: Export (6.1.18 in 2.0 and 2.1, 6.1.24 in 3.0); Short Unique Identifier (4.49 in 2.0,
     * 4.56 in 2.1, 4.62 in 3.0).
     * It sends, in KMIP 2.1, for a symmetric key with its attributes, as the library reads it:
     *   <Operation type="Enumeration" value="Export"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *   </RequestPayload> */
    check(s, OP, "Export",
          "a symmetric key with its attributes, accepting a Text String as Short Unique "
          "Identifier",
          "Register (AES-256); Activate; Export", export_symmetric, &TOLERANT);

    /* [operations/import/what-export-returned-under-a-new]
     * What Export gave can be imported under an identifier that the client chooses: the new object
     * has the same bytes, and is Active as the first.
     * KMIP: Import (6.1.24 in 2.0, 6.1.25 in 2.1, 6.1.31 in 3.0); Export (6.1.18 in 2.0 and 2.1,
     * 6.1.24 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Import"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$NAME_0"/>
     *     <ObjectType type="Enumeration" value="SymmetricKey"/>
     *     <Attributes>
     *       <State type="Enumeration" value="Active"/>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <CryptographicLength type="Integer" value="256"/>
     *       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
     *       <ActivationDate type="DateTime" value="$NOW"/>
     *     </Attributes>
     *     <SymmetricKey>
     *       <KeyBlock>
     *         <KeyFormatType type="Enumeration" value="Raw"/>
     *         <KeyValue>
     *           <KeyMaterial type="ByteString" value="(32 bytes)"/>
     *         </KeyValue>
     *         <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *         <CryptographicLength type="Integer" value="256"/>
     *       </KeyBlock>
     *     </SymmetricKey>
     *   </RequestPayload> */
    check(s, OP, "Import", "what Export returned, under a new identifier",
          "Register; Export (read accepting a Text String as Short Unique Identifier); Import "
          "(new Unique Identifier, the exported object and attributes); Get; Get Attributes",
          import_exported, NULL);
    /* [operations/import/replace-existing]
     * A second Import over the same identifier is refused without Replace Existing, and with it the
     * object has the new bytes.
     * KMIP: Import (6.1.24 in 2.0, 6.1.25 in 2.1, 6.1.31 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Import"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$NAME_0"/>
     *     <ObjectType type="Enumeration" value="SymmetricKey"/>
     *     <ReplaceExisting type="Boolean" value="true"/>
     *     <Attributes>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <CryptographicLength type="Integer" value="256"/>
     *       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
     *     </Attributes>
     *     <SymmetricKey>
     *       <KeyBlock>
     *         <KeyFormatType type="Enumeration" value="Raw"/>
     *         <KeyValue>
     *           <KeyMaterial type="ByteString" value="(32 bytes)"/>
     *         </KeyValue>
     *         <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *         <CryptographicLength type="Integer" value="256"/>
     *       </KeyBlock>
     *     </SymmetricKey>
     *   </RequestPayload> */
    check(s, OP, "Import", "Replace Existing",
          "Import (new identifier); Import again with Replace Existing and other material; Get",
          import_replace_existing, NULL);
    /* What moving the keys of a server to another needs (docs/transfer.md). */
    /* [operations/import/a-deactivated-key-of-another-server]
     * The server keeps the State and the dates that the key had in the server it comes from, and
     * its Alternative Name.
     * KMIP: Import (6.1.24 in 2.0, 6.1.25 in 2.1, 6.1.31 in 3.0); State (4.50 in 2.0, 4.57 in 2.1,
     * 4.67 in 3.0); Alternative Name (4.2).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Import"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$NAME_0"/>
     *     <ObjectType type="Enumeration" value="SymmetricKey"/>
     *     <Attributes>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <CryptographicLength type="Integer" value="256"/>
     *       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
     *       <State type="Enumeration" value="Deactivated"/>
     *       <InitialDate type="DateTime" value="2017-07-14T02:40:00+00:00"/>
     *       <ActivationDate type="DateTime" value="2017-07-14T02:41:40+00:00"/>
     *       <DeactivationDate type="DateTime" value="2020-09-13T12:26:40+00:00"/>
     *       <AlternativeName>
     *         <AlternativeNameValue type="TextString" value="$NAME_1"/>
     *         <AlternativeNameType type="Enumeration" value="UninterpretedTextString"/>
     *       </AlternativeName>
     *     </Attributes>
     *     <SymmetricKey>
     *       <KeyBlock>
     *         <KeyFormatType type="Enumeration" value="Raw"/>
     *         <KeyValue>
     *           <KeyMaterial type="ByteString" value="(32 bytes)"/>
     *         </KeyValue>
     *         <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *         <CryptographicLength type="Integer" value="256"/>
     *       </KeyBlock>
     *     </SymmetricKey>
     *   </RequestPayload> */
    check(s, OP, "Import", "a Deactivated key of another server, with its dates",
          "Import (new Unique Identifier; State Deactivated; Initial, Activation and Deactivation "
          "Date; Alternative Name); Get Attributes",
          import_of_another_server, NULL);
    /* [operations/register/a-key-of-another-server-with-its]
     * The server keeps an Activation Date in the past, the Original Creation Date and the
     * Alternative Name, and Locate finds the key by the last one.
     * KMIP: Register (6.1.39 in 2.0, 6.1.43 in 2.1, 6.1.50 in 3.0); Original Creation Date (4.38 in
     * 2.0 and 2.1, 4.43 in 3.0); Alternative Name (4.2).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Register"/>
     *   <RequestPayload>
     *     <ObjectType type="Enumeration" value="SymmetricKey"/>
     *     <Attributes>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <CryptographicLength type="Integer" value="256"/>
     *       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
     *       <ActivationDate type="DateTime" value="2017-07-14T02:41:40+00:00"/>
     *       <OriginalCreationDate type="DateTime" value="2017-07-14T02:40:00+00:00"/>
     *       <AlternativeName>
     *         <AlternativeNameValue type="TextString" value="$NAME_0"/>
     *         <AlternativeNameType type="Enumeration" value="UninterpretedTextString"/>
     *       </AlternativeName>
     *       <Name>
     *         <NameValue type="TextString" value="$NAME_1"/>
     *         <NameType type="Enumeration" value="UninterpretedTextString"/>
     *       </Name>
     *     </Attributes>
     *     <SymmetricKey>
     *       <KeyBlock>
     *         <KeyFormatType type="Enumeration" value="Raw"/>
     *         <KeyValue>
     *           <KeyMaterial type="ByteString" value="(32 bytes)"/>
     *         </KeyValue>
     *         <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *         <CryptographicLength type="Integer" value="256"/>
     *       </KeyBlock>
     *     </SymmetricKey>
     *   </RequestPayload> */
    check(s, OP, "Register", "a key of another server, with its dates and an Alternative Name",
          "Register (AES-256; Activation Date in the past, Original Creation Date, Alternative "
          "Name); Get Attributes; Locate (Alternative Name)",
          register_of_another_server, NULL);
}

/* ---- Attribute operations ----------------------------------------------------------- */

static bool get_named_attributes(session *s, const void *argument)
{
    (void)argument;
    const char *name = new_name(s);
    const char *id = NULL;
    if (!create_aes(s, 256, name, NULL, &id)) {
        return false;
    }
    static const uint32_t wanted[] = {
        KMIP_TAG_STATE,
        KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
        KMIP_TAG_CRYPTOGRAPHIC_LENGTH,
        KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK,
        KMIP_TAG_NAME,
        KMIP_TAG_OBJECT_TYPE,
    };
    enum { WANTED = sizeof wanted / sizeof wanted[0] };
    item_array found;
    if (!kit_attributes(s, id, wanted, WANTED, &found)) {
        return false;
    }
    const kmip_item *expected[WANTED] = {
        keep_item(s, kmip_item_enumeration(KMIP_TAG_STATE, KMIP_STATE_PRE_ACTIVE)),
        keep_item(s, kmip_item_enumeration(KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                           KMIP_CRYPTOGRAPHIC_ALGORITHM_AES)),
        keep_item(s, kmip_item_integer(KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256)),
        keep_item(s, kmip_item_mask(KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK, CIPHER_USAGE)),
        keep_item(s, make_name(name)),
        keep_item(s, kmip_item_enumeration(KMIP_TAG_OBJECT_TYPE, KMIP_OBJECT_TYPE_SYMMETRIC_KEY)),
    };
    for (size_t i = 0; i < WANTED; i++) {
        if (!ensure(s, items_contain(found, expected[i]), "%s is not among %s",
                    item_line(s, expected[i]), items_line(s, found))) {
            return false;
        }
    }
    return ensure(s, found.count == WANTED, "asked for %d attributes, received %zu: %s",
                  (int)WANTED, found.count, items_line(s, found));
}

static bool get_all_attributes(session *s, const void *argument)
{
    bool tolerant = *(const bool *)argument;
    const char *id = NULL;
    if (!kit_create_aes(s, 256, CIPHER_USAGE, &id)) {
        return false;
    }
    item_array found;
    if (tolerant ? !kit_all_attributes(s, id, &found) : !kit_attributes(s, id, NULL, 0, &found)) {
        return false;
    }
    /* What is not an attribute of KMIP is, here, what has no name in the
     * specification: the ABI gives every attribute as an item, the ones the
     * Rust library keeps as Attribute::Other included. */
    strings names = {0}, others = {0};
    for (size_t i = 0; i < found.count; i++) {
        uint32_t tag = kmip_item_tag(found.items[i]);
        strings_add(&names, tag_label(s, tag));
        if (kmip_tag_name(tag) == NULL) {
            strings_add(&others, tag_label(s, tag));
        }
    }
    note(s, "attributes: %s", joined(s, &names, ", "));
    if (others.count > 0) {
        note(s, "not KMIP attributes: %s", joined(s, &others, ", "));
    }
    const char *debug = quoted(s, &names);
    strings_free(&names);
    strings_free(&others);
    return ensure(s, items_get(found, KMIP_TAG_STATE) != NULL, "no State among %s", debug);
}

static bool get_attribute_list(session *s, const void *argument)
{
    (void)argument;
    const char *id = NULL;
    if (!kit_create_aes(s, 256, CIPHER_USAGE, &id)) {
        return false;
    }
    kmip_get_attribute_list_request request = KMIP_GET_ATTRIBUTE_LIST_REQUEST_INIT;
    request.unique_identifier.text = id;
    kmip_get_attribute_list_response list = KMIP_GET_ATTRIBUTE_LIST_RESPONSE_INIT;
    if (!GO(s, "Get Attribute List", kmip_get_attribute_list, &request, &list)) {
        return false;
    }
    /* An Attribute Reference is the tag of a standard attribute, or a
     * structure naming a vendor's. */
    strings names = {0};
    for (size_t i = 0; i < list.attribute_references.count; i++) {
        const kmip_item *reference = list.attribute_references.items[i];
        uint32_t tag = 0;
        if (kmip_item_get_enumeration(reference, &tag)) {
            strings_add(&names, tag_label(s, tag));
        } else {
            const char *vendor = child_text(s, reference, KMIP_TAG_VENDOR_IDENTIFICATION);
            const char *attribute = child_text(s, reference, KMIP_TAG_ATTRIBUTE_NAME);
            strings_add(&names, keep_format(s, "%s:%s", vendor != NULL ? vendor : "",
                                            attribute != NULL ? attribute : ""));
        }
    }
    note(s, "attributes: %s", joined(s, &names, ", "));
    const char *debug = quoted(s, &names);
    strings_free(&names);
    static const uint32_t expected[] = {KMIP_TAG_STATE, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                        KMIP_TAG_NAME};
    for (size_t i = 0; i < sizeof expected / sizeof expected[0]; i++) {
        bool listed = false;
        for (size_t j = 0; j < list.attribute_references.count; j++) {
            uint32_t tag = 0;
            listed = listed ||
                     (kmip_item_get_enumeration(list.attribute_references.items[j], &tag) &&
                      tag == expected[i]);
        }
        if (!ensure(s, listed, "%s is not in the list %s", tag_label(s, expected[i]), debug)) {
            return false;
        }
    }
    return true;
}

/* Add Attribute: `attribute` belongs to the caller. */
static bool add_attribute(session *s, const char *id, const kmip_item *attribute)
{
    kmip_add_attribute_request request = KMIP_ADD_ATTRIBUTE_REQUEST_INIT;
    request.unique_identifier.text = id;
    request.new_attribute = attribute;
    kmip_add_attribute_response added = KMIP_ADD_ATTRIBUTE_RESPONSE_INIT;
    return GO(s, "Add Attribute", kmip_add_attribute, &request, &added);
}

/* Set Attribute. */
static bool set_attribute(session *s, const char *id, const kmip_item *attribute)
{
    kmip_set_attribute_request request = KMIP_SET_ATTRIBUTE_REQUEST_INIT;
    request.unique_identifier.text = id;
    request.new_attribute = attribute;
    kmip_set_attribute_response set = KMIP_SET_ATTRIBUTE_RESPONSE_INIT;
    return GO(s, "Set Attribute", kmip_set_attribute, &request, &set);
}

/* Modify Attribute; `current` is NULL when the attribute has one value. */
static bool modify_attribute(session *s, const char *id, const kmip_item *current,
                             const kmip_item *new_value)
{
    kmip_modify_attribute_request request = KMIP_MODIFY_ATTRIBUTE_REQUEST_INIT;
    request.unique_identifier.text = id;
    request.current_attribute = current;
    request.new_attribute = new_value;
    kmip_modify_attribute_response modified = KMIP_MODIFY_ATTRIBUTE_RESPONSE_INIT;
    return GO(s, "Modify Attribute", kmip_modify_attribute, &request, &modified);
}

/* Delete Attribute, by one of the two ways of naming it. */
static bool delete_attribute(session *s, const char *id, const kmip_item *current,
                             const kmip_item *reference)
{
    kmip_delete_attribute_request request = KMIP_DELETE_ATTRIBUTE_REQUEST_INIT;
    request.unique_identifier.text = id;
    request.current_attribute = current;
    request.attribute_reference = reference;
    kmip_delete_attribute_response deleted = KMIP_DELETE_ATTRIBUTE_RESPONSE_INIT;
    return GO(s, "Delete Attribute", kmip_delete_attribute, &request, &deleted);
}

/* A text attribute (Comment, Description), kept by the session. */
static const kmip_item *text_attribute(session *s, uint32_t tag, const char *value)
{
    return keep_item(s, kmip_item_text(tag, value));
}

static bool add_single_valued(session *s, const void *argument)
{
    (void)argument;
    const char *id = NULL;
    if (!kit_create_aes(s, 256, CIPHER_USAGE, &id)) {
        return false;
    }
    const kmip_item *comment = text_attribute(s, KMIP_TAG_COMMENT, "added by kmipkit");
    const kmip_item *found = NULL;
    if (!add_attribute(s, id, comment) || !kit_attribute(s, id, KMIP_TAG_COMMENT, &found)) {
        return false;
    }
    return ensure(s, item_equal(found, comment), "Get Attributes returned %s",
                  maybe_line(s, found));
}

/* Create with a Name and Add Attribute of a second one, read back: the key
 * and both names. */
static bool with_two_names(session *s, const char **id, const kmip_item *names[2])
{
    const char *first = new_name(s);
    if (!create_aes(s, 256, first, NULL, id)) {
        return false;
    }
    names[0] = keep_item(s, make_name(first));
    names[1] = keep_item(s, make_name(new_name(s)));
    item_array found;
    if (!add_attribute(s, *id, names[1]) ||
        !kit_attributes(s, *id, &(uint32_t){KMIP_TAG_NAME}, 1, &found)) {
        return false;
    }
    for (size_t i = 0; i < 2; i++) {
        if (!ensure(s, items_contain(found, names[i]), "%s is not among %s",
                    item_line(s, names[i]), items_line(s, found))) {
            return false;
        }
    }
    return true;
}

static bool add_multi_valued(session *s, const void *argument)
{
    (void)argument;
    const char *id = NULL;
    const kmip_item *names[2];
    return with_two_names(s, &id, names);
}

static bool set_attribute_twice(session *s, const void *argument)
{
    (void)argument;
    const char *id = NULL;
    if (!kit_create_aes(s, 256, CIPHER_USAGE, &id) ||
        !set_attribute(s, id, text_attribute(s, KMIP_TAG_DESCRIPTION, "first"))) {
        return false;
    }
    const kmip_item *second = text_attribute(s, KMIP_TAG_DESCRIPTION, "second");
    item_array found;
    if (!set_attribute(s, id, second) ||
        !kit_attributes(s, id, &(uint32_t){KMIP_TAG_DESCRIPTION}, 1, &found)) {
        return false;
    }
    return ensure(s, only_item(found, second), "Get Attributes returned %s",
                  items_line(s, found));
}

static bool modify_single_valued(session *s, const void *argument)
{
    (void)argument;
    const char *id = NULL;
    if (!kit_create_aes(s, 256, CIPHER_USAGE, &id) ||
        !add_attribute(s, id, text_attribute(s, KMIP_TAG_COMMENT, "before"))) {
        return false;
    }
    const kmip_item *after = text_attribute(s, KMIP_TAG_COMMENT, "after");
    item_array found;
    if (!modify_attribute(s, id, NULL, after) ||
        !kit_attributes(s, id, &(uint32_t){KMIP_TAG_COMMENT}, 1, &found)) {
        return false;
    }
    return ensure(s, only_item(found, after), "Get Attributes returned %s", items_line(s, found));
}

static bool modify_multi_valued(session *s, const void *argument)
{
    (void)argument;
    const char *id = NULL;
    const kmip_item *names[2];
    if (!with_two_names(s, &id, names)) {
        return false;
    }
    const kmip_item *third = keep_item(s, make_name(new_name(s)));
    item_array found;
    if (!modify_attribute(s, id, names[0], third) ||
        !kit_attributes(s, id, &(uint32_t){KMIP_TAG_NAME}, 1, &found)) {
        return false;
    }
    return ensure(s,
                  found.count == 2 && items_contain(found, names[1]) &&
                      items_contain(found, third),
                  "Get Attributes returned %s, expected %s and %s", items_line(s, found),
                  item_line(s, names[1]), item_line(s, third));
}

static bool delete_by_reference(session *s, const void *argument)
{
    (void)argument;
    const char *id = NULL;
    const kmip_item *comment = text_attribute(s, KMIP_TAG_COMMENT, "to delete");
    const kmip_item *found = NULL;
    if (!kit_create_aes(s, 256, CIPHER_USAGE, &id) || !add_attribute(s, id, comment) ||
        !kit_attribute(s, id, KMIP_TAG_COMMENT, &found) ||
        !ensure(s, item_equal(found, comment), "after Add Attribute, Get Attributes returned %s",
                maybe_line(s, found))) {
        return false;
    }
    if (!delete_attribute(s, id, NULL, keep_item(s, make_reference(KMIP_TAG_COMMENT))) ||
        !kit_attribute(s, id, KMIP_TAG_COMMENT, &found)) {
        return false;
    }
    return ensure(s, found == NULL, "the Comment is still there: %s", maybe_line(s, found));
}

static bool delete_by_current(session *s, const void *argument)
{
    (void)argument;
    const char *id = NULL;
    const kmip_item *names[2];
    item_array found;
    if (!with_two_names(s, &id, names) || !delete_attribute(s, id, names[1], NULL) ||
        !kit_attributes(s, id, &(uint32_t){KMIP_TAG_NAME}, 1, &found)) {
        return false;
    }
    return ensure(s, only_item(found, names[0]),
                  "Get Attributes returned %s", items_line(s, found));
}

static bool adjust_interval(session *s, const void *argument)
{
    (void)argument;
    const char *id = NULL;
    if (!create_aes(s, 256, NULL, kmip_item_interval(KMIP_TAG_PROTECTION_PERIOD, 100), &id)) {
        return false;
    }
    kmip_adjust_attribute_request request = KMIP_ADJUST_ATTRIBUTE_REQUEST_INIT;
    request.unique_identifier.text = id;
    request.attribute_reference = keep_item(s, make_reference(KMIP_TAG_PROTECTION_PERIOD));
    request.adjustment_type = KMIP_ADJUSTMENT_TYPE_INCREMENT;
    request.adjustment_value = keep_item(s, kmip_item_interval(KMIP_TAG_ADJUSTMENT_VALUE, 5));
    kmip_adjust_attribute_response adjusted = KMIP_ADJUST_ATTRIBUTE_RESPONSE_INIT;
    const kmip_item *found = NULL;
    if (!GO(s, "Adjust Attribute", kmip_adjust_attribute, &request, &adjusted) ||
        !kit_attribute(s, id, KMIP_TAG_PROTECTION_PERIOD, &found)) {
        return false;
    }
    const kmip_item *expected = keep_item(s, kmip_item_interval(KMIP_TAG_PROTECTION_PERIOD, 105));
    return ensure(s, item_equal(found, expected), "Get Attributes returned %s",
                  maybe_line(s, found));
}

static void attributes(session *s)
{
    /* [operations/get-attributes/named-attributes]
     * The server gives the six attributes that were asked for, with the values of the Create, and
     * no other.
     * KMIP: Get Attributes (6.1.20 in 2.0 and 2.1, 6.1.26 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="GetAttributes"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <AttributeReference type="Enumeration" value="State"/>
     *     <AttributeReference type="Enumeration" value="CryptographicAlgorithm"/>
     *     <AttributeReference type="Enumeration" value="CryptographicLength"/>
     *     <AttributeReference type="Enumeration" value="CryptographicUsageMask"/>
     *     <AttributeReference type="Enumeration" value="Name"/>
     *     <AttributeReference type="Enumeration" value="ObjectType"/>
     *   </RequestPayload> */
    check(s, OP, "Get Attributes", "named attributes",
          "Create; Get Attributes (State, Cryptographic Algorithm, Cryptographic Length, "
          "Cryptographic Usage Mask, Name, Object Type)",
          get_named_attributes, NULL);
    /* [operations/get-attributes/all]
     * Asked for no attribute in particular, the server gives them all: the State at least. The
     * second check takes a Short Unique Identifier that comes as text, which KMIP does not say, so
     * that the rest can be read.
     * It makes 2 checks: all attributes, as the library reads them | all attributes, accepting a
     * Text String as Short Unique Identifier.
     * KMIP: Get Attributes (6.1.20 in 2.0 and 2.1, 6.1.26 in 3.0); Short Unique Identifier (4.49 in
     * 2.0, 4.56 in 2.1, 4.62 in 3.0).
     * It sends, in KMIP 2.1, for all attributes, as the library reads them:
     *   <Operation type="Enumeration" value="GetAttributes"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *   </RequestPayload> */
    check(s, OP, "Get Attributes", "all attributes, as the library reads them",
          "Create; Get Attributes with no Attribute Reference", get_all_attributes,
          &AS_THE_LIBRARY_READS);
    /* [operations/get-attributes/all]
     * Asked for no attribute in particular, the server gives them all: the State at least. The
     * second check takes a Short Unique Identifier that comes as text, which KMIP does not say, so
     * that the rest can be read.
     * It makes 2 checks: all attributes, as the library reads them | all attributes, accepting a
     * Text String as Short Unique Identifier.
     * KMIP: Get Attributes (6.1.20 in 2.0 and 2.1, 6.1.26 in 3.0); Short Unique Identifier (4.49 in
     * 2.0, 4.56 in 2.1, 4.62 in 3.0).
     * It sends, in KMIP 2.1, for all attributes, as the library reads them:
     *   <Operation type="Enumeration" value="GetAttributes"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *   </RequestPayload> */
    check(s, OP, "Get Attributes",
          "all attributes, accepting a Text String as Short Unique Identifier",
          "Create; Get Attributes with no Attribute Reference", get_all_attributes, &TOLERANT);

    /* [operations/get-attribute-list/a-symmetric-key]
     * The server says which attributes the key has: those it always has are in the list.
     * KMIP: Get Attribute List (6.1.21 in 2.0 and 2.1, 6.1.27 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="GetAttributeList"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *   </RequestPayload> */
    check(s, OP, "Get Attribute List", "a symmetric key", "Create; Get Attribute List",
          get_attribute_list, NULL);

    /* [operations/add-attribute/a-single-valued-attribute-not-yet]
     * A Comment that the key did not have is there afterwards.
     * KMIP: Add Attribute (6.1.2); Comment (4.9).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="AddAttribute"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <NewAttribute>
     *       <Comment type="TextString" value="added by kmipkit"/>
     *     </NewAttribute>
     *   </RequestPayload> */
    check(s, OP, "Add Attribute", "a single-valued attribute not yet set",
          "Create; Add Attribute (Comment); Get Attributes (Comment)", add_single_valued, NULL);
    /* [operations/add-attribute/another-instance-of-a-multi-valued]
     * A second Name is there afterwards, beside the first.
     * KMIP: Add Attribute (6.1.2); Name (4.32 in 2.0 and 2.1, 4.36 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="AddAttribute"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <NewAttribute>
     *       <Name>
     *         <NameValue type="TextString" value="$NAME_0"/>
     *         <NameType type="Enumeration" value="UninterpretedTextString"/>
     *       </Name>
     *     </NewAttribute>
     *   </RequestPayload> */
    check(s, OP, "Add Attribute", "another instance of a multi-valued attribute",
          "Create with a Name; Add Attribute (a second Name); Get Attributes (Name)",
          add_multi_valued, NULL);

    /* [operations/set-attribute/replace-the-value-of-an-attribute]
     * The second value takes the place of the first: the key has one Description.
     * KMIP: Set Attribute (6.1.47 in 2.0, 6.1.51 in 2.1, 6.1.58 in 3.0); Description (4.19 in 2.0
     * and 2.1, 4.22 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="SetAttribute"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <NewAttribute>
     *       <Description type="TextString" value="first"/>
     *     </NewAttribute>
     *   </RequestPayload> */
    check(s, OP, "Set Attribute", "replace the value of an attribute",
          "Create; Set Attribute (Description) twice; Get Attributes (Description)",
          set_attribute_twice, NULL);

    /* [operations/modify-attribute/a-single-valued-attribute]
     * The new Comment takes the place of the one there was.
     * KMIP: Modify Attribute (6.1.33 in 2.0, 6.1.34 in 2.1, 6.1.40 in 3.0); Comment (4.9).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="ModifyAttribute"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <NewAttribute>
     *       <Comment type="TextString" value="after"/>
     *     </NewAttribute>
     *   </RequestPayload> */
    check(s, OP, "Modify Attribute", "a single-valued attribute",
          "Create; Add Attribute (Comment); Modify Attribute (New Attribute: Comment); Get "
          "Attributes",
          modify_single_valued, NULL);
    /* [operations/modify-attribute/one-instance-of-a-multi-valued]
     * Of two Names, the one given as Current Attribute changes, and the other stays.
     * KMIP: Modify Attribute (6.1.33 in 2.0, 6.1.34 in 2.1, 6.1.40 in 3.0); Name (4.32 in 2.0 and
     * 2.1, 4.36 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="ModifyAttribute"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <CurrentAttribute>
     *       <Name>
     *         <NameValue type="TextString" value="$NAME_0"/>
     *         <NameType type="Enumeration" value="UninterpretedTextString"/>
     *       </Name>
     *     </CurrentAttribute>
     *     <NewAttribute>
     *       <Name>
     *         <NameValue type="TextString" value="$NAME_1"/>
     *         <NameType type="Enumeration" value="UninterpretedTextString"/>
     *       </Name>
     *     </NewAttribute>
     *   </RequestPayload> */
    check(s, OP, "Modify Attribute", "one instance of a multi-valued attribute",
          "Create with a Name; Add Attribute (a second Name); Get Attributes; Modify Attribute "
          "(Current Attribute: the first Name, New Attribute: a third Name); Get Attributes",
          modify_multi_valued, NULL);

    /* [operations/delete-attribute/by-attribute-reference]
     * The Comment, named by its tag, is no longer there.
     * KMIP: Delete Attribute (6.1.13 in 2.0 and 2.1, 6.1.18 in 3.0); Comment (4.9).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="DeleteAttribute"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <AttributeReference type="Enumeration" value="Comment"/>
     *   </RequestPayload> */
    check(s, OP, "Delete Attribute", "by Attribute Reference",
          "Create; Add Attribute (Comment); Get Attributes; Delete Attribute (Attribute "
          "Reference: Comment); Get Attributes",
          delete_by_reference, NULL);
    /* [operations/delete-attribute/by-current-attribute]
     * Of two Names, the one given with its value is no longer there, and the other stays.
     * KMIP: Delete Attribute (6.1.13 in 2.0 and 2.1, 6.1.18 in 3.0); Name (4.32 in 2.0 and 2.1,
     * 4.36 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="DeleteAttribute"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <CurrentAttribute>
     *       <Name>
     *         <NameValue type="TextString" value="$NAME_0"/>
     *         <NameType type="Enumeration" value="UninterpretedTextString"/>
     *       </Name>
     *     </CurrentAttribute>
     *   </RequestPayload> */
    check(s, OP, "Delete Attribute", "by Current Attribute",
          "Create with a Name; Add Attribute (a second Name); Get Attributes; Delete Attribute "
          "(Current Attribute: the second Name); Get Attributes",
          delete_by_current, NULL);

    /* [operations/adjust-attribute/increment-an-interval]
     * A Protection Period of 100 seconds that is incremented by 5 is of 105.
     * KMIP: Adjust Attribute (6.1.3); Protection Period (4.43 in 2.0 and 2.1, 4.49 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="AdjustAttribute"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <AttributeReference type="Enumeration" value="ProtectionPeriod"/>
     *     <AdjustmentType type="Enumeration" value="Increment"/>
     *     <AdjustmentValue type="Interval" value="5"/>
     *   </RequestPayload> */
    check(s, OP, "Adjust Attribute", "increment an Interval",
          "Create (Protection Period 100); Adjust Attribute (Protection Period, Increment, 5); "
          "Get Attributes",
          adjust_interval, NULL);
}

/* ---- Encrypt, Decrypt, Sign, Signature Verify, MAC, MAC Verify, Hash, RNG -------- */

static bool encrypt_gcm(session *s, const void *argument)
{
    (void)argument;
    kmip_bytes material = kit_bytes(s, 6, 32);
    const char *id = NULL;
    if (!kit_register_symmetric(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_AES, material, CIPHER_USAGE,
                                &id)) {
        return false;
    }
    kmip_bytes plaintext = text_bytes("a message for one reader");
    kmip_encrypt_request request = KMIP_ENCRYPT_REQUEST_INIT;
    request.unique_identifier.text = id;
    /* Random IV is how a client asks the server for the IV (KMIP 2.1, section
     * 4.16): without it a server may refuse. */
    request.cryptographic_parameters = gcm_random_iv(s);
    request.data = data_of(plaintext);
    kmip_encrypt_response encrypted = KMIP_ENCRYPT_RESPONSE_INIT;
    if (!GO(s, "Encrypt", kmip_encrypt, &request, &encrypted)) {
        return false;
    }
    if (encrypted.data.data == NULL) {
        return fail_wrong(s, "no Data");
    }
    if (encrypted.iv_counter_nonce.data == NULL) {
        return fail_wrong(s, "no IV/Counter/Nonce in the response");
    }
    if (encrypted.authenticated_encryption_tag.data == NULL) {
        return fail_wrong(s, "no Authenticated Encryption Tag in the response");
    }
    if (!is_sealed(s, encrypted.iv_counter_nonce, encrypted.authenticated_encryption_tag)) {
        return false;
    }
    kmip_bytes opened = {NULL, 0};
    bool same = local_open(s, local_aes_gcm(material), material, encrypted.iv_counter_nonce,
                           no_bytes(), encrypted.data, encrypted.authenticated_encryption_tag,
                           &opened) &&
                bytes_equal(opened, plaintext);
    return ensure(s, same, "OpenSSL cannot decrypt what the server encrypted");
}

static bool decrypt_gcm(session *s, const void *argument)
{
    (void)argument;
    kmip_bytes material = kit_bytes(s, 7, 32);
    const char *id = NULL;
    if (!kit_register_symmetric(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_AES, material, CIPHER_USAGE,
                                &id)) {
        return false;
    }
    kmip_bytes plaintext = text_bytes("a message for one reader");
    kmip_bytes iv = kit_bytes(s, 8, 12);
    kmip_bytes ciphertext, tag;
    if (!local_ok(s, local_seal(s, local_aes_gcm(material), material, iv, no_bytes(), plaintext,
                                &ciphertext, &tag))) {
        return false;
    }
    kmip_decrypt_request request = KMIP_DECRYPT_REQUEST_INIT;
    request.unique_identifier.text = id;
    request.cryptographic_parameters = gcm(s);
    request.data = data_of(ciphertext);
    request.iv_counter_nonce = iv;
    request.authenticated_encryption_tag = tag;
    kmip_decrypt_response decrypted = KMIP_DECRYPT_RESPONSE_INIT;
    if (!GO(s, "Decrypt", kmip_decrypt, &request, &decrypted)) {
        return false;
    }
    return ensure(s, decrypted.data.data != NULL && bytes_equal(decrypted.data, plaintext),
                  "Decrypt returned other data");
}

/* The parameters of RSASSA-PSS with SHA-256. */
static kmip_item *pss_sha256(session *s)
{
    return kit_padded(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA, KMIP_PADDING_METHOD_PSS,
                      KMIP_HASHING_ALGORITHM_SHA_256);
}

static bool sign_pss(session *s, const void *argument)
{
    (void)argument;
    const char *private_id = NULL, *public_id = NULL;
    if (!kit_key_pair(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA, 2048, 0,
                      KMIP_CRYPTOGRAPHIC_USAGE_MASK_SIGN, KMIP_CRYPTOGRAPHIC_USAGE_MASK_VERIFY,
                      &private_id, &public_id)) {
        return false;
    }
    kmip_bytes data = text_bytes("signed by the server");
    kmip_sign_request request = KMIP_SIGN_REQUEST_INIT;
    request.unique_identifier.text = private_id;
    request.cryptographic_parameters = pss_sha256(s);
    request.data = data_of(data);
    kmip_sign_response signed_data = KMIP_SIGN_RESPONSE_INIT;
    if (!GO(s, "Sign", kmip_sign, &request, &signed_data)) {
        return false;
    }
    if (signed_data.signature_data.data == NULL) {
        return fail_wrong(s, "no Signature Data");
    }
    kmip_bytes spki;
    if (!kit_public_key_info(s, public_id, &spki)) {
        return false;
    }
    EVP_PKEY *key = local_public_key_from_der(s, spki);
    if (!local_ok(s, key != NULL)) {
        return false;
    }
    bool valid = false;
    if (!local_ok(s, local_verify(s, key, KMIP_HASHING_ALGORITHM_SHA_256, LOCAL_RSA_PSS, data,
                                  signed_data.signature_data, &valid))) {
        return false;
    }
    return ensure(s, valid, "OpenSSL does not accept the server's signature");
}

bool expect_invalid(session *s, const char *what, bool answered, uint32_t indicator)
{
    if (answered) {
        return ensure(s, indicator == KMIP_VALIDITY_INDICATOR_INVALID,
                      "%s gives %s, expected Invalid", what,
                      maybe_enum(s, KMIP_TAG_VALIDITY_INDICATOR, indicator));
    }
    if (!was_refused(s)) {
        return false;
    }
    note(s, "%s: refused with %s instead of answering Invalid", what, refusal_reason(s));
    forgive(s);
    return true;
}

static bool signature_verify_pss(session *s, const void *argument)
{
    (void)argument;
    EVP_PKEY *key = local_rsa();
    kmip_bytes spki;
    if (!local_ok(s, local_public_key_to_der(s, key, &spki))) {
        return false;
    }
    const kmip_item *object =
        keep_item(s, make_key(KMIP_TAG_PUBLIC_KEY,
                              make_key_block(KMIP_KEY_FORMAT_TYPE_X_509, spki,
                                             KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA, 2048)));
    const char *public_id = NULL;
    if (!kit_register(s, object,
                      kit_key_attributes(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA, 2048,
                                         KMIP_CRYPTOGRAPHIC_USAGE_MASK_VERIFY),
                      &public_id) ||
        !kit_activate(s, public_id)) {
        return false;
    }
    kmip_bytes data = text_bytes("signed by the client");
    kmip_bytes signature;
    if (!local_ok(s, local_sign(s, key, KMIP_HASHING_ALGORITHM_SHA_256, LOCAL_RSA_PSS, data,
                                &signature))) {
        return false;
    }
    kmip_signature_verify_request request = KMIP_SIGNATURE_VERIFY_REQUEST_INIT;
    request.unique_identifier.text = public_id;
    request.cryptographic_parameters = pss_sha256(s);
    request.data = data_of(data);
    request.signature_data = signature;
    kmip_signature_verify_response verified = KMIP_SIGNATURE_VERIFY_RESPONSE_INIT;
    if (!GO(s, "Signature Verify", kmip_signature_verify, &request, &verified)) {
        return false;
    }
    if (!ensure(s, verified.validity_indicator == KMIP_VALIDITY_INDICATOR_VALID,
                "a valid signature gives %s",
                maybe_enum(s, KMIP_TAG_VALIDITY_INDICATOR, verified.validity_indicator))) {
        return false;
    }
    request.cryptographic_parameters = pss_sha256(s);
    request.data = data_of(text_bytes("signed by someone else"));
    kmip_signature_verify_response altered = KMIP_SIGNATURE_VERIFY_RESPONSE_INIT;
    bool answered = GO(s, "Signature Verify of altered data", kmip_signature_verify, &request,
                       &altered);
    return expect_invalid(s, "Signature Verify of altered data", answered,
                          altered.validity_indicator);
}

/* The parameters that name HMAC-SHA256 and nothing else. */
static kmip_item *hmac_sha256(session *s)
{
    return kit_padded(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_HMAC_SHA256, 0, 0);
}

static bool mac_hmac(session *s, const void *argument)
{
    (void)argument;
    kmip_bytes material = kit_bytes(s, 9, 32);
    const char *id = NULL;
    if (!kit_register_symmetric(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_HMAC_SHA256, material, MAC_USAGE,
                                &id)) {
        return false;
    }
    kmip_bytes data = text_bytes("authenticated by the server");
    kmip_mac_request request = KMIP_MAC_REQUEST_INIT;
    request.unique_identifier.text = id;
    request.cryptographic_parameters = hmac_sha256(s);
    request.data = data_of(data);
    kmip_mac_response mac = KMIP_MAC_RESPONSE_INIT;
    if (!GO(s, "MAC", kmip_mac, &request, &mac)) {
        return false;
    }
    /* Absent on one side and present on the other is different too. */
    kmip_bytes expected = {NULL, 0};
    if (!local_hmac(s, KMIP_HASHING_ALGORITHM_SHA_256, material, data, &expected)) {
        expected = (kmip_bytes){NULL, 0};
    }
    return ensure(s, bytes_equal(mac.mac_data, expected), "MAC Data is %s, OpenSSL computes %s",
                  kit_hex(s, mac.mac_data), kit_hex(s, expected));
}

static bool mac_verify_hmac(session *s, const void *argument)
{
    (void)argument;
    kmip_bytes material = kit_bytes(s, 10, 32);
    const char *id = NULL;
    if (!kit_register_symmetric(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_HMAC_SHA256, material, MAC_USAGE,
                                &id)) {
        return false;
    }
    kmip_bytes data = text_bytes("authenticated by the client");
    kmip_bytes mac;
    if (!local_ok(s, local_hmac(s, KMIP_HASHING_ALGORITHM_SHA_256, material, data, &mac))) {
        return false;
    }
    kmip_mac_verify_request request = KMIP_MAC_VERIFY_REQUEST_INIT;
    request.unique_identifier.text = id;
    request.cryptographic_parameters = hmac_sha256(s);
    request.data = data_of(data);
    request.mac_data = mac;
    kmip_mac_verify_response verified = KMIP_MAC_VERIFY_RESPONSE_INIT;
    if (!GO(s, "MAC Verify", kmip_mac_verify, &request, &verified)) {
        return false;
    }
    if (!ensure(s, verified.validity_indicator == KMIP_VALIDITY_INDICATOR_VALID,
                "a valid MAC gives %s",
                maybe_enum(s, KMIP_TAG_VALIDITY_INDICATOR, verified.validity_indicator))) {
        return false;
    }
    request.cryptographic_parameters = hmac_sha256(s);
    request.data = data_of(text_bytes("something else"));
    kmip_mac_verify_response altered = KMIP_MAC_VERIFY_RESPONSE_INIT;
    bool answered = GO(s, "MAC Verify of altered data", kmip_mac_verify, &request, &altered);
    return expect_invalid(s, "MAC Verify of altered data", answered, altered.validity_indicator);
}

static bool hash_sha256(session *s, const void *argument)
{
    (void)argument;
    kmip_bytes data = text_bytes("abc");
    crypto_parameters parameters = {0};
    parameters.hashing_algorithm = KMIP_HASHING_ALGORITHM_SHA_256;
    kmip_hash_request request = KMIP_HASH_REQUEST_INIT;
    request.cryptographic_parameters = kit_parameters(s, &parameters);
    request.data = data_of(data);
    kmip_hash_response hashed = KMIP_HASH_RESPONSE_INIT;
    if (!GO(s, "Hash", kmip_hash, &request, &hashed)) {
        return false;
    }
    kmip_bytes expected;
    if (!local_ok(s, local_hashed(s, KMIP_HASHING_ALGORITHM_SHA_256, data, &expected))) {
        return false;
    }
    return ensure(s, hashed.data.data != NULL && bytes_equal(hashed.data, expected),
                  "the digest is not SHA-256 of the data");
}

static bool rng_retrieve_twice(session *s, const void *argument)
{
    (void)argument;
    kmip_rng_retrieve_request request = KMIP_RNG_RETRIEVE_REQUEST_INIT;
    request.data_length = 32;
    kmip_rng_retrieve_response first = KMIP_RNG_RETRIEVE_RESPONSE_INIT, second = KMIP_RNG_RETRIEVE_RESPONSE_INIT;
    if (!GO(s, "RNG Retrieve", kmip_rng_retrieve, &request, &first) ||
        !GO(s, "RNG Retrieve", kmip_rng_retrieve, &request, &second)) {
        return false;
    }
    if (!ensure(s, first.data.len == 32 && second.data.len == 32,
                "the server returned %zu and %zu bytes", first.data.len, second.data.len)) {
        return false;
    }
    return ensure(s, !bytes_equal(first.data, second.data),
                  "two requests returned the same bytes");
}

static bool rng_seed_32(session *s, const void *argument)
{
    (void)argument;
    kmip_rng_seed_request request = KMIP_RNG_SEED_REQUEST_INIT;
    request.data = kit_bytes(s, 11, 32);
    kmip_rng_seed_response seeded = KMIP_RNG_SEED_RESPONSE_INIT;
    if (!GO(s, "RNG Seed", kmip_rng_seed, &request, &seeded)) {
        return false;
    }
    note(s, "Data Length in the response: %d", (int)seeded.data_length);
    return ensure(s, seeded.data_length >= 0 && seeded.data_length <= 32,
                  "the server says it used %d of 32 bytes", (int)seeded.data_length);
}

static void cryptography(session *s)
{
    /* [operations/encrypt/aes-256-gcm-iv-from-the-server]
     * The server makes the IV, because it is asked for a Random IV, and gives it with the tag:
     * OpenSSL opens the result with the key that was registered.
     * It makes 3 checks: Encrypt | Data | Authenticated Encryption Tag.
     * KMIP: Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Cryptographic Parameters (4.16 in 2.0
     * and 2.1, 4.18 in 3.0).
     * It sends, in KMIP 2.1, for Encrypt:
     *   <Operation type="Enumeration" value="Encrypt"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <CryptographicParameters>
     *       <BlockCipherMode type="Enumeration" value="GCM"/>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <RandomIV type="Boolean" value="true"/>
     *       <TagLength type="Integer" value="16"/>
     *     </CryptographicParameters>
     *     <Data type="ByteString" value="(24 bytes)"/>
     *   </RequestPayload> */
    check(s, OP, "Encrypt", "AES-256-GCM, IV from the server",
          "Register; Encrypt (AES, GCM, Random IV, no IV/Counter/Nonce); decrypt here with OpenSSL",
          encrypt_gcm, NULL);
    also(s, AREA_BASE_OBJECT, "Data");
    also(s, AREA_BASE_OBJECT, "Authenticated Encryption Tag");
    /* [operations/decrypt/aes-256-gcm-encrypted-here]
     * What OpenSSL encrypted with the key that was registered, the server decrypts, with the IV and
     * the tag it is given.
     * KMIP: Decrypt (6.1.11 in 2.0 and 2.1, 6.1.16 in 3.0); Cryptographic Parameters (4.16 in 2.0
     * and 2.1, 4.18 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Decrypt"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <CryptographicParameters>
     *       <BlockCipherMode type="Enumeration" value="GCM"/>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <TagLength type="Integer" value="16"/>
     *     </CryptographicParameters>
     *     <Data type="ByteString" value="(24 bytes)"/>
     *     <IVCounterNonce type="ByteString" value="0827466584A3C2E1001F3E5D"/>
     *     <AuthenticatedEncryptionTag type="ByteString" value="BD6AFF6A56C9BBC5008A06C45B9A0E86"/>
     *   </RequestPayload> */
    check(s, OP, "Decrypt", "AES-256-GCM, encrypted here",
          "Register; Activate; encrypt here with OpenSSL; Decrypt (AES, GCM, IV, tag)",
          decrypt_gcm, NULL);

    /* [operations/sign/rsa-2048-rsassa-pss-with-sha-256]
     * OpenSSL verifies the signature with the public key of the pair that the server made.
     * It makes 2 checks: Sign | Signature Data.
     * KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Cryptographic Parameters (4.16 in
     * 2.0 and 2.1, 4.18 in 3.0).
     * It sends, in KMIP 2.1, for Sign:
     *   <Operation type="Enumeration" value="Sign"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <CryptographicParameters>
     *       <PaddingMethod type="Enumeration" value="PSS"/>
     *       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
     *       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
     *       <SaltLength type="Integer" value="32"/>
     *       <MaskGenerator type="Enumeration" value="MGF1"/>
     *       <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
     *     </CryptographicParameters>
     *     <Data type="ByteString" value="(20 bytes)"/>
     *   </RequestPayload> */
    check(s, OP, "Sign", "RSA-2048, RSASSA-PSS with SHA-256",
          "Create Key Pair (RSA 2048); Activate; Sign (RSA, PSS, SHA-256); Get the public key; "
          "verify here with OpenSSL",
          sign_pss, NULL);
    also(s, AREA_BASE_OBJECT, "Signature Data");
    /* [operations/signature-verify/rsa-2048-rsassa-pss-with-sha-256]
     * A signature made by OpenSSL is Valid for its data, and is not for other data.
     * KMIP: Signature Verify (6.1.50 in 2.0, 6.1.56 in 2.1, 6.1.63 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="SignatureVerify"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <CryptographicParameters>
     *       <PaddingMethod type="Enumeration" value="PSS"/>
     *       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
     *       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
     *       <SaltLength type="Integer" value="32"/>
     *       <MaskGenerator type="Enumeration" value="MGF1"/>
     *       <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
     *     </CryptographicParameters>
     *     <Data type="ByteString" value="(20 bytes)"/>
     *     <SignatureData type="ByteString" value="(bytes)"/>
     *   </RequestPayload> */
    check(s, OP, "Signature Verify", "RSA-2048, RSASSA-PSS with SHA-256, signed here",
          "Register an RSA public key (X.509); Activate; sign here with OpenSSL; Signature "
          "Verify (valid, then altered data)",
          signature_verify_pss, NULL);

    /* [operations/mac/hmac-sha256]
     * The MAC is the one that OpenSSL computes with the same key.
     * It makes 2 checks: MAC | MAC Data.
     * KMIP: MAC (6.1.31 in 2.0, 6.1.32 in 2.1, 6.1.38 in 3.0).
     * It sends, in KMIP 2.1, for MAC:
     *   <Operation type="Enumeration" value="MAC"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <CryptographicParameters>
     *       <CryptographicAlgorithm type="Enumeration" value="HMAC_SHA256"/>
     *     </CryptographicParameters>
     *     <Data type="ByteString" value="(27 bytes)"/>
     *   </RequestPayload> */
    check(s, OP, "MAC", "HMAC-SHA256",
          "Register (HMAC-SHA256 key); Activate; MAC; compare with OpenSSL", mac_hmac, NULL);
    also(s, AREA_BASE_OBJECT, "MAC Data");
    /* [operations/mac-verify/hmac-sha256-computed-here]
     * A MAC computed by OpenSSL is Valid for its data, and is not for other data.
     * KMIP: MAC Verify (6.1.32 in 2.0, 6.1.33 in 2.1, 6.1.39 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="MACVerify"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <CryptographicParameters>
     *       <CryptographicAlgorithm type="Enumeration" value="HMAC_SHA256"/>
     *     </CryptographicParameters>
     *     <Data type="ByteString" value="(27 bytes)"/>
     *     <MACData type="ByteString" value="(32 bytes)"/>
     *   </RequestPayload> */
    check(s, OP, "MAC Verify", "HMAC-SHA256, computed here",
          "Register (HMAC-SHA256 key); Activate; MAC Verify (valid, then altered data)",
          mac_verify_hmac, NULL);

    /* [operations/hash/sha-256]
     * The hash is the one that OpenSSL computes.
     * KMIP: Hash (6.1.23 in 2.0, 6.1.24 in 2.1, 6.1.30 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Hash"/>
     *   <RequestPayload>
     *     <CryptographicParameters>
     *       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
     *     </CryptographicParameters>
     *     <Data type="ByteString" value="616263"/>
     *   </RequestPayload> */
    check(s, OP, "Hash", "SHA-256", "Hash (SHA-256); compare with OpenSSL", hash_sha256, NULL);

    /* [operations/rng-retrieve/32-bytes]
     * The server gives 32 random bytes, and others the second time.
     * It makes 2 checks: RNG Retrieve | Data Length.
     * KMIP: RNG Retrieve (6.1.45 in 2.0, 6.1.49 in 2.1, 6.1.56 in 3.0).
     * It sends, in KMIP 2.1, for RNG Retrieve:
     *   <Operation type="Enumeration" value="RNGRetrieve"/>
     *   <RequestPayload>
     *     <DataLength type="Integer" value="32"/>
     *   </RequestPayload> */
    check(s, OP, "RNG Retrieve", "32 bytes", "RNG Retrieve (Data Length 32), twice",
          rng_retrieve_twice, NULL);
    also(s, AREA_BASE_OBJECT, "Data Length");
    /* [operations/rng-seed/32-bytes]
     * The server takes a seed, and says how many of its 32 bytes it used.
     * KMIP: RNG Seed (6.1.46 in 2.0, 6.1.50 in 2.1, 6.1.57 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="RNGSeed"/>
     *   <RequestPayload>
     *     <Data type="ByteString" value="(32 bytes)"/>
     *   </RequestPayload> */
    check(s, OP, "RNG Seed", "32 bytes", "RNG Seed (Data: 32 bytes)", rng_seed_32, NULL);
}

/* ---- Derive Key, Re-key, Re-key Key Pair, Create Key Pair ------------------------- */

static bool create_key_pair_rsa(session *s, const void *argument)
{
    (void)argument;
    const char *private_id = NULL, *public_id = NULL;
    if (!kit_create_key_pair(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA, 2048, 0,
                             KMIP_CRYPTOGRAPHIC_USAGE_MASK_SIGN,
                             KMIP_CRYPTOGRAPHIC_USAGE_MASK_VERIFY, &private_id, &public_id)) {
        return false;
    }
    const kmip_item *private_object = NULL, *public_object = NULL;
    if (!kit_get(s, private_id, &private_object)) {
        return false;
    }
    if (!ensure(s, kit_object_type(private_object) == KMIP_OBJECT_TYPE_PRIVATE_KEY,
                "the private key is a %s", kit_describe(s, private_object))) {
        return false;
    }
    if (!kit_get(s, public_id, &public_object)) {
        return false;
    }
    if (!ensure(s, kit_object_type(public_object) == KMIP_OBJECT_TYPE_PUBLIC_KEY,
                "the public key is a %s", kit_describe(s, public_object))) {
        return false;
    }
    return expect_link(s, private_id, KMIP_LINK_TYPE_PUBLIC_KEY_LINK, public_id) &&
           expect_link(s, public_id, KMIP_LINK_TYPE_PRIVATE_KEY_LINK, private_id);
}

static bool derive_key_pbkdf2(session *s, const void *argument)
{
    (void)argument;
    kmip_bytes password = text_bytes("correct horse battery staple");
    const char *base = NULL;
    if (!register_password(s, password, &base)) {
        return false;
    }
    kmip_bytes salt = kit_bytes(s, 12, 16);
    crypto_parameters hash = {0};
    hash.hashing_algorithm = KMIP_HASHING_ALGORITHM_SHA_256;
    kmip_item *parameters = keep_item(s, kmip_item_structure(KMIP_TAG_DERIVATION_PARAMETERS));
    kmip_item_add(parameters, make_parameters(&hash));
    kmip_item_add(parameters, kmip_item_bytes(KMIP_TAG_SALT, salt.data, salt.len));
    kmip_item_add(parameters, kmip_item_integer(KMIP_TAG_ITERATION_COUNT, 1000));

    kmip_id from = id_of(base);
    kmip_derive_key_request request = KMIP_DERIVE_KEY_REQUEST_INIT;
    request.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    request.unique_identifiers.items = &from;
    request.unique_identifiers.count = 1;
    request.derivation_method = KMIP_DERIVATION_METHOD_PBKDF2;
    request.derivation_parameters = parameters;
    request.attributes = aes_256_attributes(s);
    kmip_derive_key_response derived = KMIP_DERIVE_KEY_RESPONSE_INIT;
    if (!GO(s, "Derive Key", kmip_derive_key, &request, &derived)) {
        return false;
    }
    track(s, derived.unique_identifier.text);
    kmip_bytes key;
    if (!kit_get_bytes(s, derived.unique_identifier.text, &key)) {
        return false;
    }
    kmip_bytes expected = {NULL, 0};
    bool same = local_pbkdf2(s, KMIP_HASHING_ALGORITHM_SHA_256, password, salt, 1000, 32,
                             &expected) &&
                bytes_equal(key, expected);
    return ensure(s, same, "the derived key is not PBKDF2-HMAC-SHA256 of the password");
}

bool re_key(session *s, const char *old, const uint32_t *offset,
            const kmip_attributes *attributes, const char **new_id)
{
    kmip_re_key_request request = KMIP_RE_KEY_REQUEST_INIT;
    request.unique_identifier.text = old;
    request.offset = offset;
    request.attributes = attributes;
    kmip_re_key_response answer = KMIP_RE_KEY_RESPONSE_INIT;
    if (!GO(s, "Re-key", kmip_re_key, &request, &answer)) {
        return false;
    }
    *new_id = answer.unique_identifier.text;
    track(s, *new_id);
    return ensure(s, strcmp(*new_id, old) != 0, "Re-key returned the same Unique Identifier");
}

static bool re_key_active(session *s, const void *argument)
{
    (void)argument;
    const char *old = NULL, *new_id = NULL;
    kmip_bytes old_key, new_key;
    uint32_t state = 0;
    /* The old key is read before Re-key: after it a server may have
     * deactivated it, and not let Get read it. */
    if (!kit_active_aes(s, 256, CIPHER_USAGE, &old) || !kit_get_bytes(s, old, &old_key) ||
        !re_key(s, old, NULL, NULL, &new_id) || !kit_get_bytes(s, new_id, &new_key) ||
        !kit_state(s, old, &state)) {
        return false;
    }
    note(s, "State of the old key: %s", enum_name(s, KMIP_TAG_STATE, state));
    if (!ensure(s, new_key.len == 32 && !bytes_equal(new_key, old_key),
                "the new key is not a different 256-bit key")) {
        return false;
    }
    return expect_link(s, new_id, KMIP_LINK_TYPE_REPLACED_OBJECT_LINK, old) &&
           expect_link(s, old, KMIP_LINK_TYPE_REPLACEMENT_OBJECT_LINK, new_id);
}

static bool re_key_with_offset(session *s, const void *argument)
{
    (void)argument;
    const char *old = NULL, *new_id = NULL;
    if (!kit_active_aes(s, 256, CIPHER_USAGE, &old) ||
        !re_key(s, old, &(uint32_t){3600}, NULL, &new_id)) {
        return false;
    }
    uint32_t state = 0;
    if (!kit_state(s, new_id, &state)) {
        return false;
    }
    const char *state_name = enum_name(s, KMIP_TAG_STATE, state);
    note(s, "State of the new key: %s", state_name);
    /* Activation Date = Initial Date + Offset, so the key is not
     * active yet (2.1 §6.1.40). */
    if (!ensure(s, state == KMIP_STATE_PRE_ACTIVE,
                "the new key is %s; with an Offset in the future it must be Pre-Active",
                state_name)) {
        return false;
    }
    static const uint32_t DATES[] = {KMIP_TAG_INITIAL_DATE, KMIP_TAG_ACTIVATION_DATE};
    item_array dates;
    if (!kit_attributes(s, new_id, DATES, 2, &dates)) {
        return false;
    }
    int64_t initial = 0, activation = 0;
    bool has_initial = kmip_item_get_date_time(items_get(dates, KMIP_TAG_INITIAL_DATE), &initial);
    bool has_activation =
        kmip_item_get_date_time(items_get(dates, KMIP_TAG_ACTIVATION_DATE), &activation);
    /* A few seconds: the server may read its clock twice. */
    return ensure(s,
                  has_initial && has_activation && activation >= initial + 3595 &&
                      activation <= initial + 3605,
                  "Initial Date %s and Activation Date %s are not 3600 seconds apart",
                  has_initial ? keep_format(s, "Some(%lld)", (long long)initial) : "None",
                  has_activation ? keep_format(s, "Some(%lld)", (long long)activation) : "None");
}

static bool re_key_key_pair_rsa(session *s, const void *argument)
{
    (void)argument;
    const char *private_id = NULL, *public_id = NULL;
    if (!kit_key_pair(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA, 2048, 0,
                      KMIP_CRYPTOGRAPHIC_USAGE_MASK_SIGN, KMIP_CRYPTOGRAPHIC_USAGE_MASK_VERIFY,
                      &private_id, &public_id)) {
        return false;
    }
    kmip_re_key_key_pair_request request = KMIP_RE_KEY_KEY_PAIR_REQUEST_INIT;
    request.private_key_unique_identifier.text = private_id;
    kmip_re_key_key_pair_response answer = KMIP_RE_KEY_KEY_PAIR_RESPONSE_INIT;
    if (!GO(s, "Re-key Key Pair", kmip_re_key_key_pair, &request, &answer)) {
        return false;
    }
    const char *new_private = answer.private_key_unique_identifier.text;
    const char *new_public = answer.public_key_unique_identifier.text;
    track(s, new_public);
    track(s, new_private);
    if (!ensure(s, strcmp(new_private, private_id) != 0,
                "Re-key Key Pair returned the same private key") ||
        !ensure(s, strcmp(new_public, public_id) != 0,
                "Re-key Key Pair returned the same public key")) {
        return false;
    }
    return expect_link(s, new_private, KMIP_LINK_TYPE_PUBLIC_KEY_LINK, new_public) &&
           expect_link(s, new_private, KMIP_LINK_TYPE_REPLACED_OBJECT_LINK, private_id) &&
           expect_link(s, private_id, KMIP_LINK_TYPE_REPLACEMENT_OBJECT_LINK, new_private);
}

static void key_derivation_and_rotation(session *s)
{
    /* [operations/create-key-pair/rsa-2048]
     * Get gives a private and a public key, and each has a Link to the other.
     * KMIP: Create Key Pair (6.1.9 in 2.0 and 2.1, 6.1.11 in 3.0); Link (4.31 in 2.0 and 2.1).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="CreateKeyPair"/>
     *   <RequestPayload>
     *     <CommonAttributes>
     *       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
     *       <CryptographicLength type="Integer" value="2048"/>
     *     </CommonAttributes>
     *     <PrivateKeyAttributes>
     *       <Name>
     *         <NameValue type="TextString" value="$NAME_0-private"/>
     *         <NameType type="Enumeration" value="UninterpretedTextString"/>
     *       </Name>
     *       <CryptographicUsageMask type="Integer" value="Sign"/>
     *     </PrivateKeyAttributes>
     *     <PublicKeyAttributes>
     *       <Name>
     *         <NameValue type="TextString" value="$NAME_0-public"/>
     *         <NameType type="Enumeration" value="UninterpretedTextString"/>
     *       </Name>
     *       <CryptographicUsageMask type="Integer" value="Verify"/>
     *     </PublicKeyAttributes>
     *   </RequestPayload> */
    check(s, OP, "Create Key Pair", "RSA-2048",
          "Create Key Pair (RSA, 2048, Sign / Verify); Get both; Get Attributes (Link)",
          create_key_pair_rsa, NULL);

    /* [operations/derive-key/pbkdf2-with-hmac-sha256]
     * The key derived from a password is the one that OpenSSL derives with the same salt and
     * iterations.
     * KMIP: Derive Key (6.1.14 in 2.0 and 2.1, 6.1.19 in 3.0); Derivation Parameters (7.8 in 2.0,
     * 7.12 in 2.1, 7.13 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="DeriveKey"/>
     *   <RequestPayload>
     *     <ObjectType type="Enumeration" value="SymmetricKey"/>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <DerivationMethod type="Enumeration" value="PBKDF2"/>
     *     <DerivationParameters>
     *       <CryptographicParameters>
     *         <HashingAlgorithm type="Enumeration" value="SHA_256"/>
     *       </CryptographicParameters>
     *       <Salt type="ByteString" value="0C2B4A6988A7C6E504234261809FBEDD"/>
     *       <IterationCount type="Integer" value="1000"/>
     *     </DerivationParameters>
     *     <Attributes>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <CryptographicLength type="Integer" value="256"/>
     *       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
     *     </Attributes>
     *   </RequestPayload> */
    check(s, OP, "Derive Key", "PBKDF2 with HMAC-SHA256",
          "Register (Secret Data, Password, Derive Key); Activate; Derive Key (PBKDF2, SHA-256, "
          "salt, 1000 iterations, AES-256); Get; compare with OpenSSL",
          derive_key_pbkdf2, NULL);

    /* [operations/re-key/an-active-aes-key]
     * The new key is another object with other bytes, and is linked to the old one, which stays.
     * KMIP: Re-key (6.1.42 in 2.0, 6.1.46 in 2.1, 6.1.53 in 3.0); Link (4.31 in 2.0 and 2.1).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="ReKey"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *   </RequestPayload> */
    check(s, OP, "Re-key", "an Active AES key",
          "Create; Activate; Get; Re-key; Get the new key; Get Attributes (Link) of both",
          re_key_active, NULL);
    /* [operations/re-key/with-an-offset]
     * With an Offset of an hour the new key is Pre-Active, and its Activation Date is an hour after
     * its Initial Date.
     * KMIP: Re-key (6.1.42 in 2.0, 6.1.46 in 2.1, 6.1.53 in 3.0); Activation Date (4.1); Initial
     * Date (4.25 in 2.0 and 2.1, 4.28 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="ReKey"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <Offset type="Interval" value="3600"/>
     *   </RequestPayload> */
    check(s, OP, "Re-key", "with an Offset",
          "Create; Activate; Re-key (Offset 3600); Get Attributes (State, Initial Date, "
          "Activation Date)",
          re_key_with_offset, NULL);

    /* [operations/re-key-key-pair/an-active-rsa-2048-pair]
     * Both keys of the new pair are other objects, linked to the old ones.
     * KMIP: Re-key Key Pair (6.1.43 in 2.0, 6.1.47 in 2.1, 6.1.54 in 3.0); Link (4.31 in 2.0 and
     * 2.1).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="ReKeyKeyPair"/>
     *   <RequestPayload>
     *     <PrivateKeyUniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *   </RequestPayload> */
    check(s, OP, "Re-key Key Pair", "an Active RSA-2048 pair",
          "Create Key Pair; Activate; Re-key Key Pair; Get Attributes (Link) of the new and old "
          "private keys",
          re_key_key_pair_rsa, NULL);
}

bool register_password(session *s, kmip_bytes password, const char **id)
{
    /* A Raw key block with its length and no algorithm. */
    int32_t bits = (int32_t)(password.len * 8);
    kmip_item *secret = keep_item(s, kmip_item_structure(KMIP_TAG_SECRET_DATA));
    kmip_item_add(secret, kmip_item_enumeration(KMIP_TAG_SECRET_DATA_TYPE,
                                                KMIP_SECRET_DATA_TYPE_PASSWORD));
    kmip_item_add(secret, make_key_block(KMIP_KEY_FORMAT_TYPE_RAW, password, 0, bits));
    kmip_attributes *attributes = keep_attributes(s);
    kmip_attributes_add_mask(attributes, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK,
                             KMIP_CRYPTOGRAPHIC_USAGE_MASK_DERIVE_KEY);
    return kit_register(s, secret, attributes, id) && kit_activate(s, *id);
}

bool expect_link(session *s, const char *from, uint32_t link_type, const char *to)
{
    item_array links;
    if (!kit_attributes(s, from, &(uint32_t){link_tag(s, link_type)}, 1, &links)) {
        return false;
    }
    const kmip_item *wanted = keep_item(s, make_link_attribute(s, link_type, to));
    return ensure(s, items_contain(links, wanted), "%s has no %s to %s; its links: %s", from,
                  enum_name(s, KMIP_TAG_LINK_TYPE, link_type), to, items_line(s, links));
}

/* ---- Certify, Re-certify, Validate -------------------------------------------------- */

/* Adds the attributes of a certificate subject, as KMIP 2.x defines them:
 * one attribute each. */
static void add_subject_attributes(kmip_attributes *attributes, const char *common_name)
{
    kmip_attributes_add_text(attributes, KMIP_TAG_CERTIFICATE_SUBJECT_CN, common_name);
    kmip_attributes_add_text(attributes, KMIP_TAG_CERTIFICATE_SUBJECT_O,
                             "KMIPKit interoperability");
    kmip_attributes_add_text(attributes, KMIP_TAG_CERTIFICATE_SUBJECT_C, "ES");
}

/* The same subject inside the structure Cosmian KMS reads, Certificate
 * Attributes. Nobody owns the item. */
static kmip_item *cosmian_subject(const char *common_name)
{
    kmip_cosmian_certificate_attributes fields = KMIP_COSMIAN_CERTIFICATE_ATTRIBUTES_INIT;
    fields.subject_cn = common_name;
    fields.subject_o = "KMIPKit interoperability";
    fields.subject_c = "ES";
    return kmip_item_cosmian_certificate_attributes(&fields);
}

/* An RSA-2048 pair that can sign certificates, both keys Active. */
static bool certifying_pair(session *s, const char **private_id, const char **public_id)
{
    return kit_key_pair(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA, 2048, 0,
                        KMIP_CRYPTOGRAPHIC_USAGE_MASK_SIGN |
                            KMIP_CRYPTOGRAPHIC_USAGE_MASK_CERTIFICATE_SIGN,
                        KMIP_CRYPTOGRAPHIC_USAGE_MASK_VERIFY, private_id, public_id);
}

/* What a refusal of Certify or Re-certify often means: the server signs with
 * a certificate authority of its own, and has none, or the user may not use
 * it. */
static const char CERTIFY_NEEDS[] =
    "Certify and Re-certify sign with a certificate authority of the server: a refusal can "
    "mean it has none, or this user may not use it";

/* Adds CERTIFY_NEEDS as a note if the server refused Certify or Re-certify as
 * not allowed or not supported. Always returns false. */
static bool certifying(session *s)
{
    const char *reason = refusal_reason(s);
    static const char suffix[] = "Not Supported";
    size_t length = strlen(reason);
    if (strcmp(reason, "Permission Denied") == 0 ||
        (length >= sizeof suffix - 1 &&
         strcmp(reason + length - (sizeof suffix - 1), suffix) == 0)) {
        note(s, "%s", CERTIFY_NEEDS);
    }
    return false;
}

/* Certify the public key `public_id` (NULL: the request says which) with
 * these attributes. */
static bool certify(session *s, const char *step, const char *public_id,
                    uint32_t certificate_request_type, kmip_bytes certificate_request,
                    const kmip_attributes *attributes, const char **certificate)
{
    kmip_certify_request request = KMIP_CERTIFY_REQUEST_INIT;
    request.unique_identifier.text = public_id;
    request.certificate_request_type = certificate_request_type;
    request.certificate_request_value = certificate_request;
    request.attributes = attributes;
    kmip_certify_response certified = KMIP_CERTIFY_RESPONSE_INIT;
    if (!GO(s, step, kmip_certify, &request, &certified)) {
        return certifying(s);
    }
    *certificate = certified.unique_identifier.text;
    track(s, *certificate);
    return true;
}

/* Certify of a new public key, with the subject in the structure of Cosmian KMS
 * or in the attributes of KMIP. */
static bool certified_with(session *s, bool cosmian, const char *common_name,
                           const char **certificate, const char **private_id,
                           const char **public_id)
{
    if (!certifying_pair(s, private_id, public_id)) {
        return false;
    }
    kmip_attributes *attributes = keep_attributes(s);
    kmip_attributes_add_enumeration(attributes, KMIP_TAG_CERTIFICATE_TYPE,
                                    KMIP_CERTIFICATE_TYPE_X_509);
    if (cosmian) {
        kmip_attributes_add_item(attributes, cosmian_subject(common_name));
    } else {
        add_subject_attributes(attributes, common_name);
    }
    return certify(s, "Certify", *public_id, 0, (kmip_bytes){NULL, 0}, attributes, certificate);
}

bool self_signed(session *s, const char *common_name, const char **certificate,
                 const char **private_id, const char **public_id)
{
    bool cosmian = session_flexible(s) && server_is(s, "cosmian");
    if (cosmian) {
        note(s, "the subject is in the structure of the vendor");
    }
    return certified_with(s, cosmian, common_name, certificate, private_id, public_id);
}

/* Certify of a PKCS#10 request made here, with nothing else: the server
 * chooses who signs. Gives the certificate. */
static bool certify_a_request(session *s, const char *common_name, const char **certificate)
{
    kmip_bytes request;
    if (!local_ok(s, local_certificate_request(s, local_rsa(), common_name, &request))) {
        return false;
    }
    return certify(s, "Certify a certificate request", NULL, KMIP_CERTIFICATE_REQUEST_TYPE_PKCS_10,
                   request, NULL, certificate);
}

bool issued(session *s, const char *common_name, const char **certificate)
{
    const char *private_id = NULL, *public_id = NULL;
    if (self_signed(s, common_name, certificate, &private_id, &public_id)) {
        return true;
    }
    if (!was_refused(s)) {
        return false;
    }
    forgive(s);
    if (!certify_a_request(s, common_name, certificate)) {
        return false;
    }
    note(s, "the server did not certify a public key from attributes: the certificate "
            "is of a PKCS#10 request, signed by an authority of the server");
    return true;
}

bool get_certificate(session *s, const char *id, stored_certificate *certificate)
{
    const kmip_item *object = NULL;
    if (!kit_get(s, id, &object) ||
        !ensure(s, kmip_item_tag(object) == KMIP_TAG_CERTIFICATE, "Get returned a %s",
                kit_describe(s, object))) {
        return false;
    }
    certificate->der = child_bytes(object, KMIP_TAG_CERTIFICATE_VALUE);
    certificate->parsed = local_x509_from_der(s, certificate->der);
    return local_ok(s, certificate->parsed != NULL);
}

/* Get of a certificate, which must have the subject the checks ask for with
 * this common name, and this public key. */
static bool expect_certificate(session *s, const char *id, const char *common_name, EVP_PKEY *key,
                               stored_certificate *certificate)
{
    if (!get_certificate(s, id, certificate)) {
        return false;
    }
    X509 *parsed = certificate->parsed;
    const char *subject = local_subject(s, parsed);
    note(s, "subject: %s", subject);
    const struct {
        int field;
        const char *label;
        const char *expected;
    } fields[] = {
        {NID_commonName, "CN", common_name},
        {NID_organizationName, "O", "KMIPKit interoperability"},
        {NID_countryName, "C", "ES"},
    };
    for (size_t i = 0; i < sizeof fields / sizeof fields[0]; i++) {
        if (!ensure(s, local_subject_has(parsed, fields[i].field, fields[i].expected),
                    "the %s of the subject %s is not %s", fields[i].label, subject,
                    fields[i].expected)) {
            return false;
        }
    }
    return local_ok(s, X509_get0_pubkey(parsed) != NULL) &&
           ensure(s, local_same_public_key(parsed, key),
                  "the certificate has another public key");
}

/* The same, with the key of a public key of the server. */
static bool expect_certificate_of(session *s, const char *id, const char *common_name,
                                  const char *public_id)
{
    const kmip_item *block = NULL;
    if (!kit_get_block(s, public_id, 0, &block)) {
        return false;
    }
    EVP_PKEY *key = public_of(s, block);
    stored_certificate certificate;
    return key != NULL && expect_certificate(s, id, common_name, key, &certificate);
}

static bool certify_kmip_subject(session *s, const void *argument)
{
    (void)argument;
    const char *private_id = NULL, *public_id = NULL, *certificate = NULL;
    if (!certifying_pair(s, &private_id, &public_id)) {
        return false;
    }
    const char *common_name = new_name(s);
    kmip_attributes *attributes = keep_attributes(s);
    kmip_attributes_add_enumeration(attributes, KMIP_TAG_CERTIFICATE_TYPE,
                                    KMIP_CERTIFICATE_TYPE_X_509);
    add_subject_attributes(attributes, common_name);
    if (!certify(s, "Certify", public_id, 0, (kmip_bytes){NULL, 0}, attributes, &certificate)) {
        return false;
    }
    return expect_certificate_of(s, certificate, common_name, public_id) &&
           expect_link(s, certificate, KMIP_LINK_TYPE_PUBLIC_KEY_LINK, public_id) &&
           expect_link(s, public_id, KMIP_LINK_TYPE_CERTIFICATE_LINK, certificate);
}

static bool certify_cosmian_subject(session *s, const void *argument)
{
    (void)argument;
    const char *common_name = new_name(s);
    const char *private_id = NULL, *public_id = NULL, *certificate = NULL;
    if (!certified_with(s, true, common_name, &certificate, &private_id, &public_id)) {
        return false;
    }
    return expect_certificate_of(s, certificate, common_name, public_id) &&
           expect_link(s, certificate, KMIP_LINK_TYPE_PUBLIC_KEY_LINK, public_id) &&
           expect_link(s, public_id, KMIP_LINK_TYPE_CERTIFICATE_LINK, certificate);
}

/* The certificate that Certify of a new public key makes with one of Cosmian's
 * vendor attributes, `value`, which is taken. */
static bool certified_by_vendor(session *s, const char *name, kmip_item *value,
                                stored_certificate *made)
{
    kmip_item *attribute =
        kmip_item_vendor_attribute(KMIP_COSMIAN_VENDOR_IDENTIFICATION, name, value);
    kmip_attributes *attributes = keep_attributes(s);
    kmip_attributes_add_item(attributes, attribute);
    const char *private_id = NULL, *public_id = NULL, *certificate = NULL;
    if (!ensure(s, attribute != NULL, "the library did not make the Vendor Attribute") ||
        !certifying_pair(s, &private_id, &public_id)) {
        return false;
    }
    kmip_attributes_add_enumeration(attributes, KMIP_TAG_CERTIFICATE_TYPE,
                                    KMIP_CERTIFICATE_TYPE_X_509);
    kmip_attributes_add_item(attributes, cosmian_subject(new_name(s)));
    return certify(s, "Certify", public_id, 0, (kmip_bytes){NULL, 0}, attributes, &certificate) &&
           get_certificate(s, certificate, made);
}

static bool certify_for_days(session *s, const void *argument)
{
    (void)argument;
    stored_certificate made;
    if (!certified_by_vendor(s, KMIP_COSMIAN_ATTRIBUTE_REQUESTED_VALIDITY_DAYS,
                             kmip_item_integer(KMIP_TAG_ATTRIBUTE_VALUE, 7), &made)) {
        return false;
    }
    int days = 0, seconds = 0;
    return local_ok(s, ASN1_TIME_diff(&days, &seconds, X509_get0_notBefore(made.parsed),
                                      X509_get0_notAfter(made.parsed)) == 1) &&
           ensure(s, days == 7, "the certificate lasts %d days", days);
}

static bool certify_with_extension(session *s, const void *argument)
{
    (void)argument;
    static const char ASKED[] = "[v3_ca]\nbasicConstraints=critical,CA:TRUE,pathlen:0\n";
    /* Basic Constraints in DER: critical, an authority, with a path length of 0. */
    static const uint8_t WANTED[] = {0x30, 0x12, 0x06, 0x03, 0x55, 0x1D, 0x13, 0x01, 0x01, 0xFF,
                                     0x04, 0x08, 0x30, 0x06, 0x01, 0x01, 0xFF, 0x02, 0x01, 0x00};
    stored_certificate made;
    if (!certified_by_vendor(s, KMIP_COSMIAN_ATTRIBUTE_X509_EXTENSION,
                             kmip_item_bytes(KMIP_TAG_ATTRIBUTE_VALUE, (const uint8_t *)ASKED,
                                             sizeof ASKED - 1),
                             &made)) {
        return false;
    }
    bool has = false;
    for (size_t i = 0; !has && i + sizeof WANTED <= made.der.len; i++) {
        has = memcmp(made.der.data + i, WANTED, sizeof WANTED) == 0;
    }
    return ensure(s, has, "the certificate does not have the Basic Constraints asked for");
}

static bool certify_request(session *s, const void *argument)
{
    (void)argument;
    const char *issuer_name = new_name(s);
    const char *issuer_certificate = NULL, *issuer_private = NULL, *issuer_public = NULL;
    if (!self_signed(s, issuer_name, &issuer_certificate, &issuer_private, &issuer_public)) {
        return false;
    }
    const char *common_name = new_name(s);
    kmip_bytes request;
    if (!local_ok(s, local_certificate_request(s, local_rsa(), common_name, &request))) {
        return false;
    }
    kmip_attributes *attributes = keep_attributes(s);
    kmip_attributes_add_item(attributes,
                             make_link_attribute(s, KMIP_LINK_TYPE_PRIVATE_KEY_LINK, issuer_private));
    const char *certificate = NULL;
    if (!certify(s, "Certify a certificate request", NULL, KMIP_CERTIFICATE_REQUEST_TYPE_PKCS_10,
                 request, attributes, &certificate)) {
        return false;
    }
    stored_certificate made, issuer;
    if (!expect_certificate(s, certificate, common_name, local_rsa(), &made) ||
        !get_certificate(s, issuer_certificate, &issuer)) {
        return false;
    }
    EVP_PKEY *issuer_key = X509_get0_pubkey(issuer.parsed);
    if (!local_ok(s, issuer_key != NULL)) {
        return false;
    }
    /* 1: the signature is the issuer's; 0: it is not; less: it could not
     * be checked. */
    int verified = X509_verify(made.parsed, issuer_key);
    if (!local_ok(s, verified >= 0)) {
        return false;
    }
    return ensure(s, verified == 1, "the certificate is not signed by the issuer");
}

static bool certify_request_alone(session *s, const void *argument)
{
    (void)argument;
    const char *common_name = new_name(s);
    const char *certificate = NULL;
    stored_certificate made;
    if (!certify_a_request(s, common_name, &certificate) ||
        !expect_certificate(s, certificate, common_name, local_rsa(), &made)) {
        return false;
    }
    note(s, "issuer: %s", local_issuer(s, made.parsed));
    return true;
}

static bool re_certify_issued(session *s, const void *argument)
{
    (void)argument;
    const char *common_name = new_name(s);
    const char *certificate = NULL;
    stored_certificate original;
    if (!issued(s, common_name, &certificate) || !get_certificate(s, certificate, &original)) {
        return false;
    }
    EVP_PKEY *key = X509_get0_pubkey(original.parsed);
    if (!local_ok(s, key != NULL)) {
        return false;
    }
    /* Whether the server activates certificates or not does not matter. */
    if (!kit_activate(s, certificate)) {
        forgive(s);
    }
    kmip_re_certify_request request = KMIP_RE_CERTIFY_REQUEST_INIT;
    request.unique_identifier.text = certificate;
    kmip_re_certify_response answer = KMIP_RE_CERTIFY_RESPONSE_INIT;
    bool renewed_it = GO(s, "Re-certify", kmip_re_certify, &request, &answer);
    /* A server that does not keep the request a certificate came from has
     * nothing to renew it with: the request goes again. */
    if (!renewed_it && was_refused(s)) {
        outcome refusal = set_aside(s);
        kmip_bytes again;
        if (!local_ok(s, local_certificate_request(s, local_rsa(), common_name, &again))) {
            return false;
        }
        request.certificate_request_type = KMIP_CERTIFICATE_REQUEST_TYPE_PKCS_10;
        request.certificate_request_value = again;
        renewed_it = GO(s, "Re-certify with a certificate request", kmip_re_certify, &request,
                        &answer);
        if (renewed_it) {
            drop_aside(refusal);
            note(s, "the server renews the certificate with its request sent again");
            key = local_rsa();
        } else {
            forgive(s);
            fail_again(s, refusal);
        }
    }
    if (!renewed_it) {
        return certifying(s);
    }
    const char *renewed = answer.unique_identifier.text;
    track(s, renewed);
    if (!ensure(s, strcmp(renewed, certificate) != 0,
                "Re-certify returned the same Unique Identifier")) {
        return false;
    }
    stored_certificate new_one;
    return expect_certificate(s, renewed, common_name, key, &new_one) &&
           ensure(s, !bytes_equal(new_one.der, original.der),
                  "Re-certify returned the same certificate") &&
           expect_link(s, renewed, KMIP_LINK_TYPE_REPLACED_OBJECT_LINK, certificate) &&
           expect_link(s, certificate, KMIP_LINK_TYPE_REPLACEMENT_OBJECT_LINK, renewed);
}

/* Validate: what the server says. */
static bool validate(session *s, const char *step, const kmip_validate_request *request,
                     uint32_t *indicator)
{
    kmip_validate_response answer = KMIP_VALIDATE_RESPONSE_INIT;
    if (!GO(s, step, kmip_validate, request, &answer)) {
        return false;
    }
    note(s, "Validity Indicator: %s",
         enum_name(s, KMIP_TAG_VALIDITY_INDICATOR, answer.validity_indicator));
    *indicator = answer.validity_indicator;
    return true;
}

/* Validate of one X.509 certificate sent in the request: what the server
 * says of it. */
static bool validate_value(session *s, const char *step, kmip_bytes der, uint32_t *indicator)
{
    const kmip_item *certificates[] = {certificate_object(s, der)};
    kmip_validate_request request = KMIP_VALIDATE_REQUEST_INIT;
    request.certificates.items = certificates;
    request.certificates.count = 1;
    return validate(s, step, &request, indicator);
}

/* Validate of one certificate of the server: what the server says of it. */
static bool validate_stored(session *s, const char *id, uint32_t *indicator)
{
    kmip_id held = id_of(id);
    kmip_validate_request request = KMIP_VALIDATE_REQUEST_INIT;
    request.unique_identifiers.items = &held;
    request.unique_identifiers.count = 1;
    return validate(s, "Validate", &request, indicator);
}

/* A certificate with the last byte of its signature changed; kept by the
 * session. */
static kmip_bytes altered(session *s, kmip_bytes der)
{
    uint8_t *copy = keep_new(s, der.len);
    memcpy(copy, der.data, der.len);
    copy[der.len - 1] ^= 1;
    return bytes_of(copy, der.len);
}

/* Settles a validation that must not say Valid: the server may say anything
 * else, or refuse the certificate. `answered` and `indicator` are as in
 * expect_invalid(). */
static bool expect_not_valid(session *s, bool answered, uint32_t indicator)
{
    /* INTEROP 2026-12-16, Cosmian KMS 5.30.0: over HTTPS it closes the
     * connection after it answers Invalid, without saying so. HTTP allows
     * it; what comes next is not what this looks at. */
    session_reconnect(s);
    if (answered) {
        return ensure(s, indicator != KMIP_VALIDITY_INDICATOR_VALID,
                      "a certificate with its signature altered is Valid");
    }
    if (!was_refused(s)) {
        return false;
    }
    note(s, "the altered certificate: %s refused with %s", s->failure.step, refusal_reason(s));
    forgive(s);
    return true;
}

/* Validate of a certificate with its signature altered, in the request. */
static bool altered_is_not_valid(session *s, kmip_bytes der)
{
    uint32_t indicator = 0;
    bool answered =
        validate_value(s, "Validate of an altered certificate", altered(s, der), &indicator);
    return expect_not_valid(s, answered, indicator);
}

static bool validate_in_request(session *s, const void *argument)
{
    (void)argument;
    kmip_bytes der;
    if (!local_ok(s, local_certificate(s, local_ec(NID_X9_62_prime256v1),
                                       "kmipkit-interop-validate", &der))) {
        return false;
    }
    uint32_t indicator = 0;
    if (!validate_value(s, "Validate", der, &indicator)) {
        return false;
    }
    if (indicator == KMIP_VALIDITY_INDICATOR_VALID) {
        return altered_is_not_valid(s, der);
    }
    /* Whom a server trusts is its policy (6.1.57 of KMIP 2.1), and nothing
     * makes it trust a certificate no authority it knows signed: one it
     * issued, sent back by value, it has to. */
    note(s, "the server does not hold valid a self-signed certificate it does not know, "
            "which KMIP leaves to its policy: the certificate sent is one the server "
            "issued, read with Get");
    const char *common_name = new_name(s);
    const char *certificate = NULL;
    stored_certificate read;
    if (!issued(s, common_name, &certificate) || !get_certificate(s, certificate, &read) ||
        !validate_value(s, "Validate a certificate the server issued", read.der, &indicator)) {
        return false;
    }
    return ensure(s, indicator == KMIP_VALIDITY_INDICATOR_VALID,
                  "a certificate the server issued, sent in the request, is %s",
                  enum_name(s, KMIP_TAG_VALIDITY_INDICATOR, indicator)) &&
           altered_is_not_valid(s, read.der);
}

static bool validate_on_server(session *s, const void *argument)
{
    (void)argument;
    const char *common_name = new_name(s);
    const char *certificate = NULL;
    uint32_t indicator = 0;
    stored_certificate read;
    if (!issued(s, common_name, &certificate) || !validate_stored(s, certificate, &indicator) ||
        !ensure(s, indicator == KMIP_VALIDITY_INDICATOR_VALID,
                "a certificate the server issued is %s",
                enum_name(s, KMIP_TAG_VALIDITY_INDICATOR, indicator)) ||
        !get_certificate(s, certificate, &read)) {
        return false;
    }
    const char *id = NULL;
    bool answered =
        kit_register(s, certificate_object(s, altered(s, read.der)), NULL, &id) &&
        validate_stored(s, id, &indicator);
    return expect_not_valid(s, answered, indicator);
}

static void certificates(session *s)
{
    /* [operations/certify/a-public-key-subject-as-kmip]
     * The certificate has the subject that was asked for in the Certificate Attributes and the
     * public key of the pair, and a Link to it.
     * KMIP: Certify (6.1.6); Certificate Attributes (4.6).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Certify"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <Attributes>
     *       <CertificateType type="Enumeration" value="X_509"/>
     *       <CertificateSubjectCN type="TextString" value="$NAME_0"/>
     *       <CertificateSubjectO type="TextString" value="KMIPKit interoperability"/>
     *       <CertificateSubjectC type="TextString" value="ES"/>
     *     </Attributes>
     *   </RequestPayload> */
    check(s, OP, "Certify", "a public key, subject as KMIP attributes",
          "Create Key Pair (RSA 2048); Certify (public key; Certificate Type X.509; Certificate "
          "Subject CN, O, C); Get of the certificate and of the public key; compare the subject "
          "and the key",
          certify_kmip_subject, NULL);
    /* [vendor-cosmian/certify-the-subject-in-its-certificate]
     * Cosmian KMS takes the subject of a certificate in a structure of its own: the certificate has
     * that subject and the public key of the pair.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Certify"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <Attributes>
     *       <CertificateType type="Enumeration" value="X_509"/>
     *       <TTLV tag="0x540001">
     *         <CertificateSubjectCN type="TextString" value="$NAME_0"/>
     *         <CertificateSubjectO type="TextString" value="KMIPKit interoperability"/>
     *         <CertificateSubjectOU type="TextString" value=""/>
     *         <CertificateSubjectEmail type="TextString" value=""/>
     *         <CertificateSubjectC type="TextString" value="ES"/>
     *         <CertificateSubjectST type="TextString" value=""/>
     *         <CertificateSubjectL type="TextString" value=""/>
     *         <CertificateSubjectUID type="TextString" value=""/>
     *         <CertificateSubjectSerialNumber type="TextString" value=""/>
     *         <CertificateSubjectTitle type="TextString" value=""/>
     *         <CertificateSubjectDC type="TextString" value=""/>
     *         <CertificateSubjectDNQualifier type="TextString" value=""/>
     *         <CertificateIssuerCN type="TextString" value=""/>
     *         <CertificateIssuerO type="TextString" value=""/>
     *         <CertificateIssuerOU type="TextString" value=""/>
     *         <CertificateIssuerEmail type="TextString" value=""/>
     *         <CertificateIssuerC type="TextString" value=""/>
     *         <CertificateIssuerST type="TextString" value=""/>
     *         <CertificateIssuerL type="TextString" value=""/>
     *         <CertificateIssuerUID type="TextString" value=""/>
     *         <CertificateIssuerSerialNumber type="TextString" value=""/>
     *         <CertificateIssuerTitle type="TextString" value=""/>
     *         <CertificateIssuerDC type="TextString" value=""/>
     *         <CertificateIssuerDNQualifier type="TextString" value=""/>
     *       </TTLV>
     *     </Attributes>
     *   </RequestPayload> */
    check(s, AREA_VENDOR_COSMIAN, "Certify: the subject in its Certificate Attributes",
          "a public key",
          "Create Key Pair (RSA 2048); Certify (public key; subject inside a structure with "
          "Cosmian's extension tag); Get of the certificate and of the public key; compare the "
          "subject and the key",
          certify_cosmian_subject, NULL);
    /* [vendor-cosmian/vendor-attribute-requested-validity-days]
     * A Vendor Attribute of Cosmian KMS says how many days a certificate lasts: it lasts seven.
     * KMIP: Vendor Attribute (4.53 in 2.0, 4.60 in 2.1, 4.70 in 3.0); Certify (6.1.6).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Certify"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <Attributes>
     *       <CertificateType type="Enumeration" value="X_509"/>
     *       <TTLV tag="0x540001">
     *         <CertificateSubjectCN type="TextString" value="$NAME_0"/>
     *         <CertificateSubjectO type="TextString" value="KMIPKit interoperability"/>
     *         <CertificateSubjectOU type="TextString" value=""/>
     *         <CertificateSubjectEmail type="TextString" value=""/>
     *         <CertificateSubjectC type="TextString" value="ES"/>
     *         <CertificateSubjectST type="TextString" value=""/>
     *         <CertificateSubjectL type="TextString" value=""/>
     *         <CertificateSubjectUID type="TextString" value=""/>
     *         <CertificateSubjectSerialNumber type="TextString" value=""/>
     *         <CertificateSubjectTitle type="TextString" value=""/>
     *         <CertificateSubjectDC type="TextString" value=""/>
     *         <CertificateSubjectDNQualifier type="TextString" value=""/>
     *         <CertificateIssuerCN type="TextString" value=""/>
     *         <CertificateIssuerO type="TextString" value=""/>
     *         <CertificateIssuerOU type="TextString" value=""/>
     *         <CertificateIssuerEmail type="TextString" value=""/>
     *         <CertificateIssuerC type="TextString" value=""/>
     *         <CertificateIssuerST type="TextString" value=""/>
     *         <CertificateIssuerL type="TextString" value=""/>
     *         <CertificateIssuerUID type="TextString" value=""/>
     *         <CertificateIssuerSerialNumber type="TextString" value=""/>
     *         <CertificateIssuerTitle type="TextString" value=""/>
     *         <CertificateIssuerDC type="TextString" value=""/>
     *         <CertificateIssuerDNQualifier type="TextString" value=""/>
     *       </TTLV>
     *       <Attribute>
     *         <VendorIdentification type="TextString" value="cosmian"/>
     *         <AttributeName type="TextString" value="requested_validity_days"/>
     *         <AttributeValue type="Integer" value="7"/>
     *       </Attribute>
     *     </Attributes>
     *   </RequestPayload> */
    check(s, AREA_VENDOR_COSMIAN, "Vendor Attribute: requested_validity_days", "7 days",
          "Create Key Pair (RSA 2048); Certify (public key; the Vendor Attribute); Get of "
          "the certificate, which must last 7 days",
          certify_for_days, NULL);
    /* [vendor-cosmian/vendor-attribute-x509-extension]
     * A Vendor Attribute of Cosmian KMS says the extensions of a certificate: it has the Basic
     * Constraints that were asked for.
     * KMIP: Vendor Attribute (4.53 in 2.0, 4.60 in 2.1, 4.70 in 3.0); Certify (6.1.6).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Certify"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <Attributes>
     *       <CertificateType type="Enumeration" value="X_509"/>
     *       <TTLV tag="0x540001">
     *         <CertificateSubjectCN type="TextString" value="$NAME_0"/>
     *         <CertificateSubjectO type="TextString" value="KMIPKit interoperability"/>
     *         <CertificateSubjectOU type="TextString" value=""/>
     *         <CertificateSubjectEmail type="TextString" value=""/>
     *         <CertificateSubjectC type="TextString" value="ES"/>
     *         <CertificateSubjectST type="TextString" value=""/>
     *         <CertificateSubjectL type="TextString" value=""/>
     *         <CertificateSubjectUID type="TextString" value=""/>
     *         <CertificateSubjectSerialNumber type="TextString" value=""/>
     *         <CertificateSubjectTitle type="TextString" value=""/>
     *         <CertificateSubjectDC type="TextString" value=""/>
     *         <CertificateSubjectDNQualifier type="TextString" value=""/>
     *         <CertificateIssuerCN type="TextString" value=""/>
     *         <CertificateIssuerO type="TextString" value=""/>
     *         <CertificateIssuerOU type="TextString" value=""/>
     *         <CertificateIssuerEmail type="TextString" value=""/>
     *         <CertificateIssuerC type="TextString" value=""/>
     *         <CertificateIssuerST type="TextString" value=""/>
     *         <CertificateIssuerL type="TextString" value=""/>
     *         <CertificateIssuerUID type="TextString" value=""/>
     *         <CertificateIssuerSerialNumber type="TextString" value=""/>
     *         <CertificateIssuerTitle type="TextString" value=""/>
     *         <CertificateIssuerDC type="TextString" value=""/>
     *         <CertificateIssuerDNQualifier type="TextString" value=""/>
     *       </TTLV>
     *       <Attribute>
     *         <VendorIdentification type="TextString" value="cosmian"/>
     *         <AttributeName type="TextString" value="x509-extension"/>
     *         <AttributeValue type="ByteString" value="(52 bytes)"/>
     *       </Attribute>
     *     </Attributes>
     *   </RequestPayload> */
    check(s, AREA_VENDOR_COSMIAN, "Vendor Attribute: x509-extension", "Basic Constraints",
          "Create Key Pair (RSA 2048); Certify (public key; the Vendor Attribute, with a "
          "Basic Constraints that is critical and has a path length of 0); Get of the "
          "certificate, which must have it",
          certify_with_extension, NULL);
    /* [operations/certify/a-pkcs-10-certificate-request-signed]
     * The certificate has the subject and the public key of a request made here, and the issuer
     * named by the Link signed it.
     * KMIP: Certify (6.1.6); Link (4.31 in 2.0 and 2.1).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Certify"/>
     *   <RequestPayload>
     *     <CertificateRequestType type="Enumeration" value="PKCS_10"/>
     *     <CertificateRequestValue type="ByteString" value="(bytes)"/>
     *     <Attributes>
     *       <Link>
     *         <LinkType type="Enumeration" value="PrivateKeyLink"/>
     *         <LinkedObjectIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *       </Link>
     *     </Attributes>
     *   </RequestPayload> */
    check(s, OP, "Certify", "a PKCS#10 certificate request, signed by an issuer on the server",
          "Certify a self-signed issuer; Certify (Certificate Request Type PKCS#10, Certificate "
          "Request Value; Link to the issuer's private key); Get; the subject and the public "
          "key are those of the request; verify the signature with the issuer's certificate",
          certify_request, NULL);

    /* [operations/certify/a-pkcs-10-certificate-request-signed-2]
     * The certificate has the subject and the public key of a request made here. The server chooses
     * the authority: one that has none refuses.
     * KMIP: Certify (6.1.6).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Certify"/>
     *   <RequestPayload>
     *     <CertificateRequestType type="Enumeration" value="PKCS_10"/>
     *     <CertificateRequestValue type="ByteString" value="(bytes)"/>
     *   </RequestPayload> */
    check(s, OP, "Certify", "a PKCS#10 certificate request, signed by an authority of the server",
          "Certify (Certificate Request Type PKCS#10, Certificate Request Value, nothing else); "
          "Get; the subject and the public key are those of the request",
          certify_request_alone, NULL);

    /* [operations/re-certify/a-certificate-the-server-issued]
     * The new certificate is another one, of the same subject and public key, and is linked to the
     * old one. A server that refuses is asked again with a certificate request.
     * KMIP: Re-certify (6.1.41 in 2.0, 6.1.45 in 2.1, 6.1.52 in 3.0); Link (4.31 in 2.0 and 2.1).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="ReCertify"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *   </RequestPayload> */
    check(s, OP, "Re-certify", "a certificate the server issued",
          "Certify; Get; Activate; Re-certify, with a PKCS#10 request if the server refuses "
          "without one; Get (another certificate with the same subject and public key, or the "
          "request's); Get Attributes (Link)",
          re_certify_issued, NULL);

    /* [operations/validate/a-certificate-in-the-request]
     * A good certificate is Valid. The same with its signature altered is not.
     * KMIP: Validate (6.1.51 in 2.0, 6.1.57 in 2.1, 6.1.64 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Validate"/>
     *   <RequestPayload>
     *     <Certificate>
     *       <CertificateType type="Enumeration" value="X_509"/>
     *       <CertificateValue type="ByteString" value="(bytes)"/>
     *     </Certificate>
     *   </RequestPayload> */
    check(s, OP, "Validate", "a certificate in the request",
          "Validate (Certificate: self-signed, made here, or else one the server issued); "
          "Validate of the same with its signature altered (must not be Valid)",
          validate_in_request, NULL);
    /* [operations/validate/a-certificate-on-the-server]
     * A certificate that the server issued is Valid by its identifier. The same with its signature
     * altered, registered, is not.
     * KMIP: Validate (6.1.51 in 2.0, 6.1.57 in 2.1, 6.1.64 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Validate"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *   </RequestPayload> */
    check(s, OP, "Validate", "a certificate on the server",
          "Certify; Validate (Unique Identifier); Get; Register the certificate with its "
          "signature altered; Validate (its Unique Identifier; must not be Valid)",
          validate_on_server, NULL);
}

/* ---- Create Split Key, Join Split Key ------------------------------------------------ */

/* A way of splitting a key, and into how many parts the checks split. */
typedef struct split_method {
    uint32_t method;
    const char *label;
    int32_t parts;
    int32_t threshold;
} split_method;

/* XOR needs every part. */
static const split_method SPLIT_METHODS[] = {
    {KMIP_SPLIT_KEY_METHOD_XOR, "XOR", 3, 3},
    {KMIP_SPLIT_KEY_METHOD_POLYNOMIAL_SHARING_GF_2_8, "Polynomial Sharing GF(2^8)", 5, 3},
    {KMIP_SPLIT_KEY_METHOD_POLYNOMIAL_SHARING_GF_2_16, "Polynomial Sharing GF(2^16)", 5, 3},
    {KMIP_SPLIT_KEY_METHOD_POLYNOMIAL_SHARING_PRIME_FIELD, "Polynomial Sharing Prime Field", 5,
     3},
};

/* Create Split Key: AES-256 parts of a new key, or of the key `of`. */
static bool create_split_key(session *s, const split_method *how, const char *of,
                             kmip_id_list *ids)
{
    /* No Name: it would be one Name on every part, which a server may refuse
     * as not unique. */
    kmip_attributes *attributes = aes_256_attributes(s);
    kmip_create_split_key_request request = KMIP_CREATE_SPLIT_KEY_REQUEST_INIT;
    request.object_type = KMIP_OBJECT_TYPE_SPLIT_KEY;
    request.unique_identifier.text = of;
    request.split_key_parts = how->parts;
    request.split_key_threshold = how->threshold;
    request.split_key_method = how->method;
    request.attributes = attributes;
    kmip_create_split_key_response created = KMIP_CREATE_SPLIT_KEY_RESPONSE_INIT;
    if (!GO(s, "Create Split Key", kmip_create_split_key, &request, &created)) {
        return false;
    }
    for (size_t i = 0; i < created.unique_identifiers.count; i++) {
        track(s, created.unique_identifiers.items[i].text);
    }
    *ids = created.unique_identifiers;
    bool distinct = true;
    for (size_t i = 0; i < ids->count; i++) {
        for (size_t j = 0; j < i; j++) {
            distinct = distinct && strcmp(ids->items[i].text, ids->items[j].text) != 0;
        }
    }
    return ensure(s, ids->count == (size_t)how->parts && distinct,
                  "the server returned %s for %d parts", ids_line(s, *ids), (int)how->parts);
}

/* Each part is a Split Key. */
static bool expect_split_parts(session *s, kmip_id_list ids)
{
    const kmip_item *split_key =
        keep_item(s, kmip_item_enumeration(KMIP_TAG_OBJECT_TYPE, KMIP_OBJECT_TYPE_SPLIT_KEY));
    for (size_t i = 0; i < ids.count; i++) {
        const kmip_item *found = NULL;
        if (!kit_attribute(s, ids.items[i].text, KMIP_TAG_OBJECT_TYPE, &found)) {
            return false;
        }
        if (!ensure(s, item_equal(found, split_key), "the Object Type of part %zu is %s", i + 1,
                    maybe_line(s, found))) {
            return false;
        }
    }
    return true;
}

static bool create_split_key_new(session *s, const void *argument)
{
    const split_method *how = argument;
    kmip_id_list ids;
    return create_split_key(s, how, NULL, &ids) && expect_split_parts(s, ids);
}

static bool create_split_key_existing(session *s, const void *argument)
{
    const split_method *how = argument;
    const char *original = NULL;
    kmip_id_list ids;
    return kit_create_aes(s, 256, CIPHER_USAGE, &original) &&
           create_split_key(s, how, original, &ids) && expect_split_parts(s, ids);
}

static int compare_numbers(const void *a, const void *b)
{
    const int32_t *one = a, *other = b;
    return (*one > *other) - (*one < *other);
}

static bool get_split_key_parts(session *s, const void *argument)
{
    const split_method *how = argument;
    const char *original = NULL;
    kmip_id_list ids;
    if (!kit_create_aes(s, 256, CIPHER_USAGE, &original) ||
        !create_split_key(s, how, original, &ids)) {
        return false;
    }
    int32_t *numbers = keep_new(s, ids.count * sizeof *numbers);
    for (size_t i = 0; i < ids.count; i++) {
        const kmip_item *object = NULL;
        if (!kit_get(s, ids.items[i].text, &object)) {
            return false;
        }
        if (kmip_item_tag(object) != KMIP_TAG_SPLIT_KEY) {
            return fail_wrong(s, "part %zu is a %s", i + 1, kit_describe(s, object));
        }
        int32_t parts = 0, threshold = 0;
        uint32_t method = child_enumeration(object, KMIP_TAG_SPLIT_KEY_METHOD);
        kmip_item_get_integer(kmip_item_child(object, KMIP_TAG_SPLIT_KEY_PARTS), &parts);
        kmip_item_get_integer(kmip_item_child(object, KMIP_TAG_SPLIT_KEY_THRESHOLD), &threshold);
        if (!ensure(s,
                    parts == how->parts && threshold == how->threshold && method == how->method,
                    "part %zu says %d parts, threshold %d, %s", i + 1, (int)parts,
                    (int)threshold, enum_name(s, KMIP_TAG_SPLIT_KEY_METHOD, method))) {
            return false;
        }
        kmip_item_get_integer(kmip_item_child(object, KMIP_TAG_KEY_PART_IDENTIFIER), &numbers[i]);
    }
    qsort(numbers, ids.count, sizeof *numbers, compare_numbers);
    bool right = true;
    text line = {0};
    for (size_t i = 0; i < ids.count; i++) {
        right = right && numbers[i] == (int32_t)i + 1;
        text_addf(&line, "%s%d", i > 0 ? ", " : "", (int)numbers[i]);
    }
    return ensure(s, right, "the Key Part Identifiers are [%s]",
                  (const char *)keep_memory(s, line.data));
}

static bool join_split_key(session *s, const void *argument)
{
    const split_method *how = argument;
    kmip_bytes material = kit_bytes(s, 13, 32);
    const char *original = NULL;
    kmip_id_list ids;
    if (!kit_register_symmetric(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_AES, material, CIPHER_USAGE,
                                &original) ||
        !create_split_key(s, how, original, &ids)) {
        return false;
    }
    /* The last parts, the last one first: as many as the threshold. */
    size_t count = (size_t)how->threshold < ids.count ? (size_t)how->threshold : ids.count;
    kmip_id *chosen = keep_new(s, count * sizeof *chosen);
    for (size_t i = 0; i < count; i++) {
        chosen[i] = ids.items[ids.count - 1 - i];
    }
    kmip_join_split_key_request request = KMIP_JOIN_SPLIT_KEY_REQUEST_INIT;
    request.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    request.unique_identifiers.items = chosen;
    request.unique_identifiers.count = count;
    request.attributes = aes_256_attributes(s);
    kmip_join_split_key_response joined_key = KMIP_JOIN_SPLIT_KEY_RESPONSE_INIT;
    if (!GO(s, "Join Split Key", kmip_join_split_key, &request, &joined_key)) {
        return false;
    }
    track(s, joined_key.unique_identifier.text);
    kmip_bytes key;
    if (!kit_get_bytes(s, joined_key.unique_identifier.text, &key)) {
        return false;
    }
    return ensure(s, bytes_equal(key, material), "the joined key is not the key that was split");
}

static void split_keys(session *s)
{
    for (size_t i = 0; i < sizeof SPLIT_METHODS / sizeof SPLIT_METHODS[0]; i++) {
        const split_method *how = &SPLIT_METHODS[i];
        char *variant = format_text("a new key, %s", how->label);
        char *sent = format_text("Create Split Key (%d parts, threshold %d, %s, AES-256); Get "
                                 "Attributes (Object Type) of each part",
                                 (int)how->parts, (int)how->threshold, how->label);
        /* [operations/create-split-key/new-key]
         * The server makes a key and gives an identifier for each part: every one is a Split Key.
         * It makes 4 checks: a new key, XOR | a new key, Polynomial Sharing GF(2^8) | a new key,
         * Polynomial Sharing GF(2^16) | a new key, Polynomial Sharing Prime Field.
         * KMIP: Create Split Key (6.1.10 in 2.0 and 2.1, 6.1.12 in 3.0); Split Key (2.8 in 2.0 and
         * 2.1, 2.2.8 in 3.0).
         * It sends, in KMIP 2.1, for a new key, XOR (in the others change SplitKeyMethod,
         * SplitKeyParts):
         *   <Operation type="Enumeration" value="CreateSplitKey"/>
         *   <RequestPayload>
         *     <ObjectType type="Enumeration" value="SplitKey"/>
         *     <SplitKeyParts type="Integer" value="3"/>
         *     <SplitKeyThreshold type="Integer" value="3"/>
         *     <SplitKeyMethod type="Enumeration" value="XOR"/>
         *     <Attributes>
         *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
         *       <CryptographicLength type="Integer" value="256"/>
         *       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
         *     </Attributes>
         *   </RequestPayload> */
        check(s, OP, "Create Split Key", variant, sent, create_split_key_new, how);
        free(variant);
        free(sent);
        if (how->method == KMIP_SPLIT_KEY_METHOD_XOR) {
            /* [operations/create-split-key/an-existing-key-xor]
             * The server splits a key that it has, and gives an identifier for each part: every one
             * is a Split Key.
             * KMIP: Create Split Key (6.1.10 in 2.0 and 2.1, 6.1.12 in 3.0); Split Key (2.8 in 2.0
             * and 2.1, 2.2.8 in 3.0).
             * It sends, in KMIP 2.1:
             *   <Operation type="Enumeration" value="CreateSplitKey"/>
             *   <RequestPayload>
             *     <ObjectType type="Enumeration" value="SplitKey"/>
             *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
             *     <SplitKeyParts type="Integer" value="3"/>
             *     <SplitKeyThreshold type="Integer" value="3"/>
             *     <SplitKeyMethod type="Enumeration" value="XOR"/>
             *     <Attributes>
             *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
             *       <CryptographicLength type="Integer" value="256"/>
             *       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
             *     </Attributes>
             *   </RequestPayload> */
            check(s, OP, "Create Split Key", "an existing key, XOR",
                  "Create (AES-256); Create Split Key (Unique Identifier, 3 parts, threshold 3, "
                  "XOR); Get Attributes of each part (Object Type)",
                  create_split_key_existing, how);
            /* [managed-objects/split-key/get-a-part-that-create-split-key]
             * Get of each part gives a Split Key, and their Key Part Identifiers are 1, 2 and 3.
             * KMIP: Split Key (2.8 in 2.0 and 2.1, 2.2.8 in 3.0); Get (6.1.19 in 2.0 and 2.1,
             * 6.1.25 in 3.0).
             * It sends, in KMIP 2.1:
             *   <Operation type="Enumeration" value="Get"/>
             *   <RequestPayload>
             *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
             *   </RequestPayload> */
            check(s, AREA_OBJECT_TYPE, "Split Key", "Get a part that Create Split Key made",
                  "Create (AES-256); Create Split Key (of that key, 3 parts, XOR); Get each part",
                  get_split_key_parts, how);
        }
        variant = format_text("the threshold of the parts of an existing key, %s", how->label);
        sent = format_text("Register (AES-256); Create Split Key (of that key, %d parts, "
                           "threshold %d, %s); Join Split Key (%d parts); Get; compare",
                           (int)how->parts, (int)how->threshold, how->label,
                           (int)how->threshold);
        /* [operations/join-split-key/threshold]
         * As many parts as the threshold says make the key that was split, with the same bytes.
         * It makes 4 checks: the threshold of the parts of an existing key, XOR | the threshold of
         * the parts of an existing key, Polynomial Sharing GF(2^8) | the threshold of the parts of
         * an existing key, Polynomial Sharing GF(2^16) | the threshold of the parts of an existing
         * key, Polynomial Sharing Prime Field.
         * KMIP: Join Split Key (6.1.26 in 2.0, 6.1.27 in 2.1, 6.1.33 in 3.0).
         * It sends, in KMIP 2.1, for the threshold of the parts of an existing key, XOR:
         *   <Operation type="Enumeration" value="JoinSplitKey"/>
         *   <RequestPayload>
         *     <ObjectType type="Enumeration" value="SymmetricKey"/>
         *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
         *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
         *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_2"/>
         *     <Attributes>
         *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
         *       <CryptographicLength type="Integer" value="256"/>
         *       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
         *     </Attributes>
         *   </RequestPayload> */
        check(s, OP, "Join Split Key", variant, sent, join_split_key, how);
        free(variant);
        free(sent);
    }
}

/* ---- Login, Logout, constraints, defaults ------------------------------------------- */

/* The Credential that is a Ticket; kept by the session. */
static const kmip_item *ticket_credential(session *s, const kmip_item *ticket)
{
    kmip_item *value = kmip_item_structure(KMIP_TAG_CREDENTIAL_VALUE);
    kmip_item_add(value, kmip_item_clone(ticket));
    kmip_item *credential = keep_item(s, kmip_item_structure(KMIP_TAG_CREDENTIAL));
    kmip_item_add(credential,
                  kmip_item_enumeration(KMIP_TAG_CREDENTIAL_TYPE, KMIP_CREDENTIAL_TYPE_TICKET));
    kmip_item_add(credential, value);
    return credential;
}

/* Create on a new connection whose requests carry `ticket` (NULL: nothing)
 * and not the credential of the run, if it has one. */
static bool create_with_ticket(session *s, const kmip_item *ticket)
{
    session_reach(s, (reach){.no_credential = true});
    const char *id = NULL;
    bool created =
        (ticket == NULL || session_with_credential(s, ticket_credential(s, ticket))) &&
        kit_create_aes(s, 256, CIPHER_USAGE, &id);
    session_reach(s, (reach){0});
    return created;
}

/* Logout. */
static bool logout(session *s, const kmip_item *ticket)
{
    kmip_logout_request request = KMIP_LOGOUT_REQUEST_INIT;
    request.ticket = ticket;
    kmip_logout_response answer = KMIP_LOGOUT_RESPONSE_INIT;
    return GO(s, "Logout", kmip_logout, &request, &answer);
}

static bool login_ticket(session *s, const void *argument)
{
    (void)argument;
    if (create_with_ticket(s, NULL)) {
        note(s, "the server also does it without a Credential (it knows the client by its TLS "
                "certificate, or asks for none): that it reads the ticket is not proved");
    } else {
        forgive(s);
    }
    kmip_login_request request = KMIP_LOGIN_REQUEST_INIT;
    request.lease_time = keep_item(s, kmip_item_interval(KMIP_TAG_LEASE_TIME, 60));
    request.request_count = &(int32_t){5};
    kmip_login_response answer = KMIP_LOGIN_RESPONSE_INIT;
    if (!GO(s, "Login", kmip_login, &request, &answer)) {
        return false;
    }
    /* A copy: the ticket outlives the connection it came on. */
    const kmip_item *ticket = keep_item(s, kmip_item_clone(answer.ticket));
    note(s, "ticket of %zu bytes", child_bytes(ticket, KMIP_TAG_TICKET_VALUE).len);
    bool worked = create_with_ticket(s, ticket);
    /* Whether Logout works is another check's business. */
    if (!logout(s, ticket) && worked) {
        forgive(s);
    }
    return worked;
}

static bool logout_ticket(session *s, const void *argument)
{
    (void)argument;
    kmip_login_request request = KMIP_LOGIN_REQUEST_INIT;
    kmip_login_response answer = KMIP_LOGIN_RESPONSE_INIT;
    if (!GO(s, "Login", kmip_login, &request, &answer)) {
        return false;
    }
    const kmip_item *ticket = keep_item(s, kmip_item_clone(answer.ticket));
    if (!create_with_ticket(s, ticket) || !logout(s, ticket)) {
        return false;
    }
    if (create_with_ticket(s, ticket)) {
        return fail_wrong(s, "the ticket still works after Logout");
    }
    if (!was_refused(s)) {
        return false;
    }
    note(s, "after Logout the ticket is refused with %s", refusal_reason(s));
    forgive(s);
    return true;
}

static bool delegated_login(session *s, const void *argument)
{
    (void)argument;
    /* Rights: one Right, over the operation Get. */
    kmip_item *operations = kmip_item_structure(KMIP_TAG_OPERATIONS);
    kmip_item_add(operations, kmip_item_enumeration(KMIP_TAG_OPERATION, KMIP_OPERATION_GET));
    kmip_item *right = kmip_item_structure(KMIP_TAG_RIGHT);
    kmip_item_add(right, operations);
    kmip_item *rights = keep_item(s, kmip_item_structure(KMIP_TAG_RIGHTS));
    kmip_item_add(rights, right);
    kmip_delegated_login_request request = KMIP_DELEGATED_LOGIN_REQUEST_INIT;
    request.rights = rights;
    kmip_delegated_login_response answer = KMIP_DELEGATED_LOGIN_RESPONSE_INIT;
    return GO(s, "Delegated Login", kmip_delegated_login, &request, &answer);
}

const char *const OF_THE_SERVER[] = {"--server-settings", NULL};

/* The setting as the server has it now. It is read the standard way, always:
 * the flexible one reads an answer without what it does not understand, and
 * that would be put back without it. False, with why and the text of the
 * error, if it cannot be read. */
static bool read_now(session *s, setting what, const kmip_item **had, outcome *why,
                     const char **message)
{
    void *client = NULL;
    char *problem = NULL;
    const char *step = keep_format(s, "read the %s", SETTING_NAMES[what]);
    if (!connection_open(s->config.transport, s->config.version, WAY_STANDARD, NULL, &client,
                         &problem, NULL)) {
        *message = keep_text(s, problem != NULL ? problem : "no details");
        free(problem);
        *why = classify(step, &(failure){.status = KMIP_STATUS_CONNECTION, .message = *message});
        return false;
    }
    kmip_item *read = NULL;
    kmip_error *error = NULL;
    bool whole = true;
    kmip_status status = read_setting(client, what, &read, &whole, &error);
    connection_close(client);
    *had = read != NULL ? keep_item(s, read) : NULL;
    if (status == KMIP_STATUS_OK && whole) {
        return true;
    }
    *message = keep_text(s, whole ? error_message(status, error) : NOT_WHOLE);
    *why = whole ? classify(step, &(failure){status, *message, kmip_error_detail(error),
                                             kmip_error_result_reason(error),
                                             kmip_error_result_message(error),
                                             kmip_error_is_not_in_version(error)})
                 : unreadable(step, NOT_WHOLE);
    kmip_error_free(error);
    return false;
}

/* Puts the setting back on a connection of its own, since the one of the check
 * may be what failed. NULL, or why not. */
static const char *put_back(session *s, setting what, way w, const kmip_item *had)
{
    void *client = NULL;
    char *problem = NULL;
    if (!connection_open(s->config.transport, s->config.version, w, NULL, &client, &problem,
                         NULL)) {
        const char *why = keep_text(s, problem != NULL ? problem : "no details");
        free(problem);
        return why;
    }
    kmip_error *error = NULL;
    kmip_status status = write_setting(client, what, had, &error);
    connection_close(client);
    const char *why = status == KMIP_STATUS_OK ? NULL : keep_text(s, error_message(status, error));
    kmip_error_free(error);
    return why;
}

bool keeping(session *s, setting what, check_body *body, const void *argument)
{
    const char *name = SETTING_NAMES[what];
    const kmip_item *had = NULL;
    outcome unread;
    const char *message = NULL;
    /* What cannot be read cannot be put back, and then nothing is changed. */
    if (!read_now(s, what, &had, &unread, &message)) {
        if (unread.kind == OUTCOME_NOT_IN_VERSION) {
            set_failure(s, unread);
            return false;
        }
        const char *why = keep_format(
            s, "the %s of the server cannot be read, so they could not be put back (%s)", name,
            unread.text);
        drop_aside(unread);
        return fail_not_run(s, why);
    }
    bool worked = body(s, argument);
    bool kept = false;
    const char *left = NULL;
    /* The second time, in case the server takes only that. */
    static const way WAYS[] = {WAY_STANDARD, WAY_FLEXIBLE};
    for (size_t i = 0; i < 2 && !kept; i++) {
        left = put_back(s, what, WAYS[i], had);
        const kmip_item *now = NULL;
        if (read_now(s, what, &now, &unread, &message)) {
            kept = item_equal(now, had);
        } else {
            drop_aside(unread);
            left = left != NULL ? left : message;
        }
    }
    if (kept) {
        return worked;
    }
    left = left != NULL ? left : "the server says others";
    /* Said even if the body failed: somebody has to look at the server. */
    strings_add(&s->left_behind,
                keep_format(s, "the %s of before, not put back (%s)", name, left));
    /* The failure of the body, if there is one, is the one that counts. */
    return fail_wrong(s, "the %s of before were not put back: %s", name, left);
}

bool set_constraints(session *s, const kmip_item *constraints)
{
    kmip_set_constraints_request request = KMIP_SET_CONSTRAINTS_REQUEST_INIT;
    request.constraints = constraints;
    kmip_set_constraints_response answer = KMIP_SET_CONSTRAINTS_RESPONSE_INIT;
    return GO(s, "Set Constraints", kmip_set_constraints, &request, &answer);
}

/* Get Constraints. */
static bool get_constraints(session *s, const kmip_item **constraints)
{
    kmip_get_constraints_request request = KMIP_GET_CONSTRAINTS_REQUEST_INIT;
    kmip_get_constraints_response answer = KMIP_GET_CONSTRAINTS_RESPONSE_INIT;
    if (!GO(s, "Get Constraints", kmip_get_constraints, &request, &answer)) {
        return false;
    }
    *constraints = answer.constraints;
    return true;
}

/* A change of the settings of the server, and what it says of it then. */
typedef struct set_and_get {
    const kmip_item *given;
    const kmip_item **got;
} set_and_get;

static bool set_and_read_constraints(session *s, const void *argument)
{
    const set_and_get *of = argument;
    return set_constraints(s, of->given) && get_constraints(s, of->got);
}

static bool set_and_get_constraints(session *s, const void *argument)
{
    (void)argument;
    static const uint32_t object_types[] = {
        KMIP_OBJECT_TYPE_CERTIFICATE,   KMIP_OBJECT_TYPE_SYMMETRIC_KEY,
        KMIP_OBJECT_TYPE_PUBLIC_KEY,    KMIP_OBJECT_TYPE_PRIVATE_KEY,
        KMIP_OBJECT_TYPE_SPLIT_KEY,     KMIP_OBJECT_TYPE_SECRET_DATA,
        KMIP_OBJECT_TYPE_OPAQUE_OBJECT, KMIP_OBJECT_TYPE_PGP_KEY,
        KMIP_OBJECT_TYPE_CERTIFICATE_REQUEST,
    };
    kmip_item *types = kmip_item_structure(KMIP_TAG_OBJECT_TYPES);
    for (size_t i = 0; i < sizeof object_types / sizeof object_types[0]; i++) {
        kmip_item_add(types, kmip_item_enumeration(KMIP_TAG_OBJECT_TYPE, object_types[i]));
    }
    kmip_item *constraint = kmip_item_structure(KMIP_TAG_CONSTRAINT);
    kmip_item_add(constraint, types);
    kmip_item *constraints = keep_item(s, kmip_item_structure(KMIP_TAG_CONSTRAINTS));
    kmip_item_add(constraints, constraint);

    const kmip_item *set = NULL;
    return keeping(s, SETTING_CONSTRAINTS, set_and_read_constraints,
                   &(set_and_get){constraints, &set}) &&
           ensure(s, item_equal(set, constraints), "Get Constraints returned %s",
                  maybe_line(s, set));
}

static bool get_no_constraints(session *s, const void *argument)
{
    (void)argument;
    /* KMIP 3.0, 6.1.28: the constraints being applied, which may be the
     * server's own: any it says. */
    const kmip_item *constraints = NULL;
    if (!get_constraints(s, &constraints)) {
        return false;
    }
    if (constraints != NULL) {
        note(s, "%zu constraints of the server", kmip_item_count(constraints));
    }
    return true;
}

bool set_defaults(session *s, const kmip_item *defaults)
{
    kmip_set_defaults_request request = KMIP_SET_DEFAULTS_REQUEST_INIT;
    request.defaults_information = defaults;
    kmip_set_defaults_response answer = KMIP_SET_DEFAULTS_RESPONSE_INIT;
    return GO(s, "Set Defaults", kmip_set_defaults, &request, &answer);
}

kmip_item *length_defaults(session *s)
{
    kmip_item *attributes = kmip_item_structure(KMIP_TAG_ATTRIBUTES);
    kmip_item_add(attributes, kmip_item_integer(KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256));
    kmip_item *object_defaults = kmip_item_structure(KMIP_TAG_OBJECT_DEFAULTS);
    kmip_item_add(object_defaults,
                  kmip_item_enumeration(KMIP_TAG_OBJECT_TYPE, KMIP_OBJECT_TYPE_SYMMETRIC_KEY));
    kmip_item_add(object_defaults, attributes);
    kmip_item *defaults = keep_item(s, kmip_item_structure(KMIP_TAG_DEFAULTS_INFORMATION));
    kmip_item_add(defaults, object_defaults);
    return defaults;
}

static bool set_the_length(session *s, const void *argument)
{
    (void)argument;
    return set_defaults(s, length_defaults(s));
}

static bool set_default_length(session *s, const void *argument)
{
    return keeping(s, SETTING_DEFAULTS, set_the_length, argument);
}

static void sessions(session *s)
{
    /* [operations/login/a-ticket-that-authenticates-later]
     * A Create with the Ticket of the Login as its only Credential is done.
     * It makes 2 checks: Login | Credential.
     * KMIP: Login (6.1.29 in 2.0, 6.1.30 in 2.1, 6.1.36 in 3.0); Ticket (7.33 in 2.0, 7.39 in 2.1,
     * 7.40 in 3.0).
     * It sends, in KMIP 2.1, for Login:
     *   <Operation type="Enumeration" value="Login"/>
     *   <RequestPayload>
     *     <LeaseTime type="Interval" value="60"/>
     *     <RequestCount type="Integer" value="5"/>
     *   </RequestPayload> */
    check(s, OP, "Login", "a ticket that authenticates later requests",
          "Create without a Credential, to see if the server needs one; Login (Lease Time 60 s, "
          "Request Count 5); Create with the Ticket as the only Credential",
          login_ticket, NULL);
    also(s, AREA_BASE_OBJECT, "Credential");
    /* [operations/logout/the-ticket-stops-working]
     * After the Logout, a Create with the same Ticket is refused.
     * KMIP: Logout (6.1.30 in 2.0, 6.1.31 in 2.1, 6.1.37 in 3.0); Ticket (7.33 in 2.0, 7.39 in 2.1,
     * 7.40 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Logout"/>
     *   <RequestPayload>
     *     <Ticket>
     *       <TicketType type="Enumeration" value="Login"/>
     *       <TicketValue type="ByteString" value="(32 bytes)"/>
     *     </Ticket>
     *   </RequestPayload> */
    check(s, OP, "Logout", "the ticket stops working",
          "Login; Create with the Ticket as the only Credential; Logout (Ticket); the same Create "
          "(must fail)",
          logout_ticket, NULL);
    /* [operations/delegated-login/rights-over-one-operation]
     * The server gives a Ticket for somebody else, with the right to one operation.
     * KMIP: Delegated Login (6.1.12 in 2.0 and 2.1, 6.1.17 in 3.0); Rights (7.29 in 2.0, 7.35 in
     * 2.1, 7.36 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="DelegatedLogin"/>
     *   <RequestPayload>
     *     <Rights>
     *       <Right>
     *         <Operations>
     *           <Operation type="Enumeration" value="Get"/>
     *         </Operations>
     *       </Right>
     *     </Rights>
     *   </RequestPayload> */
    check(s, OP, "Delegated Login", "rights over one operation",
          "Delegated Login (Rights: Operations [Get])", delegated_login, NULL);

    /* [operations/set-constraints/a-constraint-every-object-of-this]
     * The server gives back the constraint that was set, and after the check has those of before.
     * Only with --server-settings: it changes what every client gets.
     * KMIP: Set Constraints (6.1.52 in 2.1, 6.1.59 in 3.0); Get Constraints (6.1.22 in 2.1, 6.1.28
     * in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="SetConstraints"/>
     *   <RequestPayload>
     *     <Constraints>
     *       <Constraint>
     *         <ObjectTypes>
     *           <ObjectType type="Enumeration" value="Certificate"/>
     *           <ObjectType type="Enumeration" value="SymmetricKey"/>
     *           <ObjectType type="Enumeration" value="PublicKey"/>
     *           <ObjectType type="Enumeration" value="PrivateKey"/>
     *           <ObjectType type="Enumeration" value="SplitKey"/>
     *           <ObjectType type="Enumeration" value="SecretData"/>
     *           <ObjectType type="Enumeration" value="OpaqueObject"/>
     *           <ObjectType type="Enumeration" value="PGPKey"/>
     *           <ObjectType type="Enumeration" value="CertificateRequest"/>
     *         </ObjectTypes>
     *       </Constraint>
     *     </Constraints>
     *   </RequestPayload> */
    check_if(s, OP, "Set Constraints",
             "a constraint every object of this suite satisfies, then those of before",
             "Get Constraints; Set Constraints (Object Types: the nine of KMIP 2.1); Get "
             "Constraints; Set Constraints (those of before, none or else empty); Get Constraints",
             OF_THE_SERVER, set_and_get_constraints, NULL);
    /* [operations/get-constraints/with-no-constraints-set]
     * The server answers, with its constraints or with none.
     * KMIP: Get Constraints (6.1.22 in 2.1, 6.1.28 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="GetConstraints"/>
     *   <RequestPayload/> */
    check(s, OP, "Get Constraints", "with no constraints set by the client", "Get Constraints",
          get_no_constraints, NULL);

    /* [operations/set-defaults/a-default-cryptographic-length]
     * The server takes a default length for the symmetric keys, and after the check has the
     * defaults of before. Only with --server-settings: it changes what every client gets.
     * KMIP: Set Defaults (6.1.53 in 2.1, 6.1.60 in 3.0); Defaults Information (7.7 in 2.0, 7.11 in
     * 2.1, 7.12 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="SetDefaults"/>
     *   <RequestPayload>
     *     <DefaultsInformation>
     *       <ObjectDefaults>
     *         <ObjectType type="Enumeration" value="SymmetricKey"/>
     *         <Attributes>
     *           <CryptographicLength type="Integer" value="256"/>
     *         </Attributes>
     *       </ObjectDefaults>
     *     </DefaultsInformation>
     *   </RequestPayload> */
    check_if(s, OP, "Set Defaults", "a default Cryptographic Length for symmetric keys",
             "Query (Query Defaults Information); Set Defaults (Object Defaults: Symmetric Key, "
             "Cryptographic Length 256); Set Defaults (those of before, or none); Query (Query "
             "Defaults Information)",
             OF_THE_SERVER, set_default_length, NULL);
}

/* ---- Operations the server is expected to refuse -------------------------------------- */

static bool archive(session *s, const void *argument)
{
    (void)argument;
    const char *id = NULL;
    if (!kit_create_aes(s, 256, CIPHER_USAGE, &id)) {
        return false;
    }
    kmip_archive_request request = KMIP_ARCHIVE_REQUEST_INIT;
    request.unique_identifier.text = id;
    kmip_archive_response answer = KMIP_ARCHIVE_RESPONSE_INIT;
    return GO(s, "Archive", kmip_archive, &request, &answer);
}

static bool recover_key(session *s, const void *argument)
{
    (void)argument;
    const char *id = NULL;
    if (!kit_create_aes(s, 256, CIPHER_USAGE, &id)) {
        return false;
    }
    /* Recover is for an object that is archived (KMIP 2.1, section 6.1.42):
     * of one that is not, a server may say it has nothing to recover. */
    kmip_archive_request archive = KMIP_ARCHIVE_REQUEST_INIT;
    archive.unique_identifier.text = id;
    kmip_archive_response archived = KMIP_ARCHIVE_RESPONSE_INIT;
    if (!GO(s, "Archive", kmip_archive, &archive, &archived)) {
        return false;
    }
    kmip_recover_request request = KMIP_RECOVER_REQUEST_INIT;
    request.unique_identifier.text = id;
    kmip_recover_response answer = KMIP_RECOVER_RESPONSE_INIT;
    if (!GO(s, "Recover", kmip_recover, &request, &answer)) {
        return false;
    }
    const kmip_item *object = NULL;
    return kit_get(s, id, &object);
}

static bool obtain_lease(session *s, const void *argument)
{
    (void)argument;
    const char *id = NULL;
    if (!kit_create_aes(s, 256, CIPHER_USAGE, &id)) {
        return false;
    }
    kmip_obtain_lease_request request = KMIP_OBTAIN_LEASE_REQUEST_INIT;
    request.unique_identifier.text = id;
    kmip_obtain_lease_response answer = KMIP_OBTAIN_LEASE_RESPONSE_INIT;
    return GO(s, "Obtain Lease", kmip_obtain_lease, &request, &answer);
}

static bool get_usage_allocation(session *s, const void *argument)
{
    (void)argument;
    /* Usage Limits: 1000 objects in total, no count. */
    kmip_item *limits = kmip_item_structure(KMIP_TAG_USAGE_LIMITS);
    kmip_item_add(limits, kmip_item_long_integer(KMIP_TAG_USAGE_LIMITS_TOTAL, 1000));
    kmip_item_add(limits, kmip_item_enumeration(KMIP_TAG_USAGE_LIMITS_UNIT,
                                                KMIP_USAGE_LIMITS_UNIT_OBJECT));
    const char *id = NULL;
    if (!create_aes(s, 256, NULL, limits, &id)) {
        return false;
    }
    /* An allocation is of the use of the key, and a key is used once it is
     * Active: a server may refuse it before. */
    if (!kit_activate(s, id)) {
        return false;
    }
    kmip_get_usage_allocation_request request = KMIP_GET_USAGE_ALLOCATION_REQUEST_INIT;
    request.unique_identifier.text = id;
    request.usage_limits_count = 10;
    kmip_get_usage_allocation_response answer = KMIP_GET_USAGE_ALLOCATION_RESPONSE_INIT;
    return GO(s, "Get Usage Allocation", kmip_get_usage_allocation, &request, &answer);
}

/* The answer to a request about an asynchronous request nobody made. A
 * server that has the operation either answers or says the value is not one
 * of its own (Invalid Asynchronous Correlation Value, the reason KMIP gives
 * the operation for that): both pass. Any other refusal does not. */
static bool unknown_value(session *s, bool answered)
{
    if (answered) {
        return true;
    }
    if (strcmp(refusal_reason(s), "Invalid Asynchronous Correlation Value") == 0) {
        forgive(s);
        note(s, "the server says the value is not one of its own, as KMIP has it say");
        return true;
    }
    return false;
}

static bool cancel_unknown(session *s, const void *argument)
{
    (void)argument;
    kmip_cancel_request request = KMIP_CANCEL_REQUEST_INIT;
    request.asynchronous_correlation_value = kit_bytes(s, 14, 8);
    kmip_cancel_response answer = KMIP_CANCEL_RESPONSE_INIT;
    return unknown_value(s, GO(s, "Cancel", kmip_cancel, &request, &answer));
}

static bool poll_unknown(session *s, const void *argument)
{
    (void)argument;
    kmip_poll_request request = KMIP_POLL_REQUEST_INIT;
    request.asynchronous_correlation_value = kit_bytes(s, 14, 8);
    kmip_poll_response answer = KMIP_POLL_RESPONSE_INIT;
    return unknown_value(s, GO(s, "Poll", kmip_poll, &request, &answer));
}

static bool process_unknown(session *s, const void *argument)
{
    (void)argument;
    kmip_process_request request = KMIP_PROCESS_REQUEST_INIT;
    request.asynchronous_correlation_value = kit_bytes(s, 14, 8);
    kmip_process_response answer = KMIP_PROCESS_RESPONSE_INIT;
    return unknown_value(s, GO(s, "Process", kmip_process, &request, &answer));
}

static bool query_asynchronous_requests(session *s, const void *argument)
{
    (void)argument;
    kmip_query_asynchronous_requests_request request =
        KMIP_QUERY_ASYNCHRONOUS_REQUESTS_REQUEST_INIT;
    kmip_query_asynchronous_requests_response answer = KMIP_QUERY_ASYNCHRONOUS_REQUESTS_RESPONSE_INIT;
    return GO(s, "Query Asynchronous Requests", kmip_query_asynchronous_requests, &request,
              &answer);
}

static bool notify_from_client(session *s, const void *argument)
{
    (void)argument;
    kmip_attributes *attributes = keep_attributes(s);
    kmip_attributes_add_enumeration(attributes, KMIP_TAG_STATE, KMIP_STATE_ACTIVE);
    kmip_notify_request request = KMIP_NOTIFY_REQUEST_INIT;
    request.unique_identifier.text = "kmipkit-interop-notify";
    request.attributes = attributes;
    kmip_notify_response answer = KMIP_NOTIFY_RESPONSE_INIT;
    return GO(s, "Notify", kmip_notify, &request, &answer);
}

static bool put_from_client(session *s, const void *argument)
{
    (void)argument;
    kmip_put_request request = KMIP_PUT_REQUEST_INIT;
    request.unique_identifier.text = "kmipkit-interop-put";
    request.put_function = KMIP_PUT_FUNCTION_NEW;
    request.object =
        kit_symmetric_key(s, kit_bytes(s, 15, 16), KMIP_CRYPTOGRAPHIC_ALGORITHM_AES, 128);
    kmip_put_response answer = KMIP_PUT_RESPONSE_INIT;
    return GO(s, "Put", kmip_put, &request, &answer);
}

static bool set_endpoint_role(session *s, const void *argument)
{
    (void)argument;
    kmip_set_endpoint_role_request request = KMIP_SET_ENDPOINT_ROLE_REQUEST_INIT;
    request.endpoint_role = KMIP_ENDPOINT_ROLE_SERVER;
    kmip_set_endpoint_role_response answer = KMIP_SET_ENDPOINT_ROLE_RESPONSE_INIT;
    bool agreed = GO(s, "Set Endpoint Role", kmip_set_endpoint_role, &request, &answer);
    /* If the server agreed, the connection is now the other way
     * round. */
    session_reconnect(s);
    return agreed;
}

static bool pkcs11_initialize(session *s, const void *argument)
{
    (void)argument;
    kmip_pkcs11_request request = KMIP_PKCS11_REQUEST_INIT;
    /* 1: its place in CK_FUNCTION_LIST_3_0 (KMIP 2.1 section 11.38). */
    request.function = KMIP_PKCS_11_FUNCTION_C_INITIALIZE;
    /* The version of the interface: what the profile sends (PKCS11-M-1). */
    static const uint8_t version[] = {1};
    request.input_parameters.data = version;
    request.input_parameters.len = sizeof version;
    kmip_pkcs11_response answer = KMIP_PKCS11_RESPONSE_INIT;
    return GO(s, "PKCS#11", kmip_pkcs11, &request, &answer);
}

static bool interop_begin(session *s, const void *argument)
{
    (void)argument;
    kmip_interop_request request = KMIP_INTEROP_REQUEST_INIT;
    request.interop_function = KMIP_INTEROP_FUNCTION_BEGIN;
    request.interop_identifier = "kmipkit-interop";
    kmip_interop_response answer = KMIP_INTEROP_RESPONSE_INIT;
    return GO(s, "Interop", kmip_interop, &request, &answer);
}

static void unsupported(session *s)
{
    /* [operations/archive/a-key]
     * The server takes a key to its archive.
     * KMIP: Archive (6.1.4).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Archive"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *   </RequestPayload> */
    check(s, OP, "Archive", "a key", "Create; Archive", archive, NULL);
    /* [operations/recover/a-key]
     * A key that was archived can be read again after it.
     * KMIP: Recover (6.1.38 in 2.0, 6.1.42 in 2.1, 6.1.49 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Recover"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *   </RequestPayload> */
    check(s, OP, "Recover", "a key", "Create; Archive; Recover; Get", recover_key, NULL);
    /* [operations/obtain-lease/a-key]
     * The server says for how long the client may keep the key.
     * KMIP: Obtain Lease (6.1.34 in 2.0, 6.1.35 in 2.1, 6.1.42 in 3.0); Lease Time (4.30 in 2.0 and
     * 2.1, 4.34 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="ObtainLease"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *   </RequestPayload> */
    check(s, OP, "Obtain Lease", "a key", "Create; Obtain Lease", obtain_lease, NULL);
    /* [operations/get-usage-allocation/a-key-with-usage-limits]
     * The server lets the client use ten of the thousand objects that the key may protect.
     * KMIP: Get Usage Allocation (6.1.22 in 2.0, 6.1.23 in 2.1, 6.1.29 in 3.0); Usage Limits (4.52
     * in 2.0, 4.59 in 2.1, 4.69 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="GetUsageAllocation"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <UsageLimitsCount type="LongInteger" value="10"/>
     *   </RequestPayload> */
    check(s, OP, "Get Usage Allocation", "a key with Usage Limits",
          "Create (Usage Limits: 1000 objects); Activate; Get Usage Allocation (10)", get_usage_allocation,
          NULL);
    /* [operations/cancel/an-unknown-asynchronous-correlation]
     * The server answers, or says that the value is not one of its own: both pass, because nobody
     * made that request.
     * KMIP: Cancel (6.1.5).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Cancel"/>
     *   <RequestPayload>
     *     <AsynchronousCorrelationValue type="ByteString" value="0E2D4C6B8AA9C8E7"/>
     *   </RequestPayload> */
    check(s, OP, "Cancel", "an unknown Asynchronous Correlation Value",
          "Cancel (Asynchronous Correlation Value: 8 bytes); the server answers, or says the "
          "value is not one of its own",
          cancel_unknown, NULL);
    /* [operations/poll/an-unknown-asynchronous-correlation]
     * The server answers, or says that the value is not one of its own: both pass, because nobody
     * made that request.
     * KMIP: Poll (6.1.36 in 2.0, 6.1.38 in 2.1, 6.1.45 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Poll"/>
     *   <RequestPayload>
     *     <AsynchronousCorrelationValue type="ByteString" value="0E2D4C6B8AA9C8E7"/>
     *   </RequestPayload> */
    check(s, OP, "Poll", "an unknown Asynchronous Correlation Value",
          "Poll (Asynchronous Correlation Value: 8 bytes); the server answers, or says the "
          "value is not one of its own",
          poll_unknown, NULL);
    /* [operations/process/an-unknown-asynchronous-correlation]
     * The server answers, or says that the value is not one of its own: both pass, because nobody
     * made that request.
     * KMIP: Process (6.1.39 in 2.1, 6.1.46 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Process"/>
     *   <RequestPayload>
     *     <AsynchronousCorrelationValue type="ByteString" value="0E2D4C6B8AA9C8E7"/>
     *   </RequestPayload> */
    check(s, OP, "Process", "an unknown Asynchronous Correlation Value",
          "Process (Asynchronous Correlation Value: 8 bytes); the server answers, or says the "
          "value is not one of its own",
          process_unknown, NULL);
    /* [operations/query-asynchronous-requests/all-requests]
     * The server says which asynchronous requests it has, or that it has none.
     * KMIP: Query Asynchronous Requests (6.1.41 in 2.1, 6.1.48 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="QueryAsynchronousRequests"/>
     *   <RequestPayload/> */
    check(s, OP, "Query Asynchronous Requests", "all requests",
          "Query Asynchronous Requests with no filter", query_asynchronous_requests, NULL);
    /* [operations/notify/sent-by-the-client]
     * Notify is a request of a server. The check says what this one does when a client sends it.
     * KMIP: Notify (6.2.2).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Notify"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="kmipkit-interop-notify"/>
     *     <Attributes>
     *       <State type="Enumeration" value="Active"/>
     *     </Attributes>
     *   </RequestPayload> */
    check(s, OP, "Notify", "sent by the client",
          "Notify (Unique Identifier, Attributes: State) as a client request", notify_from_client,
          NULL);
    /* [operations/put/sent-by-the-client]
     * Put is a request of a server. The check says what this one does when a client sends it.
     * KMIP: Put (6.2.3).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Put"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="kmipkit-interop-put"/>
     *     <PutFunction type="Enumeration" value="New"/>
     *     <SymmetricKey>
     *       <KeyBlock>
     *         <KeyFormatType type="Enumeration" value="Raw"/>
     *         <KeyValue>
     *           <KeyMaterial type="ByteString" value="0F2E4D6C8BAAC9E80726456483A2C1E0"/>
     *         </KeyValue>
     *         <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *         <CryptographicLength type="Integer" value="128"/>
     *       </KeyBlock>
     *     </SymmetricKey>
     *   </RequestPayload> */
    check(s, OP, "Put", "sent by the client",
          "Put (Unique Identifier, Put Function New, a Symmetric Key) as a client request",
          put_from_client, NULL);
    /* [operations/set-endpoint-role/the-client-asks-to-be-the-server]
     * The server agrees to change places with the client in this connection, so that it can send
     * requests.
     * KMIP: Set Endpoint Role (6.1.48 in 2.0, 6.1.54 in 2.1, 6.1.61 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="SetEndpointRole"/>
     *   <RequestPayload>
     *     <EndpointRole type="Enumeration" value="Server"/>
     *   </RequestPayload> */
    check(s, OP, "Set Endpoint Role", "the client asks to be the server",
          "Set Endpoint Role (Server)", set_endpoint_role, NULL);
    /* [operations/pkcs-11/c-initialize]
     * The server does a function of PKCS#11 that it is sent, C_Initialize, and gives its return
     * code.
     * KMIP: PKCS#11 (6.1.35 in 2.0, 6.1.37 in 2.1, 6.1.44 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="PKCS_11"/>
     *   <RequestPayload>
     *     <PKCS_11Function type="Enumeration" value="0x00000001"/>
     *     <PKCS_11InputParameters type="ByteString" value="01"/>
     *   </RequestPayload> */
    check(s, OP, "PKCS#11", "C_Initialize", "PKCS#11 (Function 1, C_Initialize)",
          pkcs11_initialize, NULL);
    /* [operations/interop/begin]
     * The server takes the mark of the beginning of an interoperability test.
     * KMIP: Interop (6.1.25 in 2.0, 6.1.26 in 2.1, 6.1.32 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Interop"/>
     *   <RequestPayload>
     *     <InteropFunction type="Enumeration" value="Begin"/>
     *     <InteropIdentifier type="TextString" value="kmipkit-interop"/>
     *   </RequestPayload> */
    check(s, OP, "Interop", "Begin", "Interop (Begin, an identifier)", interop_begin, NULL);
    /* Never sent, whatever the options: the server that does it makes invalid the
     * credential of whoever asks (KMIP 2.1, section 6.1.48; 3.0 the same). */
    /* [operations/re-provision/never-sent]
     * Never sent, with any option: a server that does it takes away the credential of whoever asks.
     * KMIP: Re-Provision (6.1.44 in 2.0, 6.1.48 in 2.1, 6.1.55 in 3.0).
     * No message here: it is not sent. */
    not_run(s, OP, "Re-Provision", "never sent", "nothing",
            "it would make the credential of this run invalid");
}

void checks_operations(session *s)
{
    discovery(s);
    life_cycle(s);
    storing(s);
    attributes(s);
    cryptography(s);
    key_derivation_and_rotation(s);
    certificates(s);
    split_keys(s);
    sessions(s);
    unsupported(s);
}
