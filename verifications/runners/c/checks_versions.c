/*
 * What each KMIP version defines of its own.
 *
 * Every other check runs in each version too, in the forms of that version
 * (a Name is a structure in 2.x and a Text String in 3.0; the library
 * writes the one that is due). Here is what those do not say:
 *
 * - every version: that what the server says in a version is of that
 *   version, and the two things KMIP does with other means since 3.0, the
 *   links and the groups;
 * - since 2.1: the requests a client leaves pending, the defaults read back
 *   and what a rotation does to the key it replaces. The other additions of
 *   2.1 (Ping, Set Constraints, the Rotate attributes) are with their
 *   operation or attribute;
 * - 3.0: the seven operations it adds, users, groups and credentials, its
 *   attributes, references by name and key encapsulation.
 *
 * In a version that does not have a thing the check sends nothing, and its
 * outcome is "not in this version".
 *
 * The counterpart of verifications/runners/rust/src/checks/versions.rs: the same
 * checks, in the same order, with the same rows, variants and texts.
 */

/* nanosleep */
#define _POSIX_C_SOURCE 200809L

#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "checks.h"

#define AREA AREA_VERSION
#define COUNT(array) (sizeof(array) / sizeof((array)[0]))
#define SIGN KMIP_CRYPTOGRAPHIC_USAGE_MASK_SIGN
#define VERIFY KMIP_CRYPTOGRAPHIC_USAGE_MASK_VERIFY

/* ---- What the checks of this file share ------------------------------------ */

/* Ends the check in a version before `first`, which does not have `what`. */
static bool since(session *s, uint32_t first, const char *what)
{
    if (session_version(s) < first) {
        return fail_not_in_version(s, keep_format(s, "%s does not exist in KMIP %s", what,
                                                  version_label(session_version(s))));
    }
    return true;
}

/* Data of a cryptographic operation that is these bytes. */
static kmip_data data_of(kmip_bytes bytes)
{
    kmip_data data = {bytes.data, bytes.len, KMIP_DATA_BYTES, 0};
    return data;
}

static bool contains(const uint32_t *values, size_t count, uint32_t value)
{
    for (size_t i = 0; i < count; i++) {
        if (values[i] == value) {
            return true;
        }
    }
    return false;
}

static bool same_text(const char *a, const char *b)
{
    return a != NULL && b != NULL && strcmp(a, b) == 0;
}

/* Get Attributes: the attribute `tag`, which must be the enumeration value
 * `expected`; `matches` receives whether it is. */
static bool attribute_is(session *s, const char *id, uint32_t tag, uint32_t expected,
                         bool *matches)
{
    const kmip_item *found = NULL;
    if (!kit_attribute(s, id, tag, &found)) {
        return false;
    }
    uint32_t value = 0;
    *matches = kmip_item_get_enumeration(found, &value) && value == expected;
    return true;
}

/* ---- KMIP 3.0: making users, groups and credentials --------------------------- */

/* Create Credential. */
static bool create_credential(session *s, uint32_t credential_type, const kmip_item *credential,
                              const char **id)
{
    kmip_create_credential_request request = KMIP_CREATE_CREDENTIAL_REQUEST_INIT;
    request.credential_type = credential_type;
    request.attributes = keep_attributes(s);
    request.credential = credential;
    kmip_create_credential_response created = KMIP_CREATE_CREDENTIAL_RESPONSE_INIT;
    if (!GO(s, "Create Credential", kmip_create_credential, &request, &created)) {
        return false;
    }
    *id = created.unique_identifier.text;
    track_system(s, *id);
    return true;
}

/* A Password Credential; kept by the session. */
static kmip_item *password_credential(session *s, const char *password)
{
    kmip_item *credential = keep_item(s, kmip_item_structure(KMIP_TAG_PASSWORD_CREDENTIAL));
    kmip_item_add(credential, kmip_item_text(KMIP_TAG_PASSWORD, password));
    return credential;
}

/* Create Credential: a password nobody else has, of no use after the check. */
static bool create_password(session *s, const char **id)
{
    return create_credential(s, KMIP_CREDENTIAL_TYPE_PASSWORD,
                             password_credential(s, new_name(s)), id);
}

/* Create Group, with a name. */
static bool create_group(session *s, const char **id)
{
    kmip_attributes *attributes = keep_attributes(s);
    kmip_attributes_add_name(attributes, new_name(s), 0);
    kmip_create_group_request request = KMIP_CREATE_GROUP_REQUEST_INIT;
    request.attributes = attributes;
    kmip_create_group_response created = KMIP_CREATE_GROUP_RESPONSE_INIT;
    if (!GO(s, "Create Group", kmip_create_group, &request, &created)) {
        return false;
    }
    *id = created.unique_identifier.text;
    track_system(s, *id);
    return true;
}

/* Create User, with a name and this credential. */
static bool create_user(session *s, const char *credential, const char **id)
{
    kmip_attributes *attributes = keep_attributes(s);
    kmip_attributes_add_name(attributes, new_name(s), 0);
    kmip_attributes_add_item(attributes, kmip_item_reference(KMIP_TAG_CREDENTIAL_LINK, credential));
    kmip_create_user_request request = KMIP_CREATE_USER_REQUEST_INIT;
    request.attributes = attributes;
    kmip_create_user_response created = KMIP_CREATE_USER_RESPONSE_INIT;
    if (!GO(s, "Create User", kmip_create_user, &request, &created)) {
        return false;
    }
    *id = created.unique_identifier.text;
    track_system(s, *id);
    return true;
}

/* Fails unless the Object Type of `id` is `expected`. */
static bool expect_type(session *s, const char *id, uint32_t expected)
{
    bool matches = false;
    return attribute_is(s, id, KMIP_TAG_OBJECT_TYPE, expected, &matches) &&
           ensure(s, matches, "the Object Type is not %s",
                  enum_name(s, KMIP_TAG_OBJECT_TYPE, expected));
}

/* ---- Every version -------------------------------------------------------------- */

/* Fails if one of the values `listed` is in `later`, which the version does
 * not have. `what` is what they are: "operations". */
static bool expect_none_later(session *s, kmip_u32_list listed, uint32_t tag,
                              const uint32_t *later, size_t count, const char *what)
{
    text wrong = {0};
    text_add(&wrong, "");
    for (size_t i = 0; i < listed.count; i++) {
        if (contains(later, count, listed.items[i])) {
            text_addf(&wrong, "%s%s", wrong.length > 0 ? ", " : "",
                      enum_name(s, tag, listed.items[i]));
        }
    }
    keep_memory(s, wrong.data);
    note(s, "%zu %s listed", listed.count, what);
    return ensure(s, listed.count > 0, "no %s", what) &&
           ensure(s, wrong.length == 0, "lists %s KMIP %s does not have: %s", what,
                  version_label(session_version(s)), wrong.data);
}

static bool operations_of_version(session *s, const void *argument)
{
    (void)argument;
    static const uint32_t function = KMIP_QUERY_FUNCTION_QUERY_OPERATIONS;
    kmip_query_response answer = KMIP_QUERY_RESPONSE_INIT;
    if (!query(s, "Query", &function, 1, &answer)) {
        return false;
    }
    /* The first seven since 3.0, the others since 2.1: a server in 2.1 may
     * not list the first ones, and in 2.0 none of them. */
    enum { SINCE_3_0 = 7 };
    static const uint32_t later[] = {
        KMIP_OPERATION_CREATE_CREDENTIAL,
        KMIP_OPERATION_CREATE_GROUP,
        KMIP_OPERATION_CREATE_USER,
        KMIP_OPERATION_DEACTIVATE,
        KMIP_OPERATION_DECAPSULATE,
        KMIP_OPERATION_ENCAPSULATE,
        KMIP_OPERATION_OBLITERATE,
        KMIP_OPERATION_PING,
        KMIP_OPERATION_PROCESS,
        KMIP_OPERATION_QUERY_ASYNCHRONOUS_REQUESTS,
        KMIP_OPERATION_SET_CONSTRAINTS,
        KMIP_OPERATION_GET_CONSTRAINTS,
        KMIP_OPERATION_SET_DEFAULTS,
    };
    size_t count = COUNT(later);
    if (session_version(s) >= KMIP_VERSION_3_0) {
        count = 0;
    } else if (session_version(s) >= KMIP_VERSION_2_1) {
        count = SINCE_3_0;
    }
    return expect_none_later(s, answer.operations, KMIP_TAG_OPERATION, later, count, "operations");
}

static bool object_types_of_version(session *s, const void *argument)
{
    (void)argument;
    static const uint32_t function = KMIP_QUERY_FUNCTION_QUERY_OBJECTS;
    kmip_query_response answer = KMIP_QUERY_RESPONSE_INIT;
    if (!query(s, "Query", &function, 1, &answer)) {
        return false;
    }
    static const uint32_t since_3_0[] = {
        KMIP_OBJECT_TYPE_USER,
        KMIP_OBJECT_TYPE_GROUP,
        KMIP_OBJECT_TYPE_PASSWORD_CREDENTIAL,
        KMIP_OBJECT_TYPE_DEVICE_CREDENTIAL,
        KMIP_OBJECT_TYPE_ONE_TIME_PASSWORD_CREDENTIAL,
        KMIP_OBJECT_TYPE_HASHED_PASSWORD_CREDENTIAL,
    };
    size_t count = session_version(s) < KMIP_VERSION_3_0 ? COUNT(since_3_0) : 0;
    return expect_none_later(s, answer.object_types, KMIP_TAG_OBJECT_TYPE, since_3_0, count,
                             "object types");
}

/* The standard way, the library refuses an answer with an attribute the
 * version does not have, or has otherwise; the flexible way, it keeps those
 * apart and the check says which they are. */
static bool attributes_of_version(session *s, const void *argument)
{
    (void)argument;
    const char *id = NULL;
    if (!kit_create_aes(s, 256, CIPHER_USAGE, &id)) {
        return false;
    }
    kmip_get_attributes_request request = KMIP_GET_ATTRIBUTES_REQUEST_INIT;
    request.unique_identifier.text = id;
    kmip_get_attributes_response answer = KMIP_GET_ATTRIBUTES_RESPONSE_INIT;
    if (!GO(s, "Get Attributes", kmip_get_attributes, &request, &answer)) {
        return false;
    }
    if (answer.unread_attributes.count > 0) {
        text unread = {0};
        for (size_t i = 0; i < answer.unread_attributes.count; i++) {
            text_addf(&unread, "%s%s", i > 0 ? ", " : "",
                      tag_label(s, kmip_item_tag(answer.unread_attributes.items[i])));
        }
        keep_memory(s, unread.data);
        note(s, "could not be read: %s", unread.data);
    }
    size_t count = kmip_attributes_count(answer.attributes);
    note(s, "%zu attributes read", count);
    return ensure(s, count > 0, "Get Attributes returns no attribute");
}

static bool links_of_version(session *s, const void *argument)
{
    (void)argument;
    const char *private_id = NULL, *public_id = NULL;
    return kit_create_key_pair(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA, 2048, 0, SIGN, VERIFY,
                               &private_id, &public_id) &&
           expect_link(s, private_id, KMIP_LINK_TYPE_PUBLIC_KEY_LINK, public_id) &&
           expect_link(s, public_id, KMIP_LINK_TYPE_PRIVATE_KEY_LINK, private_id);
}

static bool groups_of_version(session *s, const void *argument)
{
    (void)argument;
    const kmip_item *group;
    if (session_version(s) >= KMIP_VERSION_3_0) {
        const char *id = NULL;
        if (!create_group(s, &id)) {
            return false;
        }
        group = keep_item(s, kmip_item_reference(KMIP_TAG_GROUP_LINK, id));
    } else {
        group = keep_item(s, kmip_item_text(KMIP_TAG_OBJECT_GROUP, new_name(s)));
    }
    const char *members[2] = {NULL, NULL}, *outside = NULL;
    for (size_t i = 0; i < COUNT(members); i++) {
        if (!create_aes(s, 256, NULL, kmip_item_clone(group), &members[i])) {
            return false;
        }
    }
    if (!kit_create_aes(s, 256, CIPHER_USAGE, &outside)) {
        return false;
    }
    kmip_attributes *wanted = keep_attributes(s);
    kmip_attributes_add_item(wanted, kmip_item_clone(group));
    kmip_locate_response found = KMIP_LOCATE_RESPONSE_INIT;
    if (!locate(s, wanted, NULL, NULL, &found)) {
        return false;
    }
    bool first = false, second = false, other = false;
    for (size_t i = 0; i < found.unique_identifiers.count; i++) {
        const char *id = found.unique_identifiers.items[i].text;
        first = first || same_text(id, members[0]);
        second = second || same_text(id, members[1]);
        other = other || same_text(id, outside);
    }
    return ensure(s, found.unique_identifiers.count == 2 && first && second && !other,
                  "Locate (the group) found %zu objects, not the 2 in it",
                  found.unique_identifiers.count);
}

static bool get_by_name(session *s, const void *argument)
{
    (void)argument;
    if (!since(s, KMIP_VERSION_3_0, "Name Reference")) {
        return false;
    }
    const char *name = new_name(s), *id = NULL;
    if (!create_aes(s, 256, name, NULL, &id)) {
        return false;
    }
    kmip_get_request request = KMIP_GET_REQUEST_INIT;
    request.unique_identifier.text = name;
    request.unique_identifier.kind = KMIP_ID_NAME;
    kmip_get_response got = KMIP_GET_RESPONSE_INIT;
    if (!GO(s, "Get", kmip_get, &request, &got)) {
        return false;
    }
    const char *answered = got.unique_identifier.text;
    return ensure(s, same_text(answered, id), "Get returned %s for the Name of %s",
                  answered != NULL ? answered : "nothing", id);
}

static void every_version(session *s)
{
    /* [versions/query-operations-only-operations]
     * The server says only operations that exist in the version of KMIP of the request.
     * KMIP: Query (6.1.37 in 2.0, 6.1.40 in 2.1, 6.1.47 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Query"/>
     *   <RequestPayload>
     *     <QueryFunction type="Enumeration" value="QueryOperations"/>
     *   </RequestPayload> */
    check(s, AREA, "Query Operations: only operations of the version",
          "the answer in this version", "Query (Query Operations)", operations_of_version, NULL);
    /* [versions/query-objects-only-object-types]
     * The server says only types of object that exist in the version of KMIP of the request.
     * KMIP: Query (6.1.37 in 2.0, 6.1.40 in 2.1, 6.1.47 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Query"/>
     *   <RequestPayload>
     *     <QueryFunction type="Enumeration" value="QueryObjects"/>
     *   </RequestPayload> */
    check(s, AREA, "Query Objects: only object types of the version",
          "the answer in this version", "Query (Query Objects)", object_types_of_version, NULL);
    /* [versions/get-attributes-every-attribute-as]
     * Every attribute that the server gives of a key exists in the version of KMIP of the request,
     * and has the type that KMIP says.
     * KMIP: Get Attributes (6.1.20 in 2.0 and 2.1, 6.1.26 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="GetAttributes"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *   </RequestPayload> */
    check(s, AREA, "Get Attributes: every attribute as the version defines it",
          "all those of a symmetric key",
          "Create (AES-256); Get Attributes with no Attribute Reference", attributes_of_version,
          NULL);
    /* [versions/links-link-2-0-2-1-an-attribute]
     * Each key of a pair says which is the other: with a Link in KMIP 2.x, and in 3.0 with an
     * attribute for each type of link.
     * KMIP: Link (4.31 in 2.0 and 2.1); Private Key Link (4.35.15 in 3.0); Public Key Link (4.35.16
     * in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="GetAttributes"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <AttributeReference type="Enumeration" value="Link"/>
     *   </RequestPayload> */
    check(s, AREA, "Links: Link (2.0, 2.1), an attribute for each type (3.0)",
          "between the keys of a pair",
          "Create Key Pair (RSA-2048); Get Attributes of each key (its link to the other)",
          links_of_version, NULL);
    /* [versions/groups-object-group-2-0-2-1-group-link-3]
     * Locate finds the two keys of a group and not the third: by an Object Group in KMIP 2.x, and
     * in 3.0 by a Group Link to a group that exists.
     * KMIP: Object Group (4.35 in 2.0 and 2.1); Group Link (4.35.7 in 3.0); Locate (6.1.27 in 2.0,
     * 6.1.28 in 2.1, 6.1.34 in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Locate"/>
     *   <RequestPayload>
     *     <Attributes>
     *       <ObjectGroup type="TextString" value="$NAME_0"/>
     *     </Attributes>
     *   </RequestPayload> */
    check(s, AREA, "Groups: Object Group (2.0, 2.1), Group Link (3.0)",
          "Locate finds the objects of a group",
          "Create two keys in a group and another outside (in 3.0, Create Group first); Locate "
          "(the group)",
          groups_of_version, NULL);
    /* [versions/unique-identifier-a-name-reference-3-0]
     * In KMIP 3.0 an object can be asked for by its Name in the place of its identifier: Get gives
     * that object.
     * KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Name (4.32 in 2.0 and 2.1, 4.36 in 3.0).
     * It sends, in KMIP 3.0:
     *   <Operation type="Enumeration" value="Get"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="NameReference" value="$NAME_0"/>
     *   </RequestPayload> */
    check(s, AREA, "Unique Identifier: a Name Reference (3.0)", "Get of an object by its Name",
          "Create (AES-256, Name); Get (Unique Identifier: a Name Reference)", get_by_name, NULL);
}

/* ---- Since KMIP 2.1 -------------------------------------------------------------- */

/* Create with the Asynchronous Indicator Mandatory: the name of the key and
 * the Asynchronous Correlation Value of the pending request. */
static bool pending_create(session *s, const char **name, kmip_bytes *correlation)
{
    *name = new_name(s);
    kmip_client *client = session_client(s);
    if (client == NULL) {
        return false;
    }
    kmip_attributes *attributes = keep_attributes(s);
    kmip_attributes_add_enumeration(attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                    KMIP_CRYPTOGRAPHIC_ALGORITHM_AES);
    kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256);
    kmip_attributes_add_name(attributes, *name, 0);
    kmip_attributes_add_mask(attributes, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK, CIPHER_USAGE);
    kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
    request.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    request.attributes = attributes;
    kmip_call call = KMIP_CALL_INIT;
    call.asynchronous = KMIP_ASYNCHRONOUS_INDICATOR_MANDATORY;
    kmip_create_response created = KMIP_CREATE_RESPONSE_INIT;
    kmip_error *error = NULL;
    kmip_status status =
        kmip_send_with(client, KMIP_OPERATION_CREATE, &request, &call, &created, &error);
    if (status == KMIP_STATUS_PENDING) {
        kmip_bytes value = kmip_error_correlation_value(error);
        *correlation = keep_bytes(s, value.data, value.len);
        kmip_error_free(error);
        return true;
    }
    if (status != KMIP_STATUS_OK) {
        return fail_step(s, "Create (asynchronous)", status, error);
    }
    keep_response(s, &created);
    track(s, created.unique_identifier.text);
    return fail_wrong(s, "the server performed the request synchronously, with no Asynchronous "
                         "Correlation Value");
}

bool finish(session *s, const char *name, kmip_bytes correlation, unsigned *pending)
{
    *pending = 0;
    uint32_t created_type = 0;
    const char *created_id = NULL;
    bool ended = false, unfinished = false;
    for (;;) {
        kmip_client *client = session_client(s);
        if (client == NULL) {
            break;
        }
        kmip_poll_request request = KMIP_POLL_REQUEST_INIT;
        request.asynchronous_correlation_value = correlation;
        kmip_poll_response polled = KMIP_POLL_RESPONSE_INIT;
        kmip_error *error = NULL;
        kmip_status status = kmip_poll(client, &request, &polled, &error);
        if (status == KMIP_STATUS_OK) {
            keep_response(s, &polled);
            for (size_t i = 0; i < polled.fields.count; i++) {
                const kmip_item *field = polled.fields.items[i];
                if (kmip_item_tag(field) == KMIP_TAG_OBJECT_TYPE) {
                    kmip_item_get_enumeration(field, &created_type);
                } else if (kmip_item_tag(field) == KMIP_TAG_UNIQUE_IDENTIFIER) {
                    created_id = item_text(s, field);
                }
            }
            ended = created_type != 0 && created_id != NULL;
            if (!ended) {
                set_failure(s, unreadable("Poll", "the response is not that of the Create: it has "
                                                  "no Object Type or no Unique Identifier"));
            }
            break;
        }
        if (status != KMIP_STATUS_PENDING || *pending >= 20) {
            unfinished = status == KMIP_STATUS_PENDING;
            if (kmip_error_is_connection_failure(error)) {
                session_reconnect(s);
            }
            fail_step(s, "Poll", status, error);
            break;
        }
        kmip_error_free(error);
        (*pending)++;
        nanosleep(&(struct timespec){0, 250000000L}, NULL);
    }
    kmip_attributes *wanted = keep_attributes(s);
    kmip_attributes_add_name(wanted, name, 0);
    kmip_locate_response found = KMIP_LOCATE_RESPONSE_INIT;
    bool located = locate(s, wanted, NULL, NULL, &found);
    if (unfinished || !located) {
        /* The key may be there, or be made later: it is reported as left
         * behind, by its name. */
        strings_add(&s->left_behind, name);
    }
    if (!located) {
        return false;
    }
    const bool own = track_named(s, &found, name, created_id);
    return ended &&
           ensure(s, found.unique_identifiers.count == 1,
                  "Poll ended, and Locate finds %zu keys with the Name",
                  found.unique_identifiers.count) &&
           ensure(s,
                  created_type == KMIP_OBJECT_TYPE_SYMMETRIC_KEY &&
                      same_text(created_id, found.unique_identifiers.items[0].text),
                  "Poll answers with the %s %s, and the key created is %s",
                  enum_name(s, KMIP_TAG_OBJECT_TYPE, created_type), created_id,
                  found.unique_identifiers.items[0].text) &&
           ensure(s, own,
                  "Get Attributes does not give the key that Poll answers with the Name it was "
                  "created with");
}

static bool query_pending(session *s, const void *argument)
{
    (void)argument;
    const char *name = NULL;
    kmip_bytes correlation = {NULL, 0};
    if (!since(s, KMIP_VERSION_2_1, "Query Asynchronous Requests") ||
        !pending_create(s, &name, &correlation)) {
        return false;
    }
    kmip_item *values =
        keep_item(s, kmip_item_structure(KMIP_TAG_ASYNCHRONOUS_CORRELATION_VALUES));
    kmip_item_add(values, kmip_item_bytes(KMIP_TAG_ASYNCHRONOUS_CORRELATION_VALUE,
                                          correlation.data, correlation.len));
    kmip_query_asynchronous_requests_request request =
        KMIP_QUERY_ASYNCHRONOUS_REQUESTS_REQUEST_INIT;
    request.asynchronous_correlation_values = values;
    kmip_query_asynchronous_requests_response listed =
        KMIP_QUERY_ASYNCHRONOUS_REQUESTS_RESPONSE_INIT;
    bool answered = GO(s, "Query Asynchronous Requests", kmip_query_asynchronous_requests,
                       &request, &listed);
    /* Whatever it answered, the key must not be left behind; if that goes
     * wrong, it is the failure that counts. */
    outcome refused = set_aside(s);
    unsigned pending = 0;
    if (!finish(s, name, correlation, &pending) || !answered) {
        return fail_again(s, refused);
    }
    /* The first with the value, if there is one, is what is looked at. */
    const kmip_item *found = NULL;
    for (size_t i = 0; i < listed.asynchronous_requests.count && found == NULL; i++) {
        const kmip_item *one = listed.asynchronous_requests.items[i];
        if (bytes_equal(child_bytes(one, KMIP_TAG_ASYNCHRONOUS_CORRELATION_VALUE), correlation)) {
            found = one;
        }
    }
    return ensure(s, child_enumeration(found, KMIP_TAG_OPERATION) == KMIP_OPERATION_CREATE,
                  "%zu requests are listed, none of them the pending Create",
                  listed.asynchronous_requests.count);
}

static bool process_pending(session *s, const void *argument)
{
    (void)argument;
    const char *name = NULL;
    kmip_bytes correlation = {NULL, 0};
    if (!since(s, KMIP_VERSION_2_1, "Process") || !pending_create(s, &name, &correlation)) {
        return false;
    }
    kmip_process_request request = KMIP_PROCESS_REQUEST_INIT;
    request.asynchronous_correlation_value = correlation;
    kmip_process_response processed = KMIP_PROCESS_RESPONSE_INIT;
    bool answered = GO(s, "Process", kmip_process, &request, &processed);
    outcome refused = set_aside(s);
    unsigned pending = 0;
    if (!finish(s, name, correlation, &pending) || !answered) {
        return fail_again(s, refused);
    }
    return ensure(s, pending == 0, "Poll answers Operation Pending after Process");
}

static bool set_and_ask_defaults(session *s, const void *argument)
{
    kmip_query_response *const *answer = argument;
    static const uint32_t function = KMIP_QUERY_FUNCTION_QUERY_DEFAULTS_INFORMATION;
    return set_defaults(s, length_defaults(s)) && query(s, "Query", &function, 1, *answer);
}

static bool defaults_read_back(session *s, const void *argument)
{
    (void)argument;
    kmip_query_response answer = KMIP_QUERY_RESPONSE_INIT;
    kmip_query_response *const filled = &answer;
    if (!keeping(s, SETTING_DEFAULTS, set_and_ask_defaults, &filled)) {
        return false;
    }
    bool found = false;
    for (size_t i = 0; i < kmip_item_count(answer.defaults_information); i++) {
        const kmip_item *defaults = kmip_item_at(answer.defaults_information, i);
        const kmip_item *attributes = kmip_item_child(defaults, KMIP_TAG_ATTRIBUTES);
        const kmip_item *types = kmip_item_child(defaults, KMIP_TAG_OBJECT_TYPES);
        bool symmetric =
            child_enumeration(defaults, KMIP_TAG_OBJECT_TYPE) == KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
        for (size_t j = 0; j < kmip_item_count(types); j++) {
            uint32_t type = 0;
            symmetric = symmetric || (kmip_item_get_enumeration(kmip_item_at(types, j), &type) &&
                                      type == KMIP_OBJECT_TYPE_SYMMETRIC_KEY);
        }
        int32_t length = 0;
        found = found || (symmetric &&
                          kmip_item_get_integer(
                              kmip_item_child(attributes, KMIP_TAG_CRYPTOGRAPHIC_LENGTH),
                              &length) &&
                          length == 256);
    }
    return ensure(s, found,
                  "Query Defaults Information does not return the default that was set");
}

static bool replaced_is_not_latest(session *s, const void *argument)
{
    (void)argument;
    const char *id = NULL, *replacement = NULL;
    const kmip_item *found = NULL;
    if (!since(s, KMIP_VERSION_2_1, "Rotate Latest") ||
        !kit_active_aes(s, 256, CIPHER_USAGE, &id) ||
        !re_key(s, id, NULL, NULL, &replacement) ||
        !kit_attribute(s, id, KMIP_TAG_ROTATE_LATEST, &found)) {
        return false;
    }
    note(s, "%s",
         found != NULL ? "the replaced key has the attribute"
                       : "the replaced key has no Rotate Latest");
    bool latest = false;
    if (!ensure(s, !(kmip_item_get_boolean(found, &latest) && latest),
                "Rotate Latest is true on a key that has a replacement")) {
        return false;
    }
    /* A server without the attribute does not say which is the latest. */
    return kit_attribute(s, replacement, KMIP_TAG_ROTATE_LATEST, &found) &&
           ensure(s, kmip_item_get_boolean(found, &latest) && latest,
                  "Rotate Latest is not true on the replacement either");
}

static void since_2_1(session *s)
{
    /* [operations/query-asynchronous-requests/a-pending-create-is-listed]
     * A Create that the server left for later is in its list, by the value it gave, and Poll gives
     * its answer.
     * KMIP: Query Asynchronous Requests (6.1.41 in 2.1, 6.1.48 in 3.0); Poll (6.1.36 in 2.0, 6.1.38
     * in 2.1, 6.1.45 in 3.0).
     * It sends, in KMIP 2.1:
     *   <RequestMessage>
     *     <RequestHeader>
     *       <ProtocolVersion>
     *         <ProtocolVersionMajor type="Integer" value="2"/>
     *         <ProtocolVersionMinor type="Integer" value="1"/>
     *       </ProtocolVersion>
     *       <AsynchronousIndicator type="Enumeration" value="Mandatory"/>
     *       <BatchCount type="Integer" value="1"/>
     *     </RequestHeader>
     *     <BatchItem>
     *       <Operation type="Enumeration" value="Create"/>
     *       <RequestPayload>
     *         <ObjectType type="Enumeration" value="SymmetricKey"/>
     *         <Attributes>
     *           <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *           <CryptographicLength type="Integer" value="256"/>
     *           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
     *           <Name>
     *             <NameValue type="TextString" value="$NAME_0"/>
     *             <NameType type="Enumeration" value="UninterpretedTextString"/>
     *           </Name>
     *         </Attributes>
     *       </RequestPayload>
     *     </BatchItem>
     *   </RequestMessage> */
    check(s, AREA_OPERATION, "Query Asynchronous Requests", "a pending Create is listed",
          "Create (Asynchronous Indicator Mandatory); Query Asynchronous Requests (its "
          "Asynchronous Correlation Value); Poll, whose answer must be that of the Create",
          query_pending, NULL);
    /* [operations/process/a-pending-create]
     * A Create that the server left for later is done when Process asks for it: Poll gives its
     * answer at once.
     * KMIP: Process (6.1.39 in 2.1, 6.1.46 in 3.0); Poll (6.1.36 in 2.0, 6.1.38 in 2.1, 6.1.45 in
     * 3.0).
     * It sends, in KMIP 2.1:
     *   <RequestMessage>
     *     <RequestHeader>
     *       <ProtocolVersion>
     *         <ProtocolVersionMajor type="Integer" value="2"/>
     *         <ProtocolVersionMinor type="Integer" value="1"/>
     *       </ProtocolVersion>
     *       <AsynchronousIndicator type="Enumeration" value="Mandatory"/>
     *       <BatchCount type="Integer" value="1"/>
     *     </RequestHeader>
     *     <BatchItem>
     *       <Operation type="Enumeration" value="Create"/>
     *       <RequestPayload>
     *         <ObjectType type="Enumeration" value="SymmetricKey"/>
     *         <Attributes>
     *           <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *           <CryptographicLength type="Integer" value="256"/>
     *           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
     *           <Name>
     *             <NameValue type="TextString" value="$NAME_0"/>
     *             <NameType type="Enumeration" value="UninterpretedTextString"/>
     *           </Name>
     *         </Attributes>
     *       </RequestPayload>
     *     </BatchItem>
     *   </RequestMessage> */
    check(s, AREA_OPERATION, "Process", "a pending Create",
          "Create (Asynchronous Indicator Mandatory); Process; Poll, whose answer must be that of "
          "the Create, and not Operation Pending",
          process_pending, NULL);
    /* [operations/set-defaults/query-defaults-information-returns]
     * Query says the default that was set, and after the check those of before. Only with
     * --server-settings: it changes what every client gets.
     * KMIP: Set Defaults (6.1.53 in 2.1, 6.1.60 in 3.0); Query (6.1.37 in 2.0, 6.1.40 in 2.1,
     * 6.1.47 in 3.0); Defaults Information (7.7 in 2.0, 7.11 in 2.1, 7.12 in 3.0).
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
    check_if(s, AREA_OPERATION, "Set Defaults", "Query Defaults Information returns them",
             "Query (Query Defaults Information); Set Defaults (Object Defaults: Symmetric Key, "
             "Cryptographic Length 256); Query (Query Defaults Information); Set Defaults (those "
             "of before, or none); Query (Query Defaults Information)",
             OF_THE_SERVER, defaults_read_back, NULL);
    /* [attributes/rotate-latest]
     * After a Re-key, Rotate Latest is true on the new key and not on the one it takes the place
     * of.
     * KMIP: Rotate Latest (4.52 in 2.1, 4.58 in 3.0); Re-key (6.1.42 in 2.0, 6.1.46 in 2.1, 6.1.53
     * in 3.0).
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="GetAttributes"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
     *     <AttributeReference type="Enumeration" value="RotateLatest"/>
     *   </RequestPayload> */
    check(s, AREA_ATTRIBUTE, "Rotate Latest", "not true on the key that was replaced",
          "Create (AES-256); Activate; Re-key; Get Attributes (Rotate Latest) of each key",
          replaced_is_not_latest, NULL);
}

/* ---- KMIP 3.0: Deactivate, Obliterate ---------------------------------------------- */

static bool query_credential_information(session *s, const void *argument)
{
    (void)argument;
    static const uint32_t function = KMIP_QUERY_FUNCTION_QUERY_CREDENTIAL_INFORMATION;
    kmip_query_response answer = KMIP_QUERY_RESPONSE_INIT;
    return since(s, KMIP_VERSION_3_0, "Query Credential Information") &&
           query(s, "Query", &function, 1, &answer);
}

/* Deactivate, with a Deactivation Reason or without (NULL). */
static bool deactivate(session *s, const char *id, const kmip_item *reason)
{
    kmip_deactivate_request request = KMIP_DEACTIVATE_REQUEST_INIT;
    request.unique_identifier.text = id;
    request.deactivation_reason = reason;
    kmip_deactivate_response answer = KMIP_DEACTIVATE_RESPONSE_INIT;
    return GO(s, "Deactivate", kmip_deactivate, &request, &answer);
}

static bool deactivate_active(session *s, const void *argument)
{
    (void)argument;
    const char *id = NULL;
    return since(s, KMIP_VERSION_3_0, "Deactivate") &&
           kit_active_aes(s, 256, CIPHER_USAGE, &id) && deactivate(s, id, NULL) &&
           kit_expect_state(s, id, KMIP_STATE_DEACTIVATED);
}

static bool deactivation_reason(session *s, const void *argument)
{
    (void)argument;
    const char *id = NULL;
    if (!since(s, KMIP_VERSION_3_0, "Deactivation Reason") ||
        !kit_active_aes(s, 256, CIPHER_USAGE, &id)) {
        return false;
    }
    kmip_item *reason = keep_item(s, kmip_item_structure(KMIP_TAG_DEACTIVATION_REASON));
    kmip_item_add(reason, kmip_item_enumeration(KMIP_TAG_DEACTIVATION_REASON_CODE,
                                                KMIP_DEACTIVATION_REASON_CODE_USAGE_LIMIT));
    kmip_item_add(reason,
                  kmip_item_text(KMIP_TAG_DEACTIVATION_MESSAGE, "kmipkit interoperability test"));
    const kmip_item *found = NULL;
    if (!deactivate(s, id, reason) ||
        !kit_attribute(s, id, KMIP_TAG_DEACTIVATION_REASON, &found)) {
        return false;
    }
    return ensure(s,
                  child_enumeration(found, KMIP_TAG_DEACTIVATION_REASON_CODE) ==
                      KMIP_DEACTIVATION_REASON_CODE_USAGE_LIMIT,
                  "Get Attributes does not return the Deactivation Reason that was given");
}

static bool obliterate_pre_active(session *s, const void *argument)
{
    (void)argument;
    const char *id = NULL;
    if (!since(s, KMIP_VERSION_3_0, "Obliterate") ||
        !kit_create_aes(s, 256, CIPHER_USAGE, &id)) {
        return false;
    }
    kmip_obliterate_request request = KMIP_OBLITERATE_REQUEST_INIT;
    request.unique_identifier.text = id;
    kmip_obliterate_response answer = KMIP_OBLITERATE_RESPONSE_INIT;
    if (!GO(s, "Obliterate", kmip_obliterate, &request, &answer)) {
        return false;
    }
    const kmip_item *found = NULL;
    if (kit_attribute(s, id, KMIP_TAG_STATE, &found)) {
        return fail_wrong(s, "Get Attributes still answers for the object after Obliterate");
    }
    if (!was_refused(s)) {
        return false;
    }
    const char *reason = refusal_reason(s);
    forgive(s);
    note(s, "Get Attributes after Obliterate: %s", reason);
    return ensure(s,
                  strcmp(reason, "Object Not Found") == 0 || strcmp(reason, "Item Not Found") == 0,
                  "the object is refused with %s, not as one that is not there", reason);
}

static void retirement(session *s)
{
    /* [operations/query/query-credential-information]
     * The server says which credentials it takes.
     * KMIP: Query (6.1.37 in 2.0, 6.1.40 in 2.1, 6.1.47 in 3.0); Credential Information (7.9 in
     * 3.0).
     * It sends, in KMIP 3.0:
     *   <Operation type="Enumeration" value="Query"/>
     *   <RequestPayload>
     *     <QueryFunction type="Enumeration" value="QueryCredentialInformation"/>
     *   </RequestPayload> */
    check(s, AREA_OPERATION, "Query", "Query Credential Information",
          "Query with Query Credential Information", query_credential_information, NULL);
    /* [operations/deactivate/an-active-key]
     * An Active key is Deactivated after it, with no reason given.
     * KMIP: Deactivate (6.1.14 in 3.0); State (4.50 in 2.0, 4.57 in 2.1, 4.67 in 3.0).
     * It sends, in KMIP 3.0:
     *   <Operation type="Enumeration" value="Deactivate"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
     *   </RequestPayload> */
    check(s, AREA_OPERATION, "Deactivate", "an Active key",
          "Create; Activate; Deactivate with no Deactivation Reason; Get Attributes (State)",
          deactivate_active, NULL);
    /* [attributes/deactivation-reason]
     * The key keeps the reason that the Deactivate gave.
     * KMIP: Deactivation Reason (4.21 in 3.0); Deactivate (6.1.14 in 3.0).
     * It sends, in KMIP 3.0:
     *   <Operation type="Enumeration" value="Deactivate"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
     *     <DeactivationReason>
     *       <DeactivationReasonCode type="Enumeration" value="UsageLimit"/>
     *       <DeactivationMessage type="TextString" value="kmipkit interoperability test"/>
     *     </DeactivationReason>
     *   </RequestPayload> */
    check(s, AREA_ATTRIBUTE, "Deactivation Reason",
          "set by the server: the one Deactivate gave",
          "Create; Activate; Deactivate (Deactivation Reason: Usage Limit); Get Attributes "
          "(Deactivation Reason)",
          deactivation_reason, NULL);
    /* [operations/obliterate/a-pre-active-key]
     * After it nothing is left of the key: Get Attributes does not find it, as it finds the record
     * of one that was destroyed.
     * KMIP: Obliterate (6.1.41 in 3.0).
     * It sends, in KMIP 3.0:
     *   <Operation type="Enumeration" value="Obliterate"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
     *   </RequestPayload> */
    check(s, AREA_OPERATION, "Obliterate", "a Pre-Active key",
          "Create; Obliterate; Get Attributes (State), which must not find the object",
          obliterate_pre_active, NULL);
}

/* ---- KMIP 3.0: credentials ----------------------------------------------------------- */

/* One kind of credential KMIP 3.0 defines an object for. */
struct credential_kind {
    const char *row;
    const char *variant;
    uint32_t credential_type;
    uint32_t object_type;
    const kmip_item *(*make)(session *s);
};

static const kmip_item *make_password(session *s)
{
    return password_credential(s, "kmipkit-interop-password");
}

static const kmip_item *make_device(session *s)
{
    kmip_item *credential = keep_item(s, kmip_item_structure(KMIP_TAG_DEVICE_CREDENTIAL));
    kmip_item_add(credential,
                  kmip_item_text(KMIP_TAG_DEVICE_SERIAL_NUMBER, "kmipkit-interop-serial"));
    kmip_item_add(credential,
                  kmip_item_text(KMIP_TAG_DEVICE_IDENTIFIER, "kmipkit-interop-device"));
    kmip_item_add(credential,
                  kmip_item_text(KMIP_TAG_NETWORK_IDENTIFIER, "kmipkit-interop-network"));
    kmip_item_add(credential,
                  kmip_item_text(KMIP_TAG_MACHINE_IDENTIFIER, "kmipkit-interop-machine"));
    kmip_item_add(credential,
                  kmip_item_text(KMIP_TAG_MEDIA_IDENTIFIER, "kmipkit-interop-media"));
    return credential;
}

static const kmip_item *make_one_time_password(session *s)
{
    kmip_bytes seed = kit_bytes(s, 40, 20);
    kmip_item *credential = keep_item(s, kmip_item_structure(KMIP_TAG_OTP_CREDENTIAL));
    kmip_item_add(credential,
                  kmip_item_enumeration(KMIP_TAG_OTP_ALGORITHM, KMIP_OTP_ALGORITHM_TOTP));
    kmip_item_add(credential, kmip_item_enumeration(KMIP_TAG_OTP_DIGEST,
                                                    KMIP_CRYPTOGRAPHIC_ALGORITHM_HMAC_SHA1));
    kmip_item_add(credential, kmip_item_text(KMIP_TAG_OTP_SERIAL, "kmipkit-interop-otp"));
    kmip_item_add(credential, kmip_item_bytes(KMIP_TAG_OTP_SEED, seed.data, seed.len));
    kmip_item_add(credential, kmip_item_interval(KMIP_TAG_OTP_INTERVAL, 30));
    kmip_item_add(credential, kmip_item_integer(KMIP_TAG_OTP_DIGITS, 6));
    return credential;
}

static const kmip_item *make_hashed_password(session *s)
{
    kmip_bytes username_first = kit_bytes(s, 41, 32), password_first = kit_bytes(s, 42, 32);
    kmip_item *credential =
        keep_item(s, kmip_item_structure(KMIP_TAG_HASHED_PASSWORD_CREDENTIAL));
    kmip_item_add(credential, kmip_item_enumeration(KMIP_TAG_HASHING_ALGORITHM,
                                                    KMIP_HASHING_ALGORITHM_SHA_256));
    kmip_item_add(credential, kmip_item_bytes(KMIP_TAG_HASHED_USERNAME_PASSWORD,
                                              username_first.data, username_first.len));
    kmip_item_add(credential, kmip_item_bytes(KMIP_TAG_HASHED_PASSWORD_USERNAME,
                                              password_first.data, password_first.len));
    return credential;
}

/* `argument`: the struct credential_kind. */
static bool credential_of_kind(session *s, const void *argument)
{
    const struct credential_kind *kind = argument;
    const char *id = NULL;
    return since(s, KMIP_VERSION_3_0, "Create Credential") &&
           create_credential(s, kind->credential_type, kind->make(s), &id) &&
           expect_type(s, id, kind->object_type);
}

static bool credential_certificate(session *s, const void *argument)
{
    (void)argument;
    kmip_bytes der;
    const char *id = NULL;
    return since(s, KMIP_VERSION_3_0, "Create Credential") &&
           local_ok(s, local_certificate(s, local_rsa(), "kmipkit-interop-user", &der)) &&
           create_credential(s, KMIP_CREDENTIAL_TYPE_CERTIFICATE, certificate_object(s, der),
                             &id) &&
           expect_type(s, id, KMIP_OBJECT_TYPE_CERTIFICATE);
}

static void credentials(session *s)
{
    static const struct credential_kind kinds[] = {
        {"Password Credential", "a password", KMIP_CREDENTIAL_TYPE_PASSWORD,
         KMIP_OBJECT_TYPE_PASSWORD_CREDENTIAL, make_password},
        {"Device Credential", "a device", KMIP_CREDENTIAL_TYPE_DEVICE,
         KMIP_OBJECT_TYPE_DEVICE_CREDENTIAL, make_device},
        {"One Time Password Credential", "a one time password (TOTP)",
         KMIP_CREDENTIAL_TYPE_ONE_TIME_PASSWORD, KMIP_OBJECT_TYPE_ONE_TIME_PASSWORD_CREDENTIAL,
         make_one_time_password},
        {"Hashed Password Credential", "a hashed password", KMIP_CREDENTIAL_TYPE_HASHED_PASSWORD,
         KMIP_OBJECT_TYPE_HASHED_PASSWORD_CREDENTIAL, make_hashed_password},
    };
    for (size_t i = 0; i < COUNT(kinds); i++) {
        char *sent =
            format_text("Create Credential (%s); Get Attributes (Object Type)", kinds[i].row);
        /* [operations/create-credential/a-value]
         * The server makes the credential, which is an object of that type.
         * It makes 8 checks: Create Credential: a password | Password Credential: a password |
         * Create Credential: a device | Device Credential: a device | and more.
         * KMIP: Create Credential (6.1.9 in 3.0).
         * It sends, in KMIP 3.0, for Create Credential: a password (in the others change
         * CredentialType, DeviceCredential, DeviceIdentifier, DeviceSerialNumber,
         * HashedPasswordCredential and more):
         *   <Operation type="Enumeration" value="CreateCredential"/>
         *   <RequestPayload>
         *     <CredentialType type="Enumeration" value="Password"/>
         *     <Attributes/>
         *     <PasswordCredential>
         *       <Password type="TextString" value="kmipkit-interop-password"/>
         *     </PasswordCredential>
         *   </RequestPayload> */
        check(s, AREA_OPERATION, "Create Credential", kinds[i].variant, sent, credential_of_kind,
              &kinds[i]);
        free(sent);
        also(s, AREA_OBJECT_TYPE, kinds[i].row);
    }
    /* [operations/create-credential/a-certificate]
     * The server makes a credential of a certificate, which is an object.
     * KMIP: Create Credential (6.1.9 in 3.0).
     * It sends, in KMIP 3.0:
     *   <Operation type="Enumeration" value="CreateCredential"/>
     *   <RequestPayload>
     *     <CredentialType type="Enumeration" value="Certificate"/>
     *     <Attributes/>
     *     <Certificate>
     *       <CertificateType type="Enumeration" value="X_509"/>
     *       <CertificateValue type="ByteString" value="(bytes)"/>
     *     </Certificate>
     *   </RequestPayload> */
    check(s, AREA_OPERATION, "Create Credential", "a certificate",
          "Create Credential (Certificate: X.509); Get Attributes (Object Type)",
          credential_certificate, NULL);
}

/* ---- KMIP 3.0: users and groups ------------------------------------------------------- */

static bool user_with_password(session *s, const void *argument)
{
    (void)argument;
    const char *credential = NULL, *user = NULL;
    return since(s, KMIP_VERSION_3_0, "Create User") && create_password(s, &credential) &&
           create_user(s, credential, &user) && expect_type(s, user, KMIP_OBJECT_TYPE_USER);
}

static bool credential_link(session *s, const void *argument)
{
    (void)argument;
    const char *credential = NULL, *user = NULL;
    const kmip_item *found = NULL;
    return since(s, KMIP_VERSION_3_0, "Credential Link") && create_password(s, &credential) &&
           create_user(s, credential, &user) &&
           kit_attribute(s, user, KMIP_TAG_CREDENTIAL_LINK, &found) &&
           ensure(s, same_text(item_text(s, found), credential),
                  "Get Attributes does not return the link to the credential");
}

static bool group_with_name(session *s, const void *argument)
{
    (void)argument;
    const char *group = NULL;
    return since(s, KMIP_VERSION_3_0, "Create Group") && create_group(s, &group) &&
           expect_type(s, group, KMIP_OBJECT_TYPE_GROUP);
}

static bool group_link(session *s, const void *argument)
{
    (void)argument;
    const char *group = NULL, *key = NULL;
    const kmip_item *found = NULL;
    return since(s, KMIP_VERSION_3_0, "Group Link") && create_group(s, &group) &&
           create_aes(s, 256, NULL, kmip_item_reference(KMIP_TAG_GROUP_LINK, group), &key) &&
           kit_attribute(s, key, KMIP_TAG_GROUP_LINK, &found) &&
           ensure(s, same_text(item_text(s, found), group),
                  "Get Attributes does not return the link to the group");
}

static void users_and_groups(session *s)
{
    /* [operations/create-user/with-a-password]
     * The server makes a user with that credential, which is an object of the type User.
     * It makes 2 checks: Create User | User.
     * KMIP: Create User (6.1.13 in 3.0).
     * It sends, in KMIP 3.0, for Create User:
     *   <Operation type="Enumeration" value="CreateUser"/>
     *   <RequestPayload>
     *     <Attributes>
     *       <Name type="TextString" value="$NAME_0"/>
     *       <CredentialLink type="Reference" value="$UNIQUE_IDENTIFIER_0"/>
     *     </Attributes>
     *   </RequestPayload> */
    check(s, AREA_OPERATION, "Create User", "with a password",
          "Create Credential (Password Credential); Create User (Name, Credential Link); Get "
          "Attributes (Object Type)",
          user_with_password, NULL);
    also(s, AREA_OBJECT_TYPE, "User");
    /* [attributes/credential-link]
     * A user has the link to the credential it was made with.
     * KMIP: Create User (6.1.13 in 3.0); Credential Link (4.35.4 in 3.0).
     * It sends, in KMIP 3.0:
     *   <Operation type="Enumeration" value="CreateUser"/>
     *   <RequestPayload>
     *     <Attributes>
     *       <Name type="TextString" value="$NAME_0"/>
     *       <CredentialLink type="Reference" value="$UNIQUE_IDENTIFIER_0"/>
     *     </Attributes>
     *   </RequestPayload> */
    check(s, AREA_ATTRIBUTE, "Credential Link", "set by the client when a user is created",
          "Create Credential (Password Credential); Create User (Name, Credential Link); Get "
          "Attributes (Credential Link)",
          credential_link, NULL);
    /* [operations/create-group/with-a-name]
     * The server makes a group, which is an object of the type Group.
     * It makes 2 checks: Create Group | Group.
     * KMIP: Create Group (6.1.10 in 3.0).
     * It sends, in KMIP 3.0, for Create Group:
     *   <Operation type="Enumeration" value="CreateGroup"/>
     *   <RequestPayload>
     *     <Attributes>
     *       <Name type="TextString" value="$NAME_0"/>
     *     </Attributes>
     *   </RequestPayload> */
    check(s, AREA_OPERATION, "Create Group", "with a Name",
          "Create Group (Name); Get Attributes (Object Type)", group_with_name, NULL);
    also(s, AREA_OBJECT_TYPE, "Group");
    /* [attributes/group-link]
     * A key has the link to the group it was made in.
     * KMIP: Group Link (4.35.7 in 3.0); Create Group (6.1.10 in 3.0).
     * It sends, in KMIP 3.0:
     *   <Operation type="Enumeration" value="Create"/>
     *   <RequestPayload>
     *     <ObjectType type="Enumeration" value="SymmetricKey"/>
     *     <Attributes>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <CryptographicLength type="Integer" value="256"/>
     *       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
     *       <GroupLink type="Reference" value="$UNIQUE_IDENTIFIER_0"/>
     *     </Attributes>
     *   </RequestPayload> */
    check(s, AREA_ATTRIBUTE, "Group Link", "set by the client when a key is created",
          "Create Group (Name); Create (AES-256, Group Link); Get Attributes (Group Link)",
          group_link, NULL);
}

/* ---- KMIP 3.0: attributes --------------------------------------------------------------- */

/* Fails unless the counter `tag` of `id` is `expected`. */
static bool expect_count(session *s, const char *id, uint32_t tag, int64_t expected)
{
    const kmip_item *found = NULL;
    if (!kit_attribute(s, id, tag, &found)) {
        return false;
    }
    int64_t count = 0;
    if (!kmip_item_get_long_integer(found, &count)) {
        return fail_wrong(
            s, "Get Attributes does not return the attribute, which a key always has");
    }
    return ensure(s, count == expected, "the count is %lld, expected %lld", (long long)count,
                  (long long)expected);
}

static bool object_class(session *s, const void *argument)
{
    (void)argument;
    const char *id = NULL;
    bool matches = false;
    return since(s, KMIP_VERSION_3_0, "Object Class") &&
           kit_create_aes(s, 256, CIPHER_USAGE, &id) &&
           attribute_is(s, id, KMIP_TAG_OBJECT_CLASS, KMIP_OBJECT_CLASS_USER, &matches) &&
           ensure(s, matches, "the Object Class is not User");
}

static bool encrypt_counter(session *s, const void *argument)
{
    (void)argument;
    const char *id = NULL;
    if (!since(s, KMIP_VERSION_3_0, "Encrypt Counter") ||
        !kit_active_aes(s, 256, CIPHER_USAGE, &id) ||
        !expect_count(s, id, KMIP_TAG_ENCRYPT_COUNTER, 0)) {
        return false;
    }
    for (uint8_t nonce = 46; nonce <= 47; nonce++) {
        kmip_encrypt_request request = KMIP_ENCRYPT_REQUEST_INIT;
        request.unique_identifier.text = id;
        request.cryptographic_parameters = gcm(s);
        request.data = data_of(kit_bytes(s, 43, 16));
        request.iv_counter_nonce = kit_bytes(s, nonce, 12);
        kmip_encrypt_response encrypted = KMIP_ENCRYPT_RESPONSE_INIT;
        if (!GO(s, "Encrypt", kmip_encrypt, &request, &encrypted) ||
            !expect_count(s, id, KMIP_TAG_ENCRYPT_COUNTER, nonce - 45)) {
            return false;
        }
    }
    return true;
}

static bool decrypt_counter(session *s, const void *argument)
{
    (void)argument;
    const char *id = NULL;
    return since(s, KMIP_VERSION_3_0, "Decrypt Counter") &&
           kit_create_aes(s, 256, CIPHER_USAGE, &id) &&
           expect_count(s, id, KMIP_TAG_DECRYPT_COUNTER, 0);
}

/* The parameters of RSA with PKCS#1 v1.5 and SHA-256. */
static kmip_item *pkcs1(session *s)
{
    return kit_padded(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA, KMIP_PADDING_METHOD_PKCS1_V1_5,
                      KMIP_HASHING_ALGORITHM_SHA_256);
}

/* Create Key Pair and Activate: an RSA key pair that signs and verifies. */
static bool rsa_pair(session *s, const char **private_id, const char **public_id)
{
    return kit_key_pair(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA, 2048, 0, SIGN, VERIFY, private_id,
                        public_id);
}

/* Sign. `signature` may have no bytes, if the server gave none. */
static bool sign(session *s, const char *private_id, const kmip_item *parameters, kmip_bytes data,
                 kmip_bytes *signature)
{
    kmip_sign_request request = KMIP_SIGN_REQUEST_INIT;
    request.unique_identifier.text = private_id;
    request.cryptographic_parameters = parameters;
    request.data = data_of(data);
    kmip_sign_response answer = KMIP_SIGN_RESPONSE_INIT;
    if (!GO(s, "Sign", kmip_sign, &request, &answer)) {
        return false;
    }
    *signature = answer.signature_data;
    return true;
}

/* Signature Verify: the Validity Indicator the server gave. */
static bool verify(session *s, const char *step, const char *public_id,
                   const kmip_item *parameters, kmip_bytes data, kmip_bytes signature,
                   uint32_t *indicator)
{
    kmip_signature_verify_request request = KMIP_SIGNATURE_VERIFY_REQUEST_INIT;
    request.unique_identifier.text = public_id;
    request.cryptographic_parameters = parameters;
    request.data = data_of(data);
    request.signature_data = signature;
    kmip_signature_verify_response answer = KMIP_SIGNATURE_VERIFY_RESPONSE_INIT;
    if (!GO(s, step, kmip_signature_verify, &request, &answer)) {
        return false;
    }
    *indicator = answer.validity_indicator;
    return true;
}

static bool sign_counter(session *s, const void *argument)
{
    (void)argument;
    const char *private_id = NULL, *public_id = NULL;
    kmip_bytes signature = {NULL, 0};
    return since(s, KMIP_VERSION_3_0, "Sign Counter") && rsa_pair(s, &private_id, &public_id) &&
           expect_count(s, private_id, KMIP_TAG_SIGN_COUNTER, 0) &&
           sign(s, private_id, pkcs1(s), kit_bytes(s, 44, 32), &signature) &&
           expect_count(s, private_id, KMIP_TAG_SIGN_COUNTER, 1);
}

static bool signature_verify_counter(session *s, const void *argument)
{
    (void)argument;
    const char *private_id = NULL, *public_id = NULL;
    kmip_bytes data = kit_bytes(s, 44, 32), signature = {NULL, 0};
    uint32_t indicator = 0;
    return since(s, KMIP_VERSION_3_0, "Signature Verify Counter") &&
           rsa_pair(s, &private_id, &public_id) &&
           sign(s, private_id, pkcs1(s), data, &signature) &&
           ensure(s, signature.data != NULL, "no Signature Data") &&
           expect_count(s, public_id, KMIP_TAG_SIGNATURE_VERIFY_COUNTER, 0) &&
           verify(s, "Signature Verify", public_id, pkcs1(s), data, signature, &indicator) &&
           ensure(s, indicator == KMIP_VALIDITY_INDICATOR_VALID, "the signature is %s",
                  maybe_enum(s, KMIP_TAG_VALIDITY_INDICATOR, indicator)) &&
           expect_count(s, public_id, KMIP_TAG_SIGNATURE_VERIFY_COUNTER, 1);
}

static bool certify_counter(session *s, const void *argument)
{
    (void)argument;
    const char *private_id = NULL, *public_id = NULL;
    /* KMIP 3.0, 4.13.1: of a Public Key or a Certificate Request. */
    return since(s, KMIP_VERSION_3_0, "Certify Counter") &&
           kit_create_key_pair(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA, 2048, 0, SIGN, VERIFY,
                               &private_id, &public_id) &&
           expect_count(s, public_id, KMIP_TAG_CERTIFY_COUNTER, 0);
}

static bool nist_security_category(session *s, const void *argument)
{
    (void)argument;
    if (!since(s, KMIP_VERSION_3_0, "NIST Security Category")) {
        return false;
    }
    /* The client says it: KMIP 3.0, 4.39 lets a server that was not told have
     * none. */
    kmip_create_key_pair_request request = KMIP_CREATE_KEY_PAIR_REQUEST_INIT;
    kmip_attributes *common = keep_attributes(s), *private = keep_attributes(s);
    kmip_attributes *public = keep_attributes(s);
    kmip_attributes_add_enumeration(common, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                    KMIP_CRYPTOGRAPHIC_ALGORITHM_ML_DSA_65);
    kmip_attributes_add_name(private, new_name(s), 0);
    kmip_attributes_add_mask(private, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK, SIGN);
    kmip_attributes_add_integer(private, KMIP_TAG_NIST_SECURITY_CATEGORY, 3);
    kmip_attributes_add_name(public, new_name(s), 0);
    kmip_attributes_add_mask(public, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK, VERIFY);
    request.common_attributes = common;
    request.private_key_attributes = private;
    request.public_key_attributes = public;
    kmip_create_key_pair_response pair = KMIP_CREATE_KEY_PAIR_RESPONSE_INIT;
    if (!GO(s, "Create Key Pair", kmip_create_key_pair, &request, &pair)) {
        return false;
    }
    track(s, pair.public_key_unique_identifier.text);
    track(s, pair.private_key_unique_identifier.text);
    const kmip_item *found = NULL;
    int32_t category = 0;
    return kit_attribute(s, pair.private_key_unique_identifier.text,
                         KMIP_TAG_NIST_SECURITY_CATEGORY, &found) &&
           ensure(s, kmip_item_get_integer(found, &category) && category == 3,
                  "Get Attributes returns %s, not the category 3",
                  found == NULL ? "None" : keep_format(s, "Some(%s)", item_line(s, found)));
}

static void attributes(session *s)
{
    /* [attributes/object-class]
     * A key made without an Object Class is of the class User.
     * KMIP: Object Class (4.40 in 3.0).
     * It sends, in KMIP 3.0:
     *   <Operation type="Enumeration" value="GetAttributes"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
     *     <AttributeReference type="Enumeration" value="ObjectClass"/>
     *   </RequestPayload> */
    check(s, AREA_ATTRIBUTE, "Object Class", "User, for a key created without it",
          "Create (AES-256); Get Attributes (Object Class)", object_class, NULL);
    /* [attributes/encrypt-counter]
     * The count is 0 for a new key, and goes up by one with each Encrypt.
     * KMIP: Encrypt Counter (4.13.3 in 3.0).
     * It sends, in KMIP 3.0:
     *   <Operation type="Enumeration" value="GetAttributes"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
     *     <AttributeReference type="Enumeration" value="EncryptCounter"/>
     *   </RequestPayload> */
    check(s, AREA_ATTRIBUTE, "Encrypt Counter", "goes up with each Encrypt",
          "Create (AES-256); Activate; Encrypt (AES, GCM, IV/Counter/Nonce: 12 bytes) twice; Get "
          "Attributes (Encrypt Counter) before and after each: 0, 1, 2",
          encrypt_counter, NULL);
    /* [attributes/decrypt-counter]
     * The count is 0 for a key that decrypted nothing.
     * KMIP: Decrypt Counter (4.13.2 in 3.0).
     * It sends, in KMIP 3.0:
     *   <Operation type="Enumeration" value="GetAttributes"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
     *     <AttributeReference type="Enumeration" value="DecryptCounter"/>
     *   </RequestPayload> */
    check(s, AREA_ATTRIBUTE, "Decrypt Counter", "0 for a key never used",
          "Create (AES-256); Get Attributes (Decrypt Counter)", decrypt_counter, NULL);
    /* [attributes/sign-counter]
     * The count is 0 for a new key, and 1 after a Sign.
     * KMIP: Sign Counter (4.13.4 in 3.0).
     * It sends, in KMIP 3.0:
     *   <Operation type="Enumeration" value="GetAttributes"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
     *     <AttributeReference type="Enumeration" value="SignCounter"/>
     *   </RequestPayload> */
    check(s, AREA_ATTRIBUTE, "Sign Counter", "goes up with each Sign",
          "Create Key Pair (RSA-2048); Activate; Sign once; Get Attributes (Sign Counter) "
          "before and after: 0, 1",
          sign_counter, NULL);
    /* [attributes/signature-verify-counter]
     * The count is 0 for a new key, and 1 after a Signature Verify.
     * KMIP: Signature Verify Counter (4.13.5 in 3.0).
     * It sends, in KMIP 3.0:
     *   <Operation type="Enumeration" value="GetAttributes"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
     *     <AttributeReference type="Enumeration" value="SignatureVerifyCounter"/>
     *   </RequestPayload> */
    check(s, AREA_ATTRIBUTE, "Signature Verify Counter", "goes up with each Signature Verify",
          "Create Key Pair (RSA-2048); Activate; Sign; Signature Verify once (Valid); Get "
          "Attributes (Signature Verify Counter) before and after: 0, 1",
          signature_verify_counter, NULL);
    /* [attributes/certify-counter]
     * The count is 0 for a key that certified nothing.
     * KMIP: Certify Counter (4.13.1 in 3.0).
     * It sends, in KMIP 3.0:
     *   <Operation type="Enumeration" value="GetAttributes"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
     *     <AttributeReference type="Enumeration" value="CertifyCounter"/>
     *   </RequestPayload> */
    check(s, AREA_ATTRIBUTE, "Certify Counter", "0 for a key never used",
          "Create Key Pair (RSA-2048); Get Attributes (Certify Counter) of the public key",
          certify_counter, NULL);
    /* [attributes/nist-security-category]
     * An ML-DSA-65 key says that it is of category 3, as it was made.
     * KMIP: NIST Security Category (4.39 in 3.0).
     * It sends, in KMIP 3.0:
     *   <Operation type="Enumeration" value="CreateKeyPair"/>
     *   <RequestPayload>
     *     <CommonAttributes>
     *       <CryptographicAlgorithm type="Enumeration" value="ML_DSA_65"/>
     *     </CommonAttributes>
     *     <PrivateKeyAttributes>
     *       <Name type="TextString" value="$NAME_0"/>
     *       <CryptographicUsageMask type="Integer" value="Sign"/>
     *       <NISTSecurityCategory type="Integer" value="3"/>
     *     </PrivateKeyAttributes>
     *     <PublicKeyAttributes>
     *       <Name type="TextString" value="$NAME_1"/>
     *       <CryptographicUsageMask type="Integer" value="Verify"/>
     *     </PublicKeyAttributes>
     *   </RequestPayload> */
    check(s, AREA_ATTRIBUTE, "NIST Security Category", "3, for ML-DSA-65",
          "Create Key Pair (ML-DSA-65, NIST Security Category 3 for the private key); Get "
          "Attributes (NIST Security Category) of the private key",
          nist_security_category, NULL);
}

/* ---- KMIP 3.0: key encapsulation and post-quantum keys ------------------------------------ */

/* A key pair and the mechanism that encapsulates with it. */
struct mechanism {
    const char *variant;
    uint32_t algorithm;
    int32_t bits;
    uint32_t kem;
    /* The bytes sent to the peer: FIPS 203, table 3, and the RSA modulus
     * (SP 800-56B, 7.2.1.2). */
    size_t length;
};

/* Create Key Pair and Activate, for key encapsulation. */
static bool kem_pair(session *s, uint32_t algorithm, int32_t bits, const char **private_id,
                     const char **public_id)
{
    return kit_key_pair(s, algorithm, bits, 0, KEM_PRIVATE_USAGE, KEM_PUBLIC_USAGE, private_id,
                        public_id);
}

static kmip_item *kem_parameters(session *s, uint32_t kem)
{
    crypto_parameters parameters = {0};
    parameters.kem_algorithm = kem;
    return kit_parameters(s, &parameters);
}

/* Encapsulate: the new secret and what is sent to the peer. */
static bool encapsulate(session *s, const char *public_id, uint32_t kem, const char **secret,
                        kmip_bytes *data)
{
    kmip_encapsulate_request request = KMIP_ENCAPSULATE_REQUEST_INIT;
    request.unique_identifier.text = public_id;
    request.cryptographic_parameters = kem_parameters(s, kem);
    kmip_encapsulate_response answer = KMIP_ENCAPSULATE_RESPONSE_INIT;
    if (!GO(s, "Encapsulate", kmip_encapsulate, &request, &answer)) {
        return false;
    }
    *secret = answer.unique_identifier.text;
    *data = answer.data;
    track(s, *secret);
    return true;
}

/* The secret an encapsulation made: 32 bytes for ML-KEM (FIPS 203); what
 * RSASVE gives, KMIP does not say how long. */
static bool shared_secret(session *s, const char *id, uint32_t kem, kmip_bytes *secret)
{
    return kit_get_bytes_of(s, id, KMIP_OBJECT_TYPE_SECRET_DATA, secret) &&
           ensure(s, kem == KMIP_KEM_ALGORITHM_MLKEM ? secret->len == 32 : secret->len > 0,
                  "a secret of %zu bytes", secret->len);
}

/* `argument`: the struct mechanism. */
static bool encapsulate_new_secret(session *s, const void *argument)
{
    const struct mechanism *how = argument;
    const char *private_id = NULL, *public_id = NULL, *secret = NULL;
    kmip_bytes data = {NULL, 0}, key = {NULL, 0};
    if (!since(s, KMIP_VERSION_3_0, "Encapsulate") ||
        !kem_pair(s, how->algorithm, how->bits, &private_id, &public_id) ||
        !encapsulate(s, public_id, how->kem, &secret, &data)) {
        return false;
    }
    note(s, "%zu bytes encapsulated", data.len);
    return ensure(s, data.len == how->length, "%zu bytes of Data, expected %zu", data.len,
                  how->length) &&
           shared_secret(s, secret, how->kem, &key);
}

/* Encapsulate and Decapsulate with the keys of a pair: the same secret. */
static bool decapsulates(session *s, const char *private_id, const char *public_id, uint32_t kem)
{
    const char *sent = NULL;
    kmip_bytes data = {NULL, 0};
    if (!encapsulate(s, public_id, kem, &sent, &data)) {
        return false;
    }
    kmip_decapsulate_request request = KMIP_DECAPSULATE_REQUEST_INIT;
    request.unique_identifier.text = private_id;
    request.cryptographic_parameters = kem_parameters(s, kem);
    request.data = data;
    kmip_decapsulate_response received = KMIP_DECAPSULATE_RESPONSE_INIT;
    if (!GO(s, "Decapsulate", kmip_decapsulate, &request, &received)) {
        return false;
    }
    track(s, received.unique_identifier.text);
    kmip_bytes sent_key = {NULL, 0}, received_key = {NULL, 0};
    return ensure(s, !same_text(sent, received.unique_identifier.text),
                  "Decapsulate answers with the object Encapsulate made") &&
           shared_secret(s, sent, kem, &sent_key) &&
           shared_secret(s, received.unique_identifier.text, kem, &received_key) &&
           ensure(s, bytes_equal(sent_key, received_key),
                  "Decapsulate recovers another secret than Encapsulate made");
}

/* `argument`: the struct mechanism. */
static bool decapsulate_same_secret(session *s, const void *argument)
{
    const struct mechanism *how = argument;
    const char *private_id = NULL, *public_id = NULL;
    return since(s, KMIP_VERSION_3_0, "Decapsulate") &&
           kem_pair(s, how->algorithm, how->bits, &private_id, &public_id) &&
           decapsulates(s, private_id, public_id, how->kem);
}

/* ---- The keys of a post-quantum pair in the formats of KMIP 3.0 ---- */

/* A pair that everybody has, for Register (verifications/fixtures/post-quantum/README.md),
 * and what a format is tried with. */
typedef struct post_quantum {
    const char *family;
    const char *name;
    const char *file;
    uint32_t algorithm;
    size_t seed_length; /* FIPS 203 and 204 */
    const char *use;
} post_quantum;

static const post_quantum ML_KEM = {
    "ML-KEM", "ML-KEM-768", "ml-kem-768", KMIP_CRYPTOGRAPHIC_ALGORITHM_ML_KEM_768, 64,
    "Encapsulate with its public key and Decapsulate with it"};
static const post_quantum ML_DSA = {
    "ML-DSA", "ML-DSA-65", "ml-dsa-65", KMIP_CRYPTOGRAPHIC_ALGORITHM_ML_DSA_65, 32,
    "Sign with it and Signature Verify with its public key"};

typedef struct post_quantum_format {
    const post_quantum *of;
    bool private;
    uint32_t format;
    const char *title;
} post_quantum_format;

/* What the files of a pair hold; kept by the session. */
typedef struct known_pair {
    kmip_bytes private; /* PKCS#8, with the seed and the key */
    kmip_bytes public;  /* SubjectPublicKeyInfo */
    kmip_bytes seed;
    kmip_bytes key;
    kmip_bytes raw_public;
} known_pair;

static kmip_bytes known_file(session *s, const char *name, const char *half)
{
    size_t length = 0;
    uint8_t *data =
        read_file(keep_format(s, "%s%s.%s.der", VERIFY_POST_QUANTUM, name, half), &length);
    kmip_bytes kept = keep_bytes(s, data, length);
    free(data);
    return kept;
}

static known_pair known_of(session *s, const post_quantum *of)
{
    known_pair known;
    known.private = known_file(s, of->file, "key");
    known.public = known_file(s, of->file, "pub");
    /* The README says where the seed and the key are; a SubjectPublicKeyInfo of
     * these has 22 bytes before the key. */
    const size_t key = 30 + of->seed_length + 4;
    known.seed = bytes_of(known.private.data + 30, of->seed_length);
    known.key = bytes_of(known.private.data + key, known.private.len - key);
    known.raw_public = bytes_of(known.public.data + 22, known.public.len - 22);
    return known;
}

/* Registers one key of a known pair, for what it is for. */
static bool register_known(session *s, const post_quantum *of, uint32_t format, bool private,
                           const char **id)
{
    const known_pair known = known_of(s, of);
    const uint32_t usage = of == &ML_KEM ? (private ? KEM_PRIVATE_USAGE : KEM_PUBLIC_USAGE)
                                         : (private ? SIGN : VERIFY);
    /* The sizes of FIPS 203 and 204, in bits. */
    const int32_t bits = (int32_t)(8 * (private ? known.key.len : known.raw_public.len));
    kmip_item *block;
    if (format == KMIP_KEY_FORMAT_TYPE_SEED_PRIVATE_KEY) {
        /* KMIP 3.0, 3.4: with both, more servers take it. */
        kmip_item *material = kmip_item_structure(KMIP_TAG_KEY_MATERIAL);
        kmip_item_add(material, kmip_item_bytes(KMIP_TAG_SEED, known.seed.data, known.seed.len));
        kmip_item_add(material, kmip_item_bytes(KMIP_TAG_KEY, known.key.data, known.key.len));
        block = make_transparent_block(format, material, of->algorithm, bits);
    } else {
        block = make_key_block(format,
                               private                               ? known.private
                               : format == KMIP_KEY_FORMAT_TYPE_RAW ? known.raw_public
                                                                    : known.public,
                               of->algorithm, bits);
    }
    const kmip_item *object =
        keep_item(s, make_key(private ? KMIP_TAG_PRIVATE_KEY : KMIP_TAG_PUBLIC_KEY, block));
    return kit_register(s, object, kit_key_attributes(s, of->algorithm, bits, usage), id);
}

static bool has_bytes(kmip_bytes all, kmip_bytes part)
{
    for (size_t at = 0; at + part.len <= all.len; at++) {
        if (memcmp(all.data + at, part.data, part.len) == 0) {
            return true;
        }
    }
    return false;
}

/* Whether what came back is this key: a server may write it in another of the
 * ways its format has, with the seed, the key or both. */
static bool is_known(session *s, const post_quantum *of, const kmip_item *block, bool private)
{
    const known_pair known = known_of(s, of);
    const kmip_item *material = kit_key_material(block);
    if (kmip_item_type(material) == KMIP_ITEM_TYPE_STRUCTURE) {
        const kmip_item *seed = kmip_item_child(material, KMIP_TAG_SEED);
        const kmip_item *key = kmip_item_child(material, KMIP_TAG_KEY);
        return (seed == NULL || bytes_equal(kmip_item_get_bytes(seed), known.seed)) &&
               (key == NULL || bytes_equal(kmip_item_get_bytes(key), known.key));
    }
    if (kmip_item_type(material) != KMIP_ITEM_TYPE_BYTE_STRING) {
        return false;
    }
    const kmip_bytes der = kmip_item_get_bytes(material);
    return private ? has_bytes(der, known.seed) || has_bytes(der, known.key)
                   : bytes_equal(der, known.public);
}

/* Uses a registered private key of a known pair with its public key, which is
 * registered apart: only the right one fits. */
static bool use_known(session *s, const post_quantum *of, const char *private_id)
{
    const char *public_id = NULL;
    if (!register_known(s, of, KMIP_KEY_FORMAT_TYPE_X_509, false, &public_id)) {
        if (!was_refused(s)) {
            return false;
        }
        forgive(s);
        if (!register_known(s, of, KMIP_KEY_FORMAT_TYPE_RAW, false, &public_id)) {
            return false;
        }
    }
    return kit_activate(s, private_id) && kit_activate(s, public_id) &&
           (of == &ML_KEM ? decapsulates(s, private_id, public_id, KMIP_KEM_ALGORITHM_MLKEM)
                          : server_signature(s, private_id, public_id, NULL, false));
}

static bool expect_format(session *s, const kmip_item *block, uint32_t expected)
{
    const uint32_t format = child_enumeration(block, KMIP_TAG_KEY_FORMAT_TYPE);
    return ensure(s, format == expected, "the key came as %s",
                  enum_name(s, KMIP_TAG_KEY_FORMAT_TYPE, format));
}

/* Fails unless a key block has a key of this kind: the Seed or the Key of a
 * Seed Private Key, a PrivateKeyInfo of the algorithm, or its
 * SubjectPublicKeyInfo. */
static bool is_that_key(session *s, const kmip_item *block, const post_quantum_format *c)
{
    if (c->format == KMIP_KEY_FORMAT_TYPE_SEED_PRIVATE_KEY) {
        const kmip_item *material = kit_key_material(block);
        const kmip_item *seed = kmip_item_child(material, KMIP_TAG_SEED);
        const kmip_item *key = kmip_item_child(material, KMIP_TAG_KEY);
        return ensure(
            s,
            seed != NULL ? kmip_item_get_bytes(seed).len == c->of->seed_length
                         : key != NULL && kmip_item_get_bytes(key).len > 0,
            "the Seed Private Key has neither a Seed as long as the standard says nor a Key");
    }
    const spki *kind = c->of == &ML_KEM ? ML_KEM_768_SPKI : ML_DSA_65_SPKI;
    kmip_bytes der;
    if (!kit_block_bytes(s, block, &der)) {
        return false;
    }
    if (!c->private) {
        return ensure(s,
                      der.len == kind->start.len + kind->key_bytes &&
                          memcmp(der.data, kind->start.data, kind->start.len) == 0,
                      "it is not a SubjectPublicKeyInfo of the algorithm");
    }
    /* SEQUENCE, its length, the version, and the same AlgorithmIdentifier as in
     * the public key. */
    const kmip_bytes algorithm = bytes_of(kind->start.data + 4, 13);
    const kmip_bytes start = bytes_of(der.data, der.len < 28 ? der.len : 28);
    return ensure(s, der.len > 0 && der.data[0] == 0x30 && has_bytes(start, algorithm),
                  "it is not a PrivateKeyInfo of the algorithm");
}

static bool post_quantum_generated(session *s, const void *argument)
{
    const post_quantum_format *c = argument;
    const char *private_id = NULL, *public_id = NULL;
    const kmip_item *block = NULL;
    return since(s, KMIP_VERSION_3_0, c->of->name) &&
           (c->of == &ML_KEM ? kem_pair(s, c->of->algorithm, 0, &private_id, &public_id)
                             : kit_key_pair(s, c->of->algorithm, 0, 0, SIGN, VERIFY, &private_id,
                                            &public_id)) &&
           kit_get_block(s, c->private ? private_id : public_id, c->format, &block) &&
           expect_format(s, block, c->format) && is_that_key(s, block, c);
}

static bool post_quantum_registered(session *s, const void *argument)
{
    const post_quantum_format *c = argument;
    const char *id = NULL;
    if (!since(s, KMIP_VERSION_3_0, c->of->name) ||
        !register_known(s, c->of, c->format, c->private, &id)) {
        return false;
    }
    const kmip_item *block = NULL;
    if (!kit_get_block(s, id, c->format, &block)) {
        /* What a server may do, and says nothing of the format: that it read
         * the key is told by using it. */
        if (!c->private || !was_refused(s) || !same_text(refusal_reason(s), "Not Extractable")) {
            return false;
        }
        forgive(s);
        if (!use_known(s, c->of, id)) {
            return false;
        }
        note(s, "the key does not leave the server: proved by its use");
        return true;
    }
    return expect_format(s, block, c->format) &&
           ensure(s, is_known(s, c->of, block, c->private),
                  "Get returned another key than the one registered");
}

static void post_quantum_formats(session *s)
{
    static const post_quantum_format formats[] = {
        {&ML_KEM, true, KMIP_KEY_FORMAT_TYPE_SEED_PRIVATE_KEY, "Seed Private Key"},
        {&ML_KEM, true, KMIP_KEY_FORMAT_TYPE_PKCS_8, "PKCS#8"},
        {&ML_KEM, false, KMIP_KEY_FORMAT_TYPE_X_509, "X.509"},
        {&ML_DSA, true, KMIP_KEY_FORMAT_TYPE_SEED_PRIVATE_KEY, "Seed Private Key"},
        {&ML_DSA, true, KMIP_KEY_FORMAT_TYPE_PKCS_8, "PKCS#8"},
        {&ML_DSA, false, KMIP_KEY_FORMAT_TYPE_X_509, "X.509"},
    };
    for (size_t i = 0; i < COUNT(formats); i++) {
        const post_quantum_format *c = &formats[i];
        const char *half = c->private ? "private" : "public";
        char *row = format_text("%s %s Key: %s", c->of->family, c->private ? "Private" : "Public",
                                c->title);
        char *sent = format_text("Create Key Pair (%s); Get the %s key (Key Format Type: %s)",
                                 c->of->name, half, c->title);
        /* [key-formats/post-quantum/generated]
         * Get gives a key of a pair that the server made in that format, and its bytes are those of
         * a key of that algorithm.
         * It makes 6 checks: ML-KEM Private Key: Seed Private Key | ML-KEM Private Key: PKCS#8 |
         * ML-KEM Public Key: X.509 | ML-DSA Private Key: Seed Private Key | and more.
         * KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Format Type (4.26 in 2.0 and 2.1,
         * 4.29 in 3.0).
         * It sends, in KMIP 3.0, for ML-DSA Private Key: Seed Private Key (in the others change
         * KeyFormatType):
         *   <Operation type="Enumeration" value="Get"/>
         *   <RequestPayload>
         *     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
         *     <KeyFormatType type="Enumeration" value="SeedPrivateKey"/>
         *   </RequestPayload> */
        check(s, AREA_KEY_FORMAT, row, "generated by the server", sent, post_quantum_generated, c);
        free(sent);
        sent = format_text("Register (a %s key of %s, %s); Get (the same)%s%s", half, c->of->name,
                           c->title, c->private ? "; if it does not leave the server, " : "",
                           c->private ? c->of->use : "");
        /* [key-formats/post-quantum/registered]
         * The server takes a key made elsewhere in that format, and gives it back the same, or uses
         * it as that key if it does not let it out.
         * It makes 6 checks: ML-KEM Private Key: Seed Private Key | ML-KEM Private Key: PKCS#8 |
         * ML-KEM Public Key: X.509 | ML-DSA Private Key: Seed Private Key | and more.
         * KMIP: Register (6.1.39 in 2.0, 6.1.43 in 2.1, 6.1.50 in 3.0); Key Format Type (4.26 in
         * 2.0 and 2.1, 4.29 in 3.0).
         * It sends, in KMIP 3.0, for ML-KEM Private Key: Seed Private Key (in the others change
         * CryptographicAlgorithm, CryptographicLength, CryptographicUsageMask, Key, KeyFormatType
         * and more):
         *   <Operation type="Enumeration" value="Register"/>
         *   <RequestPayload>
         *     <ObjectType type="Enumeration" value="PrivateKey"/>
         *     <Attributes>
         *       <CryptographicAlgorithm type="Enumeration" value="ML_KEM_768"/>
         *       <CryptographicLength type="Integer" value="19200"/>
         *       <CryptographicUsageMask type="Integer" value="Decrypt UnwrapKey"/>
         *       <Name type="TextString" value="$NAME_0"/>
         *     </Attributes>
         *     <PrivateKey>
         *       <KeyBlock>
         *         <KeyFormatType type="Enumeration" value="SeedPrivateKey"/>
         *         <KeyValue>
         *           <KeyMaterial>
         *             <Seed type="ByteString" value="(64 bytes)"/>
         *             <Key type="ByteString" value="(2400 bytes)"/>
         *           </KeyMaterial>
         *         </KeyValue>
         *         <CryptographicAlgorithm type="Enumeration" value="ML_KEM_768"/>
         *         <CryptographicLength type="Integer" value="19200"/>
         *       </KeyBlock>
         *     </PrivateKey>
         *   </RequestPayload> */
        check(s, AREA_KEY_FORMAT, row, "registered", sent, post_quantum_registered, c);
        free(sent);
        free(row);
    }
}

/* The parameters of ML-DSA-65 with this Context String. */
static kmip_item *with_context(session *s, const char *context)
{
    crypto_parameters parameters = {0};
    parameters.cryptographic_algorithm = KMIP_CRYPTOGRAPHIC_ALGORITHM_ML_DSA_65;
    parameters.context_string = text_bytes(context);
    return kit_parameters(s, &parameters);
}

static bool sign_with_context(session *s, const void *argument)
{
    (void)argument;
    const char *private_id = NULL, *public_id = NULL;
    kmip_bytes data = kit_bytes(s, 45, 32), signature = {NULL, 0};
    uint32_t same = 0, other = 0;
    if (!since(s, KMIP_VERSION_3_0, "Context String") ||
        !kit_key_pair(s, KMIP_CRYPTOGRAPHIC_ALGORITHM_ML_DSA_65, 0, 0, SIGN, VERIFY, &private_id,
                      &public_id) ||
        !sign(s, private_id, with_context(s, "kmipkit"), data, &signature) ||
        !ensure(s, signature.data != NULL, "no Signature Data") ||
        !verify(s, "Signature Verify", public_id, with_context(s, "kmipkit"), data, signature,
                &same) ||
        !ensure(s, same == KMIP_VALIDITY_INDICATOR_VALID, "the signature is %s",
                maybe_enum(s, KMIP_TAG_VALIDITY_INDICATOR, same))) {
        return false;
    }
    const char *what = "Signature Verify (another Context String)";
    bool answered =
        verify(s, what, public_id, with_context(s, "another"), data, signature, &other);
    return expect_invalid(s, what, answered, other);
}

static void encapsulation(session *s)
{
    static const struct mechanism mechanisms[] = {
        {"ML-KEM-768", KMIP_CRYPTOGRAPHIC_ALGORITHM_ML_KEM_768, 0, KMIP_KEM_ALGORITHM_MLKEM,
         1088},
        {"RSA-2048, RSASVE", KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA, 2048, KMIP_KEM_ALGORITHM_RSASVE,
         256},
    };
    for (size_t i = 0; i < COUNT(mechanisms); i++) {
        const char *variant = mechanisms[i].variant;
        char *sent = format_text("Create Key Pair (%s); Activate; Encapsulate with the public "
                                 "key (%zu bytes of Data); Get the new Secret Data",
                                 variant, mechanisms[i].length);
        /* [operations/encapsulate/each-algorithm]
         * With a public key the server makes a new secret, which it keeps, and the data that give
         * it to who has the private one, with the length of that algorithm.
         * It makes 2 checks: ML-KEM-768 | RSA-2048, RSASVE.
         * KMIP: Encapsulate (6.1.22 in 3.0).
         * It sends, in KMIP 3.0, for RSA-2048, RSASVE:
         *   <Operation type="Enumeration" value="Encapsulate"/>
         *   <RequestPayload>
         *     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
         *     <CryptographicParameters>
         *       <KEMAlgorithm type="Enumeration" value="RSASVE"/>
         *     </CryptographicParameters>
         *   </RequestPayload> */
        check(s, AREA_OPERATION, "Encapsulate", variant, sent, encapsulate_new_secret,
              &mechanisms[i]);
        free(sent);
        sent = format_text("Create Key Pair (%s); Activate; Encapsulate; Decapsulate with the "
                           "private key; Get both Secret Data, which must be two objects with the "
                           "same secret",
                           variant);
        /* [operations/decapsulate/each-algorithm]
         * From the data of an Encapsulate, the private key gives the same secret, in another
         * object.
         * It makes 2 checks: ML-KEM-768 | RSA-2048, RSASVE.
         * KMIP: Decapsulate (6.1.15 in 3.0); Encapsulate (6.1.22 in 3.0).
         * It sends, in KMIP 3.0, for RSA-2048, RSASVE:
         *   <Operation type="Enumeration" value="Decapsulate"/>
         *   <RequestPayload>
         *     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
         *     <CryptographicParameters>
         *       <KEMAlgorithm type="Enumeration" value="RSASVE"/>
         *     </CryptographicParameters>
         *     <Data type="ByteString" value="(32 bytes)"/>
         *   </RequestPayload> */
        check(s, AREA_OPERATION, "Decapsulate", variant, sent, decapsulate_same_secret,
              &mechanisms[i]);
        free(sent);
    }
    post_quantum_formats(s);
    /* [signatures/ml-dsa-65]
     * A signature made with a Context String is Valid with the same one, and is not with another.
     * KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in 2.0,
     * 6.1.56 in 2.1, 6.1.63 in 3.0); Cryptographic Parameters (4.16 in 2.0 and 2.1, 4.18 in 3.0).
     * It sends, in KMIP 3.0:
     *   <Operation type="Enumeration" value="Sign"/>
     *   <RequestPayload>
     *     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
     *     <CryptographicParameters>
     *       <CryptographicAlgorithm type="Enumeration" value="ML_DSA_65"/>
     *       <ContextString type="ByteString" value="6B6D69706B6974"/>
     *     </CryptographicParameters>
     *     <Data type="ByteString" value="(32 bytes)"/>
     *   </RequestPayload> */
    check(s, AREA_SIGNATURE, "ML-DSA-65", "with a Context String",
          "Create Key Pair (ML-DSA-65); Activate; Sign (Context String); Signature Verify with "
          "the same Context String (valid), then with another",
          sign_with_context, NULL);
}

void checks_versions(session *s)
{
    every_version(s);
    since_2_1(s);
    retirement(s);
    credentials(s);
    users_and_groups(s);
    attributes(s);
    encapsulation(s);
}
