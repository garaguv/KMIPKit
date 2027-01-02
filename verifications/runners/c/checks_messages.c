/*
 * What a message can ask for beyond one operation: batches, the ID
 * Placeholder, what to do when a request of a batch fails, and the
 * Asynchronous Indicator.
 *
 * The counterpart of verifications/runners/rust/src/checks/messages.rs.
 *
 * These checks talk to the batch functions of the ABI themselves, so they
 * do not use GO(): each request of a batch has its own answer, and a check
 * often wants to look at an answer that is a failure without failing.
 */

#include <string.h>

#include "checks.h"

#define AREA AREA_MESSAGE

/* An identifier no object has. */
#define NO_SUCH_OBJECT "kmipkit-interop-no-such-object"

/* ---- The answer to one request of a batch ------------------------------------ */

/* How one request of a batch ended. The error is kept by the session. */
typedef struct answer {
    kmip_status status;
    const kmip_error *error; /* NULL if the status is KMIP_STATUS_OK */
} answer;

static void release_error(void *error)
{
    kmip_error_free(error);
}

static answer answer_of(session *s, kmip_status status, kmip_error *error)
{
    if (error != NULL) {
        keep_other(s, error, release_error);
    }
    answer result = {status, error};
    return result;
}

static bool answered(answer a)
{
    return a.status == KMIP_STATUS_OK;
}

/* Fails the check with what the answer to `step` means, classified as the
 * harness does. Always returns false. */
static bool fail_answer(session *s, const char *step, answer a)
{
    /* fail_step() frees the error it is given, and this one is the
     * session's. */
    return fail_step(s, step, a.status, kmip_error_clone(a.error));
}

/* An answer in a few words, for notes and messages. */
static const char *describe(session *s, answer a)
{
    switch (a.status) {
    case KMIP_STATUS_OK:
        return "Success";
    case KMIP_STATUS_SERVER: {
        text line = {0};
        text_add(&line,
                 enum_name(s, KMIP_TAG_RESULT_STATUS, kmip_error_result_status(a.error)));
        uint32_t reason = kmip_error_result_reason(a.error);
        if (reason != 0) {
            text_addf(&line, ", %s", enum_name(s, KMIP_TAG_RESULT_REASON, reason));
        }
        const char *message = kmip_error_result_message(a.error);
        if (message != NULL) {
            text_addf(&line, ": %s", message);
        }
        return keep_memory(s, line.data);
    }
    case KMIP_STATUS_NOT_PERFORMED:
        return "no answer (not performed)";
    case KMIP_STATUS_PENDING:
        return "Operation Pending";
    default:
        return a.error != NULL ? keep_text(s, kmip_error_message(a.error)) : "no details";
    }
}

/* Whether the server answered the request with a failure of its own. */
static bool refused(answer a)
{
    return a.status == KMIP_STATUS_SERVER;
}

/* ---- Building and sending a batch ---------------------------------------------- */

/* A new batch, kept by the session; NULL, with the failure recorded, if
 * there is no connection. */
static kmip_batch *new_batch(session *s)
{
    kmip_client *client = session_client(s);
    return client != NULL ? keep_batch(s, kmip_batch_new(client)) : NULL;
}

/* What every function below does with the result of adding a request. */
static bool added(session *s, kmip_status status, kmip_error *error)
{
    return status == KMIP_STATUS_OK || fail_step(s, "Batch", status, error);
}

/* Adds Create of an AES key with a Name and a Cryptographic Usage Mask. */
static bool add_create(session *s, kmip_batch *batch, int32_t bits, const char *name,
                       uint32_t usage, size_t *receipt)
{
    kmip_attributes *attributes = keep_attributes(s);
    kmip_attributes_add_enumeration(attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                    KMIP_CRYPTOGRAPHIC_ALGORITHM_AES);
    kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, bits);
    kmip_attributes_add_name(attributes, name, 0);
    kmip_attributes_add_mask(attributes, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK, usage);
    kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
    request.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    request.attributes = attributes;
    kmip_error *error = NULL;
    kmip_status status = kmip_batch_add_create(batch, &request, receipt, &error);
    return added(s, status, error);
}

static bool add_get(session *s, kmip_batch *batch, kmip_id id, size_t *receipt)
{
    kmip_get_request request = KMIP_GET_REQUEST_INIT;
    request.unique_identifier = id;
    kmip_error *error = NULL;
    kmip_status status = kmip_batch_add_get(batch, &request, receipt, &error);
    return added(s, status, error);
}

static bool add_activate(session *s, kmip_batch *batch, kmip_id id, size_t *receipt)
{
    kmip_activate_request request = KMIP_ACTIVATE_REQUEST_INIT;
    request.unique_identifier = id;
    kmip_error *error = NULL;
    kmip_status status = kmip_batch_add_activate(batch, &request, receipt, &error);
    return added(s, status, error);
}

/* Says what the server does with the rest of the batch when a request fails. */
static bool on_error(session *s, kmip_batch *batch, uint32_t option)
{
    kmip_error *error = NULL;
    kmip_status status = kmip_batch_set_error_continuation(batch, option, &error);
    return added(s, status, error);
}

/* Sends the batch; the results are kept by the session. `step` names the
 * exchange if it fails. */
static bool send_batch(session *s, const char *step, kmip_batch *batch,
                       kmip_batch_results **results)
{
    kmip_error *error = NULL;
    kmip_status status = kmip_batch_send(batch, results, &error);
    if (status != KMIP_STATUS_OK) {
        if (kmip_error_is_connection_failure(error)) {
            session_reconnect(s);
        }
        return fail_step(s, step, status, error);
    }
    keep_results(s, *results);
    return true;
}

static answer get_create(session *s, const kmip_batch_results *results, size_t receipt,
                         kmip_create_response *response)
{
    kmip_error *error = NULL;
    kmip_status status = kmip_batch_get_create(results, receipt, response, &error);
    if (status == KMIP_STATUS_OK) {
        keep_response(s, response);
    }
    return answer_of(s, status, error);
}

static answer get_get(session *s, const kmip_batch_results *results, size_t receipt,
                      kmip_get_response *response)
{
    kmip_error *error = NULL;
    kmip_status status = kmip_batch_get_get(results, receipt, response, &error);
    if (status == KMIP_STATUS_OK) {
        keep_response(s, response);
    }
    return answer_of(s, status, error);
}

static kmip_id id_of(const char *text)
{
    kmip_id id = {text, KMIP_ID_TEXT, 0};
    return id;
}

/* Whether the object exists, by asking for its attributes. */
static bool exists(session *s, const char *id)
{
    item_array found;
    if (kit_attributes(s, id, NULL, 0, &found)) {
        return true;
    }
    /* The library may not be able to read them: by hand, then. */
    forgive(s);
    if (kit_all_attributes(s, id, &found)) {
        return true;
    }
    /* Only a server that says that it does not have it tells that it does not:
     * another failure says nothing of the object, and is that of the check. */
    if (was_gone(s)) {
        forgive(s);
    }
    return false;
}

/* ---- Batches --------------------------------------------------------------------- */

static bool several_operations(session *s, const void *argument)
{
    (void)argument;
    const char *first_name = new_name(s);
    const char *second_name = new_name(s);
    kmip_batch *batch = new_batch(s);
    if (batch == NULL) {
        return false;
    }
    size_t first_receipt = 0, second_receipt = 0, query_receipt = 0;
    if (!add_create(s, batch, 256, first_name, CIPHER_USAGE, &first_receipt) ||
        !add_create(s, batch, 128, second_name, CIPHER_USAGE, &second_receipt)) {
        return false;
    }
    uint32_t functions[] = {KMIP_QUERY_FUNCTION_QUERY_OPERATIONS};
    kmip_query_request query = KMIP_QUERY_REQUEST_INIT;
    query.query_functions.items = functions;
    query.query_functions.count = 1;
    kmip_error *error = NULL;
    kmip_status status = kmip_batch_add_query(batch, &query, &query_receipt, &error);
    if (!added(s, status, error)) {
        return false;
    }
    kmip_batch_results *results = NULL;
    if (!send_batch(s, "Batch", batch, &results)) {
        return false;
    }
    size_t count = kmip_batch_results_count(results);
    if (!ensure(s, count == 3, "%zu answers for 3 requests", count)) {
        return false;
    }
    kmip_create_response first = KMIP_CREATE_RESPONSE_INIT, second = KMIP_CREATE_RESPONSE_INIT;
    answer first_answer = get_create(s, results, first_receipt, &first);
    answer second_answer = get_create(s, results, second_receipt, &second);
    if (answered(first_answer)) {
        track(s, first.unique_identifier.text);
    }
    if (answered(second_answer)) {
        track(s, second.unique_identifier.text);
    }
    if (!answered(first_answer)) {
        return fail_answer(s, "Create (1st)", first_answer);
    }
    if (!answered(second_answer)) {
        return fail_answer(s, "Create (2nd)", second_answer);
    }
    kmip_query_response queried = KMIP_QUERY_RESPONSE_INIT;
    status = kmip_batch_get_query(results, query_receipt, &queried, &error);
    if (status != KMIP_STATUS_OK) {
        return fail_step(s, "Query", status, error);
    }
    keep_response(s, &queried);
    if (!ensure(s, queried.operations.count > 0, "Query returned no operations")) {
        return false;
    }
    kmip_bytes key;
    if (!kit_get_bytes(s, first.unique_identifier.text, &key) ||
        !ensure(s, key.len == 32, "the first key has %zu bytes", key.len)) {
        return false;
    }
    return kit_get_bytes(s, second.unique_identifier.text, &key) &&
           ensure(s, key.len == 16, "the second key has %zu bytes", key.len);
}

/* The whole response message of a batch as JSON, kept by the session; NULL
 * if it cannot be had. */
static const char *response_as_json(session *s, const kmip_batch_results *results)
{
    kmip_bytes json = kmip_batch_results_raw(results, KMIP_ENCODING_JSON);
    if (json.data != NULL && json.len > 0) {
        return keep_format(s, "%.*s", (int)json.len, (const char *)json.data);
    }
    uint32_t encoding = KMIP_ENCODING_XML;
    kmip_bytes raw = kmip_batch_results_raw(results, encoding);
    if (raw.data == NULL || raw.len == 0) {
        encoding = KMIP_ENCODING_TTLV;
        raw = kmip_batch_results_raw(results, encoding);
    }
    kmip_item *message = NULL;
    if (raw.data == NULL ||
        kmip_item_decode(encoding, raw.data, raw.len, NULL, &message, NULL) != KMIP_STATUS_OK) {
        return NULL;
    }
    keep_item(s, message);
    kmip_buffer written = KMIP_BUFFER_INIT;
    if (kmip_item_encode(message, KMIP_ENCODING_JSON, NULL, &written, NULL) != KMIP_STATUS_OK) {
        return NULL;
    }
    kmip_bytes text = keep_buffer(s, written);
    return keep_format(s, "%.*s", (int)text.len, (const char *)text.data);
}

/* `argument`: whether the ID Placeholder is meant by leaving the Unique
 * Identifier out (a bool), or written as the enumeration value. */
static bool id_placeholder(session *s, const void *argument)
{
    bool omitted = *(const bool *)argument;
    /* 2.x reads a request without it as the ID Placeholder; in 3.0 the
     * placeholder is always written. */
    if (omitted && session_version(s) >= KMIP_VERSION_3_0) {
        return fail_not_in_version(s, "KMIP 3.0 requires the Unique Identifier");
    }
    const char *name = new_name(s);
    kmip_batch *batch = new_batch(s);
    if (batch == NULL) {
        return false;
    }
    kmip_id placeholder = {NULL, KMIP_ID_PLACEHOLDER, KMIP_UNIQUE_IDENTIFIER_ID_PLACEHOLDER};
    if (omitted) {
        placeholder = id_of(NULL);
    }
    size_t created_receipt = 0, activated_receipt = 0, got_receipt = 0;
    if (!add_create(s, batch, 256, name, CIPHER_USAGE, &created_receipt) ||
        !add_activate(s, batch, placeholder, &activated_receipt) ||
        !add_get(s, batch, placeholder, &got_receipt)) {
        return false;
    }
    kmip_batch_results *results = NULL;
    if (!send_batch(s, "Batch", batch, &results)) {
        return false;
    }
    kmip_create_response created = KMIP_CREATE_RESPONSE_INIT;
    answer created_answer = get_create(s, results, created_receipt, &created);
    if (!answered(created_answer)) {
        return fail_answer(s, "Create", created_answer);
    }
    const char *id = created.unique_identifier.text;
    track(s, id);

    kmip_activate_response activated = KMIP_ACTIVATE_RESPONSE_INIT;
    kmip_error *error = NULL;
    kmip_status status = kmip_batch_get_activate(results, activated_receipt, &activated, &error);
    if (status != KMIP_STATUS_OK) {
        const char *message = response_as_json(s, results);
        if (message != NULL) {
            note(s, "the response message: `%s`", message);
        }
        return fail_step(s, "Activate", status, error);
    }
    keep_response(s, &activated);

    kmip_get_response key = KMIP_GET_RESPONSE_INIT;
    answer got_answer = get_get(s, results, got_receipt, &key);
    if (!answered(got_answer)) {
        return fail_answer(s, "Get", got_answer);
    }
    const char *returned = key.unique_identifier.text != NULL ? key.unique_identifier.text : "";
    if (!ensure(s, strcmp(returned, id) == 0, "Get returned %s after creating %s", returned,
                id)) {
        return false;
    }
    kmip_bytes bytes;
    return ensure(s, kit_key_bytes(s, key.object, &bytes) && bytes.len == 32, "Get returned %s",
                  kit_describe(s, key.object)) &&
           kit_expect_state(s, id, KMIP_STATE_ACTIVE);
}

/* The three requests of the checks of the Batch Error Continuation Option:
 * Create, Get of an object that does not exist, and Create. */
typedef struct with_a_failure {
    answer first, failed, last;
    kmip_create_response first_created, last_created;
    const char *last_name;
} with_a_failure;

/* Sends them, with `option` (0: none) in the header. */
static bool send_with_a_failure(session *s, uint32_t option, with_a_failure *out)
{
    const char *first_name = new_name(s);
    const char *second_name = new_name(s);
    kmip_batch *batch = new_batch(s);
    if (batch == NULL) {
        return false;
    }
    if (option != 0 && !on_error(s, batch, option)) {
        return false;
    }
    size_t first_receipt = 0, missing_receipt = 0, last_receipt = 0;
    if (!add_create(s, batch, 256, first_name, CIPHER_USAGE, &first_receipt) ||
        !add_get(s, batch, id_of(NO_SUCH_OBJECT), &missing_receipt) ||
        !add_create(s, batch, 256, second_name, CIPHER_USAGE, &last_receipt)) {
        return false;
    }
    kmip_batch_results *results = NULL;
    if (!send_batch(s, "Batch", batch, &results)) {
        return false;
    }
    memset(out, 0, sizeof *out);
    out->last_name = second_name;
    out->first_created = (kmip_create_response)KMIP_CREATE_RESPONSE_INIT;
    out->last_created = (kmip_create_response)KMIP_CREATE_RESPONSE_INIT;
    out->first = get_create(s, results, first_receipt, &out->first_created);
    kmip_get_response missing = KMIP_GET_RESPONSE_INIT;
    out->failed = get_get(s, results, missing_receipt, &missing);
    out->last = get_create(s, results, last_receipt, &out->last_created);
    return true;
}

/* `argument`: the Batch Error Continuation Option (a uint32_t; 0 for none,
 * which means Stop too). */
static bool stop(session *s, const void *argument)
{
    with_a_failure *sent = keep_new(s, sizeof *sent);
    if (!send_with_a_failure(s, *(const uint32_t *)argument, sent)) {
        return false;
    }
    if (!answered(sent->first)) {
        return fail_answer(s, "Create (1st)", sent->first);
    }
    track(s, sent->first_created.unique_identifier.text);
    if (answered(sent->last)) {
        track(s, sent->last_created.unique_identifier.text);
    }
    if (!ensure(s, refused(sent->failed), "Get of an object that does not exist: %s",
                describe(s, sent->failed))) {
        return false;
    }
    note(s, "the request after the failure: %s", describe(s, sent->last));
    if (!ensure(s, sent->last.status == KMIP_STATUS_NOT_PERFORMED || refused(sent->last),
                "the server did not stop at the request that failed")) {
        return false;
    }
    kmip_attributes *wanted = keep_attributes(s);
    kmip_attributes_add_name(wanted, sent->last_name, 0);
    kmip_locate_response found = KMIP_LOCATE_RESPONSE_INIT;
    if (!locate(s, wanted, NULL, NULL, &found)) {
        return false;
    }
    track_named(s, &found, sent->last_name, NULL);
    if (!ensure(s, found.unique_identifiers.count == 0,
                "the server performed the request after the one that failed")) {
        return false;
    }
    return ensure(s, exists(s, sent->first_created.unique_identifier.text),
                  "the object created before the failure does not exist");
}

static bool continue_after_a_failure(session *s, const void *argument)
{
    (void)argument;
    with_a_failure *sent = keep_new(s, sizeof *sent);
    if (!send_with_a_failure(s, KMIP_BATCH_ERROR_CONTINUATION_OPTION_CONTINUE, sent)) {
        return false;
    }
    if (answered(sent->first)) {
        track(s, sent->first_created.unique_identifier.text);
    }
    if (answered(sent->last)) {
        track(s, sent->last_created.unique_identifier.text);
    }
    if (!ensure(s, refused(sent->failed), "Get of an object that does not exist: %s",
                describe(s, sent->failed))) {
        return false;
    }
    if (!answered(sent->first)) {
        return fail_answer(s, "Create (1st)", sent->first);
    }
    if (!answered(sent->last)) {
        return fail_answer(s, "Create (after the failure)", sent->last);
    }
    const char *first = sent->first_created.unique_identifier.text;
    const char *last = sent->last_created.unique_identifier.text;
    return ensure(s, strcmp(first, last) != 0,
                  "both Create answer with the same Unique Identifier") &&
           ensure(s, exists(s, first), "%s was created and does not exist", first) &&
           ensure(s, exists(s, last), "%s was created and does not exist", last);
}

static bool undo(session *s, const void *argument)
{
    (void)argument;
    const char *name = new_name(s);
    kmip_batch *batch = new_batch(s);
    if (batch == NULL || !on_error(s, batch, KMIP_BATCH_ERROR_CONTINUATION_OPTION_UNDO)) {
        return false;
    }
    size_t created_receipt = 0, missing_receipt = 0;
    if (!add_create(s, batch, 256, name, CIPHER_USAGE, &created_receipt) ||
        !add_get(s, batch, id_of(NO_SUCH_OBJECT), &missing_receipt)) {
        return false;
    }
    kmip_batch_results *results = NULL;
    if (!send_batch(s, "Batch", batch, &results)) {
        return false;
    }
    kmip_create_response created = KMIP_CREATE_RESPONSE_INIT;
    answer created_answer = get_create(s, results, created_receipt, &created);
    if (answered(created_answer)) {
        track(s, created.unique_identifier.text);
    }
    note(s, "the Create that was undone: %s", describe(s, created_answer));
    kmip_get_response missing = KMIP_GET_RESPONSE_INIT;
    answer failed = get_get(s, results, missing_receipt, &missing);
    if (!ensure(s, refused(failed), "Get of an object that does not exist: %s",
                describe(s, failed))) {
        return false;
    }
    bool undone = refused(created_answer) && kmip_error_result_status(created_answer.error) ==
                                                 KMIP_RESULT_STATUS_OPERATION_UNDONE;
    if (!ensure(s, undone, "the Create before the failure is answered with %s",
                describe(s, created_answer))) {
        return false;
    }
    kmip_attributes *wanted = keep_attributes(s);
    kmip_attributes_add_name(wanted, name, 0);
    kmip_locate_request request = KMIP_LOCATE_REQUEST_INIT;
    request.attributes = wanted;
    kmip_locate_response found = KMIP_LOCATE_RESPONSE_INIT;
    if (!GO(s, "Locate", kmip_locate, &request, &found)) {
        return false;
    }
    return ensure(s, found.unique_identifiers.count == 0,
                  "the object of the undone Create still exists");
}

static void batches(session *s)
{
    /* [messages/batch-several-operations-in-one-message]
     * Three requests in one message have three answers, in their order: two keys, of 32 and of 16
     * bytes, and the operations that the server has.
     * KMIP: Request Message (8.1 in 2.0 and 2.1, 8.1.1 in 3.0); Request Batch Item (8.3 in 2.0 and
     * 2.1, 8.1.3 in 3.0); Batch Item (9.7 in 2.0 and 2.1, 9.6 in 3.0).
     * It sends, in KMIP 2.1:
     *   <RequestMessage>
     *     <RequestHeader>
     *       <ProtocolVersion>
     *         <ProtocolVersionMajor type="Integer" value="2"/>
     *         <ProtocolVersionMinor type="Integer" value="1"/>
     *       </ProtocolVersion>
     *       <BatchCount type="Integer" value="3"/>
     *     </RequestHeader>
     *     <BatchItem>
     *       <Operation type="Enumeration" value="Create"/>
     *       <UniqueBatchItemID type="ByteString" value="0000000000000000"/>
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
     *     <BatchItem>
     *       <Operation type="Enumeration" value="Create"/>
     *       <UniqueBatchItemID type="ByteString" value="0000000000000001"/>
     *       <RequestPayload>
     *         <ObjectType type="Enumeration" value="SymmetricKey"/>
     *         <Attributes>
     *           <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *           <CryptographicLength type="Integer" value="128"/>
     *           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
     *           <Name>
     *             <NameValue type="TextString" value="$NAME_1"/>
     *             <NameType type="Enumeration" value="UninterpretedTextString"/>
     *           </Name>
     *         </Attributes>
     *       </RequestPayload>
     *     </BatchItem>
     *     <BatchItem>
     *       <Operation type="Enumeration" value="Query"/>
     *       <UniqueBatchItemID type="ByteString" value="0000000000000002"/>
     *       <RequestPayload>
     *         <QueryFunction type="Enumeration" value="QueryOperations"/>
     *       </RequestPayload>
     *     </BatchItem>
     *   </RequestMessage> */
    check(s, AREA, "Batch: several operations in one message", "Create, Create and Query",
          "One message with Create (AES-256), Create (AES-128) and Query (Query Operations); "
          "then Get of each key",
          several_operations, NULL);

    static const bool written = false, left_out = true;
    /* [messages/id-placeholder]
     * The requests after a Create, in the same message, are about the key it made though they do
     * not have its identifier: the Get gives that key, and it is Active at the end.
     * It makes 2 checks: written as the Unique Identifier Enumeration value ID Placeholder | by
     * leaving the Unique Identifier out.
     * KMIP: Client-to-Server Operations (6.1); Unique Identifier Enumeration (11.56 in 2.0, 11.58
     * in 2.1, 11.60 in 3.0).
     * It sends, in KMIP 2.1, for written as the Unique Identifier Enumeration value ID Placeholder
     * (in the others change UniqueIdentifier):
     *   <RequestMessage>
     *     <RequestHeader>
     *       <ProtocolVersion>
     *         <ProtocolVersionMajor type="Integer" value="2"/>
     *         <ProtocolVersionMinor type="Integer" value="1"/>
     *       </ProtocolVersion>
     *       <BatchCount type="Integer" value="3"/>
     *     </RequestHeader>
     *     <BatchItem>
     *       <Operation type="Enumeration" value="Create"/>
     *       <UniqueBatchItemID type="ByteString" value="0000000000000000"/>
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
     *     <BatchItem>
     *       <Operation type="Enumeration" value="Activate"/>
     *       <UniqueBatchItemID type="ByteString" value="0000000000000001"/>
     *       <RequestPayload>
     *         <UniqueIdentifier type="Enumeration" value="IDPlaceholder"/>
     *       </RequestPayload>
     *     </BatchItem>
     *     <BatchItem>
     *       <Operation type="Enumeration" value="Get"/>
     *       <UniqueBatchItemID type="ByteString" value="0000000000000002"/>
     *       <RequestPayload>
     *         <UniqueIdentifier type="Enumeration" value="IDPlaceholder"/>
     *       </RequestPayload>
     *     </BatchItem>
     *   </RequestMessage> */
    check(s, AREA, "Batch: ID Placeholder",
          "written as the Unique Identifier Enumeration value ID Placeholder",
          "One message with Create (AES-256), Activate and Get, the last two on the ID "
          "Placeholder; then Get Attributes (State)",
          id_placeholder, &written);
    /* [messages/id-placeholder]
     * The requests after a Create, in the same message, are about the key it made though they do
     * not have its identifier: the Get gives that key, and it is Active at the end.
     * It makes 2 checks: written as the Unique Identifier Enumeration value ID Placeholder | by
     * leaving the Unique Identifier out.
     * KMIP: Client-to-Server Operations (6.1); Unique Identifier Enumeration (11.56 in 2.0, 11.58
     * in 2.1, 11.60 in 3.0).
     * It sends, in KMIP 2.1, for written as the Unique Identifier Enumeration value ID Placeholder
     * (in the others change UniqueIdentifier):
     *   <RequestMessage>
     *     <RequestHeader>
     *       <ProtocolVersion>
     *         <ProtocolVersionMajor type="Integer" value="2"/>
     *         <ProtocolVersionMinor type="Integer" value="1"/>
     *       </ProtocolVersion>
     *       <BatchCount type="Integer" value="3"/>
     *     </RequestHeader>
     *     <BatchItem>
     *       <Operation type="Enumeration" value="Create"/>
     *       <UniqueBatchItemID type="ByteString" value="0000000000000000"/>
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
     *     <BatchItem>
     *       <Operation type="Enumeration" value="Activate"/>
     *       <UniqueBatchItemID type="ByteString" value="0000000000000001"/>
     *       <RequestPayload>
     *         <UniqueIdentifier type="Enumeration" value="IDPlaceholder"/>
     *       </RequestPayload>
     *     </BatchItem>
     *     <BatchItem>
     *       <Operation type="Enumeration" value="Get"/>
     *       <UniqueBatchItemID type="ByteString" value="0000000000000002"/>
     *       <RequestPayload>
     *         <UniqueIdentifier type="Enumeration" value="IDPlaceholder"/>
     *       </RequestPayload>
     *     </BatchItem>
     *   </RequestMessage> */
    check(s, AREA, "Batch: ID Placeholder", "by leaving the Unique Identifier out",
          "One message with Create (AES-256), Activate and Get, the last two on the ID "
          "Placeholder; then Get Attributes (State)",
          id_placeholder, &left_out);

    static const uint32_t no_option = 0;
    static const uint32_t stop_option = KMIP_BATCH_ERROR_CONTINUATION_OPTION_STOP;
    /* [messages/batch-stop]
     * When the second of three requests fails, the third is not done: the first key exists, and
     * nobody finds one with the name of the third.
     * It makes 2 checks: no Batch Error Continuation Option | Stop.
     * KMIP: Batch Error Continuation Option (9.6 in 2.0 and 2.1, 9.5 in 3.0).
     * It sends, in KMIP 2.1, for no Batch Error Continuation Option (in the others change
     * BatchErrorContinuationOption):
     *   <RequestMessage>
     *     <RequestHeader>
     *       <ProtocolVersion>
     *         <ProtocolVersionMajor type="Integer" value="2"/>
     *         <ProtocolVersionMinor type="Integer" value="1"/>
     *       </ProtocolVersion>
     *       <BatchCount type="Integer" value="3"/>
     *     </RequestHeader>
     *     <BatchItem>
     *       <Operation type="Enumeration" value="Create"/>
     *       <UniqueBatchItemID type="ByteString" value="0000000000000000"/>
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
     *     <BatchItem>
     *       <Operation type="Enumeration" value="Get"/>
     *       <UniqueBatchItemID type="ByteString" value="0000000000000001"/>
     *       <RequestPayload>
     *         <UniqueIdentifier type="TextString" value="kmipkit-interop-no-such-object"/>
     *       </RequestPayload>
     *     </BatchItem>
     *     <BatchItem>
     *       <Operation type="Enumeration" value="Create"/>
     *       <UniqueBatchItemID type="ByteString" value="0000000000000002"/>
     *       <RequestPayload>
     *         <ObjectType type="Enumeration" value="SymmetricKey"/>
     *         <Attributes>
     *           <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *           <CryptographicLength type="Integer" value="256"/>
     *           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
     *           <Name>
     *             <NameValue type="TextString" value="$NAME_1"/>
     *             <NameType type="Enumeration" value="UninterpretedTextString"/>
     *           </Name>
     *         </Attributes>
     *       </RequestPayload>
     *     </BatchItem>
     *   </RequestMessage> */
    check(s, AREA, "Batch Error Continuation Option: Stop (and the default)",
          "no Batch Error Continuation Option",
          "One message with Create, Get of an object that does not exist, and Create; then Get "
          "Attributes of the first key and Locate (the Name of the second, which must find "
          "nothing)",
          stop, &no_option);
    /* [messages/batch-stop]
     * When the second of three requests fails, the third is not done: the first key exists, and
     * nobody finds one with the name of the third.
     * It makes 2 checks: no Batch Error Continuation Option | Stop.
     * KMIP: Batch Error Continuation Option (9.6 in 2.0 and 2.1, 9.5 in 3.0).
     * It sends, in KMIP 2.1, for no Batch Error Continuation Option (in the others change
     * BatchErrorContinuationOption):
     *   <RequestMessage>
     *     <RequestHeader>
     *       <ProtocolVersion>
     *         <ProtocolVersionMajor type="Integer" value="2"/>
     *         <ProtocolVersionMinor type="Integer" value="1"/>
     *       </ProtocolVersion>
     *       <BatchCount type="Integer" value="3"/>
     *     </RequestHeader>
     *     <BatchItem>
     *       <Operation type="Enumeration" value="Create"/>
     *       <UniqueBatchItemID type="ByteString" value="0000000000000000"/>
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
     *     <BatchItem>
     *       <Operation type="Enumeration" value="Get"/>
     *       <UniqueBatchItemID type="ByteString" value="0000000000000001"/>
     *       <RequestPayload>
     *         <UniqueIdentifier type="TextString" value="kmipkit-interop-no-such-object"/>
     *       </RequestPayload>
     *     </BatchItem>
     *     <BatchItem>
     *       <Operation type="Enumeration" value="Create"/>
     *       <UniqueBatchItemID type="ByteString" value="0000000000000002"/>
     *       <RequestPayload>
     *         <ObjectType type="Enumeration" value="SymmetricKey"/>
     *         <Attributes>
     *           <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *           <CryptographicLength type="Integer" value="256"/>
     *           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
     *           <Name>
     *             <NameValue type="TextString" value="$NAME_1"/>
     *             <NameType type="Enumeration" value="UninterpretedTextString"/>
     *           </Name>
     *         </Attributes>
     *       </RequestPayload>
     *     </BatchItem>
     *   </RequestMessage> */
    check(s, AREA, "Batch Error Continuation Option: Stop (and the default)", "Stop",
          "One message with Create, Get of an object that does not exist, and Create; then Get "
          "Attributes of the first key and Locate (the Name of the second, which must find "
          "nothing)",
          stop, &stop_option);

    /* [messages/batch-error-continuation-option-continue]
     * With Continue, the request after the one that failed is done too: both keys exist.
     * KMIP: Batch Error Continuation Option (9.6 in 2.0 and 2.1, 9.5 in 3.0).
     * It sends, in KMIP 2.1:
     *   <RequestMessage>
     *     <RequestHeader>
     *       <ProtocolVersion>
     *         <ProtocolVersionMajor type="Integer" value="2"/>
     *         <ProtocolVersionMinor type="Integer" value="1"/>
     *       </ProtocolVersion>
     *       <BatchErrorContinuationOption type="Enumeration" value="Continue"/>
     *       <BatchCount type="Integer" value="3"/>
     *     </RequestHeader>
     *     <BatchItem>
     *       <Operation type="Enumeration" value="Create"/>
     *       <UniqueBatchItemID type="ByteString" value="0000000000000000"/>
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
     *     <BatchItem>
     *       <Operation type="Enumeration" value="Get"/>
     *       <UniqueBatchItemID type="ByteString" value="0000000000000001"/>
     *       <RequestPayload>
     *         <UniqueIdentifier type="TextString" value="kmipkit-interop-no-such-object"/>
     *       </RequestPayload>
     *     </BatchItem>
     *     <BatchItem>
     *       <Operation type="Enumeration" value="Create"/>
     *       <UniqueBatchItemID type="ByteString" value="0000000000000002"/>
     *       <RequestPayload>
     *         <ObjectType type="Enumeration" value="SymmetricKey"/>
     *         <Attributes>
     *           <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *           <CryptographicLength type="Integer" value="256"/>
     *           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
     *           <Name>
     *             <NameValue type="TextString" value="$NAME_1"/>
     *             <NameType type="Enumeration" value="UninterpretedTextString"/>
     *           </Name>
     *         </Attributes>
     *       </RequestPayload>
     *     </BatchItem>
     *   </RequestMessage> */
    check(s, AREA, "Batch Error Continuation Option: Continue", "a failure in the middle",
          "One message (Continue) with Create, Get of an object that does not exist, and Create; "
          "then Get Attributes of both keys",
          continue_after_a_failure, NULL);

    /* [messages/batch-error-continuation-option-undo]
     * With Undo, what was done before the failure is undone: the Create is not a Success, and
     * nobody finds a key with its name.
     * KMIP: Batch Error Continuation Option (9.6 in 2.0 and 2.1, 9.5 in 3.0).
     * It sends, in KMIP 2.1:
     *   <RequestMessage>
     *     <RequestHeader>
     *       <ProtocolVersion>
     *         <ProtocolVersionMajor type="Integer" value="2"/>
     *         <ProtocolVersionMinor type="Integer" value="1"/>
     *       </ProtocolVersion>
     *       <BatchErrorContinuationOption type="Enumeration" value="Undo"/>
     *       <BatchCount type="Integer" value="2"/>
     *     </RequestHeader>
     *     <BatchItem>
     *       <Operation type="Enumeration" value="Create"/>
     *       <UniqueBatchItemID type="ByteString" value="0000000000000000"/>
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
     *     <BatchItem>
     *       <Operation type="Enumeration" value="Get"/>
     *       <UniqueBatchItemID type="ByteString" value="0000000000000001"/>
     *       <RequestPayload>
     *         <UniqueIdentifier type="TextString" value="kmipkit-interop-no-such-object"/>
     *       </RequestPayload>
     *     </BatchItem>
     *   </RequestMessage> */
    check(s, AREA, "Batch Error Continuation Option: Undo", "a failure after a Create",
          "One message (Undo) with Create and Get of an object that does not exist; then Locate "
          "(the Name of the key)",
          undo, NULL);
}

/* ---- The Asynchronous Indicator -------------------------------------------------- */

/* `argument`: the Asynchronous Indicator (a uint32_t). */
static bool asynchronous_create(session *s, const void *argument)
{
    uint32_t indicator = *(const uint32_t *)argument;
    kmip_client *client = session_client(s);
    if (client == NULL) {
        return false;
    }
    kmip_attributes *attributes = keep_attributes(s);
    kmip_attributes_add_enumeration(attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                    KMIP_CRYPTOGRAPHIC_ALGORITHM_AES);
    kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256);
    const char *name = new_name(s);
    kmip_attributes_add_name(attributes, name, 0);
    kmip_attributes_add_mask(attributes, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK, CIPHER_USAGE);
    kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
    request.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    request.attributes = attributes;
    kmip_call call = KMIP_CALL_INIT;
    call.asynchronous = indicator;

    /* Whatever goes wrong here is the answer to the Create, which the check
     * looks at itself: it does not go through GO(). */
    kmip_create_response created = KMIP_CREATE_RESPONSE_INIT;
    kmip_error *error = NULL;
    kmip_status status =
        kmip_send_with(client, KMIP_OPERATION_CREATE, &request, &call, &created, &error);
    if (status == KMIP_STATUS_OK) {
        keep_response(s, &created);
    } else if (kmip_error_is_connection_failure(error)) {
        session_reconnect(s);
    }
    answer create_answer = answer_of(s, status, error);
    if (answered(create_answer)) {
        track(s, created.unique_identifier.text);
    }
    note(s, "the server's answer: %s", describe(s, create_answer));
    if (answered(create_answer)) {
        if (indicator == KMIP_ASYNCHRONOUS_INDICATOR_MANDATORY) {
            return fail_wrong(s, "the server performed the request synchronously, with no "
                                 "Asynchronous Correlation Value");
        }
        return true;
    }
    if (create_answer.status == KMIP_STATUS_PENDING) {
        if (indicator == KMIP_ASYNCHRONOUS_INDICATOR_PROHIBITED) {
            fail_wrong(s, "the server answered Operation Pending to a request that prohibits it");
        }
        /* The key must not be left behind; the first failure counts. */
        unsigned pending = 0;
        return finish(s, name, kmip_error_correlation_value(create_answer.error), &pending) &&
               indicator != KMIP_ASYNCHRONOUS_INDICATOR_PROHIBITED;
    }
    return fail_answer(s, "Create", create_answer);
}

static void asynchronous(session *s)
{
    static const struct {
        const char *row;
        uint32_t indicator;
    } indicators[] = {
        {"Asynchronous Indicator: Prohibited", KMIP_ASYNCHRONOUS_INDICATOR_PROHIBITED},
        {"Asynchronous Indicator: Optional", KMIP_ASYNCHRONOUS_INDICATOR_OPTIONAL},
        {"Asynchronous Indicator: Mandatory", KMIP_ASYNCHRONOUS_INDICATOR_MANDATORY},
    };
    for (size_t i = 0; i < sizeof indicators / sizeof indicators[0]; i++) {
        /* [messages/asynchronous-indicator]
         * Prohibited: the answer is that of the Create, and never Operation Pending. Optional:
         * either. Mandatory: Operation Pending with an Asynchronous Correlation Value, and Poll
         * gives the answer of the Create.
         * It makes 3 checks: Asynchronous Indicator: Prohibited | Asynchronous Indicator: Optional
         * | Asynchronous Indicator: Mandatory.
         * KMIP: Asynchronous Indicator (9.2); Poll (6.1.36 in 2.0, 6.1.38 in 2.1, 6.1.45 in 3.0).
         * It sends, in KMIP 2.1, for Asynchronous Indicator: Prohibited (in the others change
         * AsynchronousIndicator):
         *   <RequestMessage>
         *     <RequestHeader>
         *       <ProtocolVersion>
         *         <ProtocolVersionMajor type="Integer" value="2"/>
         *         <ProtocolVersionMinor type="Integer" value="1"/>
         *       </ProtocolVersion>
         *       <AsynchronousIndicator type="Enumeration" value="Prohibited"/>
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
        check(s, AREA, indicators[i].row, "on a Create",
              "Create (AES-256) with the Asynchronous Indicator in the header; if the answer is "
              "Operation Pending, Poll, whose answer must be that of the Create, and Locate (the "
              "Name)",
              asynchronous_create, &indicators[i].indicator);
    }
}

/* ---- The size of the answer ---------------------------------------------------- */

static bool maximum_response_size(session *s, const void *argument)
{
    (void)argument;
    kmip_client *client = session_client(s);
    if (client == NULL) {
        return false;
    }
    const uint32_t functions[] = {KMIP_QUERY_FUNCTION_QUERY_OPERATIONS};
    kmip_query_request request = KMIP_QUERY_REQUEST_INIT;
    request.query_functions.items = functions;
    request.query_functions.count = 1;
    kmip_header_fields fields = KMIP_HEADER_FIELDS_INIT;
    fields.maximum_response_size = 64;
    kmip_call call = KMIP_CALL_INIT;
    call.header_fields = &fields;
    /* The refusal is what the check wants: it does not go through GO(). */
    kmip_query_response found = KMIP_QUERY_RESPONSE_INIT;
    kmip_error *error = NULL;
    kmip_status status =
        kmip_send_with(client, KMIP_OPERATION_QUERY, &request, &call, &found, &error);
    if (status == KMIP_STATUS_OK) {
        keep_response(s, &found);
    } else if (kmip_error_is_connection_failure(error)) {
        session_reconnect(s);
    }
    answer query_answer = answer_of(s, status, error);
    if (answered(query_answer)) {
        return fail_wrong(s, "the server answered with more bytes than the Maximum Response Size of the request");
    }
    return kmip_error_result_reason(query_answer.error) ==
               KMIP_RESULT_REASON_RESPONSE_TOO_LARGE ||
           fail_answer(s, "Query", query_answer);
}

/* The server logs it, which nobody sees from here: what is tried is that it is
 * no obstacle. */
static bool client_correlation_value(session *s, const void *argument)
{
    (void)argument;
    if (session_client(s) == NULL) {
        return false;
    }
    const uint32_t functions[] = {KMIP_QUERY_FUNCTION_QUERY_OPERATIONS};
    kmip_query_request request = KMIP_QUERY_REQUEST_INIT;
    request.query_functions.items = functions;
    request.query_functions.count = 1;
    kmip_call call = KMIP_CALL_INIT;
    call.client_correlation_value = "kmipkit-interop";
    kmip_query_response found = KMIP_QUERY_RESPONSE_INIT;
    return session_settle(s, "Query",
                          kmip_send_with(s->client, KMIP_OPERATION_QUERY, &request, &call, &found,
                                         &s->error),
                          &found) &&
           ensure(s, found.operations.count > 0, "the answer has no operations");
}

/* A Message Extension of a vendor that no server knows. If it is critical the
 * server has to reject the whole message; if it is not, KMIP says that it may
 * go on as if it were not there, and does not oblige it (2.1, 9.13). */
static bool message_extension(session *s, const void *argument)
{
    const bool critical = *(const bool *)argument;
    if (session_client(s) == NULL) {
        return false;
    }
    const kmip_item *field = keep_item(s, kmip_item_text(0x54F001, "kmipkit-interop"));
    kmip_message_extension extension = KMIP_MESSAGE_EXTENSION_INIT;
    extension.vendor_identification = "kmipkit.interop";
    extension.criticality_indicator = critical;
    extension.vendor_extension = (kmip_item_list){&field, 1};
    kmip_item *item = NULL;
    kmip_error *error = NULL;
    kmip_status status = kmip_message_extension_to_item(&extension, &item, &error);
    if (status != KMIP_STATUS_OK) {
        return fail_step(s, "Message Extension", status, error);
    }
    const kmip_item *sent = keep_item(s, item);
    const uint32_t functions[] = {KMIP_QUERY_FUNCTION_QUERY_OPERATIONS};
    kmip_query_request request = KMIP_QUERY_REQUEST_INIT;
    request.query_functions.items = functions;
    request.query_functions.count = 1;
    kmip_call call = KMIP_CALL_INIT;
    call.message_extensions = (kmip_item_list){&sent, 1};
    /* A refusal is what the check looks at: it does not go through GO(). */
    kmip_query_response found = KMIP_QUERY_RESPONSE_INIT;
    status = kmip_send_with(s->client, KMIP_OPERATION_QUERY, &request, &call, &found, &error);
    if (status == KMIP_STATUS_OK) {
        keep_response(s, &found);
    } else if (kmip_error_is_connection_failure(error)) {
        session_reconnect(s);
    }
    answer query_answer = answer_of(s, status, error);
    if (answered(query_answer)) {
        if (critical) {
            return fail_wrong(s, "the server did what was asked, and did not refuse a critical "
                                 "extension that it does not know");
        }
        note(s, "the server passed over the extension");
        return true;
    }
    if (query_answer.status != KMIP_STATUS_SERVER) {
        return fail_answer(s, "Query", query_answer);
    }
    uint32_t reason = kmip_error_result_reason(query_answer.error);
    note(s, "the server refused the message: %s",
         reason != 0 ? enum_name(s, KMIP_TAG_RESULT_REASON, reason) : "no Result Reason");
    return true;
}

void checks_messages(session *s)
{
    batches(s);
    asynchronous(s);
    /* [messages/maximum-response-size]
     * An answer that does not fit in 64 bytes is refused with Response Too Large, and is not sent.
     * KMIP: Maximum Response Size (9.12 in 2.0 and 2.1, 9.10 in 3.0).
     * It sends, in KMIP 2.1:
     *   <RequestMessage>
     *     <RequestHeader>
     *       <ProtocolVersion>
     *         <ProtocolVersionMajor type="Integer" value="2"/>
     *         <ProtocolVersionMinor type="Integer" value="1"/>
     *       </ProtocolVersion>
     *       <MaximumResponseSize type="Integer" value="64"/>
     *       <BatchCount type="Integer" value="1"/>
     *     </RequestHeader>
     *     <BatchItem>
     *       <Operation type="Enumeration" value="Query"/>
     *       <RequestPayload>
     *         <QueryFunction type="Enumeration" value="QueryOperations"/>
     *       </RequestPayload>
     *     </BatchItem>
     *   </RequestMessage> */
    check(s, AREA, "Maximum Response Size", "on a Query",
          "Query (Query Operations) with a Maximum Response Size of 64 bytes, which no answer fits: "
          "it must be refused with Response Too Large",
          maximum_response_size, NULL);
    /* [messages/client-correlation-value]
     * A request with a Client Correlation Value, which the server may write in its log, is answered
     * as one without it.
     * KMIP: Correlation Value (Client) (9.9 in 2.0 and 2.1, 9.7 in 3.0).
     * It sends, in KMIP 2.1:
     *   <RequestMessage>
     *     <RequestHeader>
     *       <ProtocolVersion>
     *         <ProtocolVersionMajor type="Integer" value="2"/>
     *         <ProtocolVersionMinor type="Integer" value="1"/>
     *       </ProtocolVersion>
     *       <ClientCorrelationValue type="TextString" value="kmipkit-interop"/>
     *       <BatchCount type="Integer" value="1"/>
     *     </RequestHeader>
     *     <BatchItem>
     *       <Operation type="Enumeration" value="Query"/>
     *       <RequestPayload>
     *         <QueryFunction type="Enumeration" value="QueryOperations"/>
     *       </RequestPayload>
     *     </BatchItem>
     *   </RequestMessage> */
    check(s, AREA, "Client Correlation Value", "on a Query",
          "Query (Query Operations) with a Client Correlation Value", client_correlation_value,
          NULL);
    static const bool NOT_CRITICAL = false, CRITICAL = true;
    /* [messages/message-extension]
     * An extension that no server knows: if it is critical the message has to be refused; if it is
     * not, the Query is answered, and the report says what the server did.
     * It makes 2 checks: not critical | critical.
     * KMIP: Message Extension (9.13 in 2.0 and 2.1, 9.11 in 3.0).
     * It sends, in KMIP 2.1, for not critical (in the others change CriticalityIndicator):
     *   <RequestMessage>
     *     <RequestHeader>
     *       <ProtocolVersion>
     *         <ProtocolVersionMajor type="Integer" value="2"/>
     *         <ProtocolVersionMinor type="Integer" value="1"/>
     *       </ProtocolVersion>
     *       <BatchCount type="Integer" value="1"/>
     *     </RequestHeader>
     *     <BatchItem>
     *       <Operation type="Enumeration" value="Query"/>
     *       <RequestPayload>
     *         <QueryFunction type="Enumeration" value="QueryOperations"/>
     *       </RequestPayload>
     *       <MessageExtension>
     *         <VendorIdentification type="TextString" value="kmipkit.interop"/>
     *         <CriticalityIndicator type="Boolean" value="false"/>
     *         <VendorExtension>
     *           <TTLV tag="0x54F001" type="TextString" value="kmipkit-interop"/>
     *         </VendorExtension>
     *       </MessageExtension>
     *     </BatchItem>
     *   </RequestMessage> */
    check(s, AREA, "Message Extension", "not critical",
          "Query (Query Operations) with a Message Extension of an unknown vendor, which is "
          "not critical: the server may pass over it",
          message_extension, &NOT_CRITICAL);
    /* [messages/message-extension]
     * An extension that no server knows: if it is critical the message has to be refused; if it is
     * not, the Query is answered, and the report says what the server did.
     * It makes 2 checks: not critical | critical.
     * KMIP: Message Extension (9.13 in 2.0 and 2.1, 9.11 in 3.0).
     * It sends, in KMIP 2.1, for not critical (in the others change CriticalityIndicator):
     *   <RequestMessage>
     *     <RequestHeader>
     *       <ProtocolVersion>
     *         <ProtocolVersionMajor type="Integer" value="2"/>
     *         <ProtocolVersionMinor type="Integer" value="1"/>
     *       </ProtocolVersion>
     *       <BatchCount type="Integer" value="1"/>
     *     </RequestHeader>
     *     <BatchItem>
     *       <Operation type="Enumeration" value="Query"/>
     *       <RequestPayload>
     *         <QueryFunction type="Enumeration" value="QueryOperations"/>
     *       </RequestPayload>
     *       <MessageExtension>
     *         <VendorIdentification type="TextString" value="kmipkit.interop"/>
     *         <CriticalityIndicator type="Boolean" value="false"/>
     *         <VendorExtension>
     *           <TTLV tag="0x54F001" type="TextString" value="kmipkit-interop"/>
     *         </VendorExtension>
     *       </MessageExtension>
     *     </BatchItem>
     *   </RequestMessage> */
    check(s, AREA, "Message Extension", "critical",
          "Query (Query Operations) with a Message Extension of an unknown vendor, which is "
          "critical: the server must refuse the message",
          message_extension, &CRITICAL);
}
