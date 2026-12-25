/*
 * Find out why something does not work: see the messages, check a request
 * before sending it, read where an error comes from and what it suggests,
 * and turn the library's logs on.
 *
 *   ./diagnostics
 *   KMIPKIT_LOG=debug ./diagnostics      (the logs, without changing it)
 */

#include "common.h"

/*
 * 1. A trace: every message, as it is exchanged. The text has no secrets in
 *    it (keys and data are shown as their size, a password as `(hidden)`), so
 *    it can go to a log. The function is called by the thread that uses the client, and
 *    the event lives only during the call.
 */
static void trace(void *user, const kmip_event *event)
{
    (void)user;
    fprintf(stderr, "%s\n\n", event->text);
}

static kmip_status example(kmip_client *client, kmip_error **error)
{
    char name[64];
    common_unique_name(name, sizeof name, "diagnostics");
    kmip_attributes *attributes = kmip_attributes_new();
    kmip_attributes_add_enumeration(attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                    KMIP_CRYPTOGRAPHIC_ALGORITHM_AES);
    kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256);
    kmip_attributes_add_name(attributes, name, KMIP_NAME_TYPE_UNINTERPRETED_TEXT_STRING);
    kmip_attributes_add_mask(attributes, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK,
                             KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT);
    kmip_create_request create = KMIP_CREATE_REQUEST_INIT;
    create.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    create.attributes = attributes;

    /*
     * 2. A request can be seen and checked before it is sent. The preview
     *    is the message as it would travel; validating says whether it can
     *    be written in the KMIP version of the connection. Both take the
     *    operation and the request structure, as kmip_send does.
     */
    char *key = NULL;
    char *preview = NULL;
    kmip_create_response created = KMIP_CREATE_RESPONSE_INIT;
    kmip_status status =
        kmip_request_preview(client, KMIP_OPERATION_CREATE, &create, NULL, &preview, error);
    if (status == KMIP_STATUS_OK) {
        printf("--- what would be sent ---\n%s\n", preview);
        kmip_string_free(preview);
        status = kmip_request_validate(client, KMIP_OPERATION_CREATE, &create, NULL, error);
    }
    if (status == KMIP_STATUS_OK) {
        status = kmip_create(client, &create, &created, error);
    }
    kmip_attributes_free(attributes);
    if (status != KMIP_STATUS_OK) {
        return status;
    }
    key = common_copy(created.unique_identifier.text);
    kmip_response_free(&created);

    /*
     * Something this version of KMIP does not have is found without the
     * server: before KMIP 3.0 an object cannot be fetched by its name.
     */
    kmip_get_request by_name = KMIP_GET_REQUEST_INIT;
    by_name.unique_identifier.kind = KMIP_ID_NAME;
    by_name.unique_identifier.text = "backups";
    kmip_get_response got = KMIP_GET_RESPONSE_INIT;
    kmip_error *refusal = NULL;
    kmip_status refused = kmip_request_validate(client, KMIP_OPERATION_GET, &by_name, NULL, &refusal);
    if (refused != KMIP_STATUS_OK) {
        uint32_t version = kmip_client_version(client);
        printf("--- not valid in KMIP %u.%u ---\n%s\n\n", (unsigned)(version >> 8),
               (unsigned)(version & 0xFF),
               refusal != NULL ? kmip_error_message(refusal) : kmip_status_name(refused));
    }
    kmip_error_free(refusal);
    refusal = NULL;

    /*
     * 3. An error says where it comes from and what happened; its hint,
     *    when there is one, what to try; its detail, what is technical. The
     *    trace has printed the message and the hint already.
     */
    kmip_get_request missing = KMIP_GET_REQUEST_INIT;
    missing.unique_identifier.text = "there is no such object";
    refused = kmip_get(client, &missing, &got, &refusal);
    if (refused != KMIP_STATUS_OK && refusal != NULL) {
        printf("--- an error ---\n%s\n", kmip_error_message(refusal));
        if (kmip_error_hint(refusal) != NULL) {
            printf("hint: %s\n", kmip_error_hint(refusal));
        }
        if (kmip_error_detail(refusal) != NULL) {
            printf("detail: %s\n", kmip_error_detail(refusal));
        }
        /* Errors are data, too: a program can tell them apart. The first
         * question: did the server answer, or was there nothing to act on? */
        printf("kind: %s\n", kmip_status_name(refused));
        if (kmip_error_origin(refusal) == KMIP_ORIGIN_SERVER) {
            printf("the server refused; result reason: %s\n",
                   common_value_name(KMIP_TAG_RESULT_REASON, kmip_error_result_reason(refusal)));
        } else {
            printf("the library's error\n");
        }
        printf("connection failure: %s\n",
               kmip_error_is_connection_failure(refusal) ? "true" : "false");
    }
    kmip_error_free(refusal);
    kmip_response_free(&got);

    /*
     * 4. A response keeps the message it was read from, exactly as it
     *    arrived, for when even the trace is not enough.
     */
    kmip_get_request get = KMIP_GET_REQUEST_INIT;
    get.unique_identifier.text = key;
    status = kmip_get(client, &get, &got, error);
    if (status == KMIP_STATUS_OK) {
        printf("\n--- the raw response: %zu bytes of TTLV ---\n", got.raw_ttlv.len);
        kmip_response_free(&got);
    }

    common_retire(client, key);
    free(key);
    return status;
}

/*
 * 5. The library's logs: off unless asked for. KMIPKIT_LOG=debug turns
 *    them on without changing the program; with KMIP_LOG_TO_FUNCTION set,
 *    this program takes them over, which wins over the environment. The
 *    function is called from any thread, and its texts are lent.
 */
static void log_line(void *context, uint32_t level, const char *target, const char *text)
{
    (void)context;
    fprintf(stderr, "[log %u] %s: %s\n", (unsigned)level, target, text);
}

int main(void)
{
    if (getenv("KMIP_LOG_TO_FUNCTION") != NULL) {
        kmip_log_set(KMIP_LOG_INFO, log_line, NULL);
    }
    kmip_options options = common_options();
    options.trace = trace;
    kmip_client *client = NULL;
    kmip_error *error = NULL;
    kmip_status status = kmip_connect(&options, &client, &error);
    if (status == KMIP_STATUS_OK) {
        status = example(client, &error);
    }
    kmip_client_free(client);
    return status == KMIP_STATUS_OK ? EXIT_SUCCESS : common_report(status, error);
}
