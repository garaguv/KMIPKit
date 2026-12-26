/*
 * Send several requests in one message: a batch.
 *
 * The server performs the requests of a batch in order and answers them
 * all in one message. A request may name, instead of an object, the object
 * of the request before it (the *ID Placeholder*), so a key can be created
 * and read, or created and activated, without a round trip in between.
 *
 *   ./batch
 */

#include "common.h"

/* How one request of a batch went, as text; `error` may be null. */
static void print_outcome(const char *what, kmip_status status, const kmip_error *error)
{
    if (status == KMIP_STATUS_OK) {
        printf("%s: done\n", what);
    } else {
        printf("%s: refused (%s)\n", what,
               error != NULL ? kmip_error_message(error) : kmip_status_name(status));
    }
}

static kmip_status example(kmip_client *client, kmip_error **error)
{
    char name[64];
    common_unique_name(name, sizeof name, "batch");
    char *key = NULL;

    /*
     * 1. Two requests, one message. The requests are the structures of the
     *    operations, as when they are sent alone; adding one to a batch
     *    gives a receipt to ask for its result with. The second names no
     *    object of its own: it acts on the one the first made. With receipts
     *    of its own, a batch refuses one of another.
     */
    kmip_attributes *attributes = kmip_attributes_new();
    kmip_create_request create = KMIP_CREATE_REQUEST_INIT;
    kmip_status status = kmip_create_request_set_aes_key(&create, attributes, 256, error);
    if (status != KMIP_STATUS_OK) {
        kmip_attributes_free(attributes);
        return status;
    }
    if (!kmip_attributes_add_name(attributes, name, 0) ||
        !kmip_attributes_add_usage(attributes, KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT |
                                                   KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT)) {
        fprintf(stderr, "could not build the attributes of the key\n");
        exit(EXIT_FAILURE);
    }
    kmip_get_request get = KMIP_GET_REQUEST_INIT;
    get.unique_identifier.kind = KMIP_ID_PLACEHOLDER;
    get.unique_identifier.number = KMIP_UNIQUE_IDENTIFIER_ID_PLACEHOLDER;

    kmip_batch *batch = kmip_batch_new(client);
    kmip_batch_results *results = NULL;
    size_t created = 0, fetched = 0;
    status = kmip_batch_set_own_receipts(batch, true, error);
    if (status == KMIP_STATUS_OK) {
        status = kmip_batch_add_create(batch, &create, &created, error);
    }
    if (status == KMIP_STATUS_OK) {
        status = kmip_batch_add_get(batch, &get, &fetched, error);
    }
    /* What was added was read: the attributes can go before the batch is sent. */
    kmip_attributes_free(attributes);
    if (status == KMIP_STATUS_OK) {
        status = kmip_batch_send(batch, &results, error);
    }
    kmip_batch_free(batch);
    if (status != KMIP_STATUS_OK) {
        return status;
    }

    /* Each result is asked for with its receipt, into the response of its operation. */
    kmip_create_response made = KMIP_CREATE_RESPONSE_INIT;
    kmip_get_response got = KMIP_GET_RESPONSE_INIT;
    status = kmip_batch_get_create(results, created, &made, error);
    if (status == KMIP_STATUS_OK) {
        key = common_copy(made.unique_identifier.text);
        status = kmip_batch_get_get(results, fetched, &got, error);
    }
    if (status == KMIP_STATUS_OK) {
        kmip_buffer bytes = KMIP_BUFFER_INIT;
        kmip_object_key_bytes(got.object, kmip_client_version(client), &bytes, NULL);
        printf("one message created %s and returned its %zu bytes\n", key, bytes.len);
        kmip_buffer_free(&bytes);
    }
    /* The responses are freed apart from the results they came from. */
    kmip_response_free(&made);
    kmip_response_free(&got);
    kmip_batch_results_free(results);
    if (status != KMIP_STATUS_OK) {
        common_retire(client, key);
        free(key);
        return status;
    }

    /*
     * 2. Each request has its own outcome. Sending fails only if the
     *    message could not be exchanged; a request the server refuses is an
     *    error of that request alone. By default the server stops at the
     *    first failure; Continue asks it to go on.
     */
    kmip_destroy_request destroy = KMIP_DESTROY_REQUEST_INIT;
    destroy.unique_identifier.text = key;
    kmip_get_request get_again = KMIP_GET_REQUEST_INIT;
    get_again.unique_identifier.text = key;

    batch = kmip_batch_new(client);
    results = NULL;
    size_t destroyed = 0;
    status = kmip_batch_set_error_continuation(
        batch, KMIP_BATCH_ERROR_CONTINUATION_OPTION_CONTINUE, error);
    if (status == KMIP_STATUS_OK) {
        status = kmip_batch_add_destroy(batch, &destroy, &destroyed, error);
    }
    if (status == KMIP_STATUS_OK) {
        status = kmip_batch_add_get(batch, &get_again, &fetched, error);
    }
    if (status == KMIP_STATUS_OK) {
        status = kmip_batch_send(batch, &results, error);
    }
    kmip_batch_free(batch);
    if (status != KMIP_STATUS_OK) {
        common_retire(client, key);
        free(key);
        return status;
    }

    kmip_destroy_response gone = KMIP_DESTROY_RESPONSE_INIT;
    kmip_error *refusal = NULL;
    kmip_status second = kmip_batch_get_get(results, fetched, &got, &refusal);
    /* The key must be gone whatever the second request said. */
    status = kmip_batch_get_destroy(results, destroyed, &gone, error);
    print_outcome("destroy", status, *error);
    print_outcome("get after destroy", second, refusal);
    kmip_error_free(refusal);
    kmip_response_free(&gone);
    kmip_response_free(&got);
    kmip_batch_results_free(results);
    if (status != KMIP_STATUS_OK) {
        common_retire(client, key);
    }
    free(key);
    return status;
}

int main(void)
{
    return common_run(example);
}
