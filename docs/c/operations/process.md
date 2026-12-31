# Process (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

The next *Poll* of that request will have its result, and not be
pending. It is new in KMIP 2.1.

| | |
|---|---|
| KMIP | 2.1, 3.0 |
| Call | `kmip_process` |
| Request | `kmip_process_request` |
| Response | `kmip_process_response` |

<!-- /generated -->

## Basic example

Asks the server to do a pending request now, and then takes the result with
*Poll*. `value` is the *Asynchronous Correlation Value* of the request.

```c
static kmip_status finish_now(kmip_client *client, kmip_bytes value, kmip_error **error)
{
    kmip_process_request process = KMIP_PROCESS_REQUEST_INIT;
    process.asynchronous_correlation_value = value;
    kmip_process_response done = KMIP_PROCESS_RESPONSE_INIT;
    kmip_status status = kmip_process(client, &process, &done, error);
    kmip_response_free(&done);

    kmip_poll_request poll = KMIP_POLL_REQUEST_INIT;
    poll.asynchronous_correlation_value = value;
    kmip_poll_response result = KMIP_POLL_RESPONSE_INIT;
    if (status == KMIP_STATUS_OK) {
        status = kmip_poll(client, &poll, &result, error);
    }
    for (size_t i = 0; i < result.fields.count; i++) {
        char *text = kmip_item_describe(result.fields.items[i], NULL);
        printf("%s\n", text != NULL ? text : "?");
        kmip_string_free(text);
    }
    kmip_response_free(&result);
    return status;
}
```

## Advanced example

Finishes everything that is pending, for example before the server is stopped
or when the program starts again after a failure. *Query Asynchronous
Requests* says what there is.

```c
/* One request: done now, and its result collected. */
static kmip_status process_one(kmip_client *client, kmip_bytes value, kmip_error **error)
{
    kmip_process_request process = KMIP_PROCESS_REQUEST_INIT;
    process.asynchronous_correlation_value = value;
    kmip_process_response done = KMIP_PROCESS_RESPONSE_INIT;
    kmip_status status = kmip_process(client, &process, &done, error);
    kmip_response_free(&done);
    if (status == KMIP_STATUS_OK) {
        kmip_poll_request poll = KMIP_POLL_REQUEST_INIT;
        poll.asynchronous_correlation_value = value;
        kmip_poll_response result = KMIP_POLL_RESPONSE_INIT;
        status = kmip_poll(client, &poll, &result, error);
        /* ... result.fields has the answer of the operation ... */
        kmip_response_free(&result);
    }
    return status;
}

static kmip_status finish_all(kmip_client *client, size_t *failed, kmip_error **error)
{
    *failed = 0;
    kmip_query_asynchronous_requests_request ask = KMIP_QUERY_ASYNCHRONOUS_REQUESTS_REQUEST_INIT;
    kmip_query_asynchronous_requests_response list = KMIP_QUERY_ASYNCHRONOUS_REQUESTS_RESPONSE_INIT;
    kmip_status status = kmip_query_asynchronous_requests(client, &ask, &list, error);
    for (size_t i = 0; i < list.asynchronous_requests.count; i++) {
        const kmip_item *pending = list.asynchronous_requests.items[i];
        kmip_error *refused = NULL;
        kmip_bytes value = kmip_item_get_bytes(
            kmip_item_child(pending, KMIP_TAG_ASYNCHRONOUS_CORRELATION_VALUE));
        if (process_one(client, value, &refused) != KMIP_STATUS_OK) {
            /* One that fails does not stop the others. */
            const char *message = kmip_error_message(refused);
            fprintf(stderr, "a pending request failed: %s\n", message != NULL ? message : "?");
            (*failed)++;
        }
        kmip_error_free(refused);
    }
    kmip_response_free(&list);
    return status;
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `asynchronous_correlation_value` | `kmip_bytes` | **Required.** *Asynchronous Correlation Value* of the request to process. |

## The response

| Field | Type | What it is |
|---|---|---|
| `asynchronous_correlation_value` | `kmip_bytes` | *Asynchronous Correlation Value* of the request. |

## What can go wrong

- **The connection is in 2.0**: the library refuses it before sending anything.
- **It does not return the result**: *Poll* does.
- **The requests before it in the same batch** may have to be done first.

## Related

[Poll](poll.md), [Cancel](cancel.md), [Query Asynchronous Requests](query-asynchronous-requests.md).

<!-- /generated -->
