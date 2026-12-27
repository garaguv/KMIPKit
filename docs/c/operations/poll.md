# Poll (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

A request sent with an *Asynchronous Indicator* may be answered with an
*Asynchronous Correlation Value* instead of a result. *Poll* asks for
that result: it is pending, or it is the answer the request would have
had.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `kmip_poll` |
| Request | `kmip_poll_request` |
| Response | `kmip_poll_response` |

<!-- /generated -->

## Basic example

Asks for a key that the server may make later, and then asks until it is
made. `kmip_call` carries the permission to answer later.

```c
void wait_a_moment(void); /* yours: sleep for a second, for example */

static kmip_status create_later(kmip_client *client, kmip_error **error)
{
    kmip_attributes *attributes = kmip_attributes_new();
    kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
    kmip_create_request_set_aes_key(&request, attributes, 256, NULL);
    kmip_attributes_add_usage(attributes, KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT |
                                              KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT);
    kmip_call call = KMIP_CALL_INIT;
    call.asynchronous = KMIP_ASYNCHRONOUS_INDICATOR_OPTIONAL;
    kmip_error *pending = NULL; /* if it is pending, this has the value to ask with */
    kmip_create_response created = KMIP_CREATE_RESPONSE_INIT;
    kmip_status status =
        kmip_send_with(client, KMIP_OPERATION_CREATE, &request, &call, &created, &pending);
    kmip_attributes_free(attributes);
    if (status == KMIP_STATUS_OK) {
        printf("made at once: %s\n", created.unique_identifier.text);
    }

    kmip_poll_request poll = KMIP_POLL_REQUEST_INIT;
    poll.asynchronous_correlation_value = kmip_error_correlation_value(pending);
    kmip_error *last = NULL;
    while (status == KMIP_STATUS_PENDING) {
        wait_a_moment();
        kmip_error_free(last);
        last = NULL;
        kmip_poll_response polled = KMIP_POLL_RESPONSE_INIT;
        status = kmip_poll(client, &poll, &polled, &last);
        if (status == KMIP_STATUS_OK) { /* the answer is that of Create */
            status = kmip_create_from_poll(&polled, &created, &last);
        }
        if (status == KMIP_STATUS_OK) {
            printf("made: %s\n", created.unique_identifier.text);
        }
        kmip_response_free(&polled);
    }
    if (status != KMIP_STATUS_OK && error != NULL) {
        *error = kmip_error_clone(last != NULL ? last : pending);
    }
    kmip_error_free(last);
    kmip_error_free(pending);
    kmip_response_free(&created);
    return status;
}
```

## Advanced example

Waits for a limited time. After it, the program asks the server to cancel, so
that the work does not go on when nobody wants its result.

```c
#include <time.h>

void wait_a_moment(void); /* yours: sleep for a second, for example */

/* `value` is the Asynchronous Correlation Value. The caller frees `polled`.
 * KMIP_STATUS_TIMEOUT: it was not done in time, and the server was told to cancel. */
static kmip_status wait_for(kmip_client *client, kmip_bytes value, int seconds,
                            kmip_poll_response *polled, kmip_error **error)
{
    const time_t limit = time(NULL) + seconds;
    kmip_poll_request poll = KMIP_POLL_REQUEST_INIT;
    poll.asynchronous_correlation_value = value;
    for (;;) {
        kmip_error *last = NULL;
        kmip_status status = kmip_poll(client, &poll, polled, &last);
        if (status != KMIP_STATUS_PENDING) {
            if (error != NULL) {
                *error = last; /* null if it is done */
            } else {
                kmip_error_free(last);
            }
            return status;
        }
        kmip_error_free(last);
        if (time(NULL) >= limit) {
            break;
        }
        wait_a_moment();
    }

    kmip_cancel_request cancel = KMIP_CANCEL_REQUEST_INIT;
    cancel.asynchronous_correlation_value = value;
    kmip_cancel_response canceled = KMIP_CANCEL_RESPONSE_INIT;
    kmip_status status = kmip_cancel(client, &cancel, &canceled, error);
    if (status == KMIP_STATUS_OK) {
        status = KMIP_STATUS_TIMEOUT;
        if (canceled.cancellation_result == KMIP_CANCELLATION_RESULT_COMPLETED) {
            /* It ended in between: the result is there after all. */
            status = kmip_poll(client, &poll, polled, error);
        }
    }
    kmip_response_free(&canceled);
    return status;
}
```

The answer of *Poll* does not say in which version it was written, so it is read
in the first of KMIP 2.1, 2.0 and 3.0 that it fits. The fields of a vendor that
came with it are in the response. With the version of the connection, `kmip_from_poll_version(polled,
operation, kmip_client_version(client), response, &error)`, from 1.5.0 on, reads
it in that version and no other, as an answer given at once.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `asynchronous_correlation_value` | `kmip_bytes` | **Required.** *Asynchronous Correlation Value* of the request polled. |

## The response

| Field | Type | What it is |
|---|---|---|
| `fields` | `kmip_item_list` | The fields of the payload, except those with a vendor's tag. |

## What can go wrong

- **Asking without a pause**: wait between one and the next.
- **A limit looked at between requests**: one on its way can take as long as the timeout of the connection.
- **The value may be of no use twice**: once the result is given, the server may forget it.
- **The server did it at once**: one that is asked to answer later may not, and the first answer is the result.

## Related

[Cancel](cancel.md), [Process](process.md), [Query Asynchronous Requests](query-asynchronous-requests.md).

<!-- /generated -->
