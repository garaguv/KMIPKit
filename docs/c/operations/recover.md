# Recover (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

Once the server answers, the object is at hand again and can be read and
used as before. It may take long if the archive is slow: a server may
answer later, to a request sent asynchronously.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `kmip_recover` |
| Request | `kmip_recover_request` |
| Response | `kmip_recover_response` |

<!-- /generated -->

## Basic example

Brings a key back from the archive, and then reads it.

```c
kmip_recover_request recover = KMIP_RECOVER_REQUEST_INIT;
recover.unique_identifier.text = key;
kmip_recover_response recovered = KMIP_RECOVER_RESPONSE_INIT;
kmip_get_response got = KMIP_GET_RESPONSE_INIT;
if (kmip_recover(client, &recover, &recovered, &error) == KMIP_STATUS_OK) {
    kmip_get_request get = KMIP_GET_REQUEST_INIT;
    get.unique_identifier.text = key;
    if (kmip_get(client, &get, &got, &error) == KMIP_STATUS_OK) {
        printf("%s can be used again\n", got.unique_identifier.text);
    }
}
kmip_response_free(&got);
kmip_response_free(&recovered);
```

## Advanced example

Recovers a key from a slow archive without keeping the connection waiting.
The server may answer that it will do it later; then *Poll* asks until it is
done.

```c
void wait_a_moment(void); /* yours: sleep for some seconds */

static kmip_status recover_slowly(kmip_client *client, const char *key, kmip_error **error)
{
    kmip_recover_request request = KMIP_RECOVER_REQUEST_INIT;
    request.unique_identifier.text = key;
    kmip_call call = KMIP_CALL_INIT;
    call.asynchronous = KMIP_ASYNCHRONOUS_INDICATOR_OPTIONAL;
    kmip_error *pending = NULL;
    kmip_recover_response recovered = KMIP_RECOVER_RESPONSE_INIT;
    kmip_status status =
        kmip_send_with(client, KMIP_OPERATION_RECOVER, &request, &call, &recovered, &pending);
    kmip_response_free(&recovered);

    /* The value to ask with belongs to this error: it is freed at the end. */
    kmip_poll_request poll = KMIP_POLL_REQUEST_INIT;
    poll.asynchronous_correlation_value = kmip_error_correlation_value(pending);
    kmip_error *last = NULL;
    while (status == KMIP_STATUS_PENDING) {
        kmip_error_free(last);
        last = NULL;
        wait_a_moment();
        kmip_poll_response polled = KMIP_POLL_RESPONSE_INIT;
        status = kmip_poll(client, &poll, &polled, &last);
        kmip_response_free(&polled);
    }

    if (status == KMIP_STATUS_OK) {
        printf("%s is back\n", key);
    } else if (error != NULL) { /* refused at once, or while it was pending */
        *error = kmip_error_clone(last != NULL ? last : pending);
    }
    kmip_error_free(last);
    kmip_error_free(pending);
    return status;
}
```

A server that does not work this way recovers the key at once, or takes
longer than the client waits. For that one, connect with a larger
`timeout_ms`, which bounds each read (30 seconds), and a larger
`exchange_timeout_ms`, which bounds the whole exchange (120 seconds) and does
not grow with the other ([options](../options.md)).

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the object to recover. Absent, only in KMIP 2.x, means the ID Placeholder. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the object. |

## What can go wrong

- **It takes longer than the client waits**: raise the limit of this exchange and the timeout of the connection, which bounds each read, or send it asynchronously and *Poll*.

## Related

[Archive](archive.md), [Get](get.md), [Poll](poll.md).

<!-- /generated -->
