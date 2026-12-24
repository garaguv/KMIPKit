# Cancel (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

The answer has a *Cancellation Result*: *Canceled*, *Unable to Cancel*,
*Completed* (it was already done), *Failed* or *Unavailable* (the server
knows no such request).

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `kmip_cancel` |
| Request | `kmip_cancel_request` |
| Response | `kmip_cancel_response` |

<!-- /generated -->

## Basic example

Asks the server to stop a request that is pending, and reads whether it did.
`value` is the *Asynchronous Correlation Value* that came with *Operation
Pending*.

```c
static kmip_status stop(kmip_client *client, kmip_bytes value, kmip_error **error)
{
    kmip_cancel_request request = KMIP_CANCEL_REQUEST_INIT;
    request.asynchronous_correlation_value = value;
    kmip_cancel_response answer = KMIP_CANCEL_RESPONSE_INIT;
    kmip_status status = kmip_cancel(client, &request, &answer, error);
    if (status == KMIP_STATUS_OK) {
        const char *result =
            kmip_value_name(KMIP_TAG_CANCELLATION_RESULT, answer.cancellation_result);
        printf("%s\n", result != NULL ? result : "?"); /* Canceled, Unable To Cancel... */
    }
    kmip_response_free(&answer);
    return status;
}
```

## Advanced example

Cancels the creation of a key and makes sure that no key is left behind. Each
*Cancellation Result* asks for something different, and if it was too late
the key is looked for by its name and destroyed. The name has to be one that
no other key has.

```c
/* Whether nothing is left; false: try later, or the error says why. */
static kmip_status cancel_creation(kmip_client *client, kmip_bytes value, const char *name,
                                   bool *clean, kmip_error **error)
{
    *clean = false;
    kmip_cancel_request cancel = KMIP_CANCEL_REQUEST_INIT;
    cancel.asynchronous_correlation_value = value;
    kmip_cancel_response answer = KMIP_CANCEL_RESPONSE_INIT;
    kmip_status status = kmip_cancel(client, &cancel, &answer, error);
    uint32_t result = answer.cancellation_result;
    kmip_response_free(&answer);
    if (status != KMIP_STATUS_OK) {
        return status;
    }
    switch (result) {
    case KMIP_CANCELLATION_RESULT_CANCELED: /* stopped in time */
    case KMIP_CANCELLATION_RESULT_FAILED:   /* it had failed: there is no key */
        *clean = true;
        return KMIP_STATUS_OK;
    case KMIP_CANCELLATION_RESULT_UNABLE_TO_CANCEL: /* it goes on: Poll, and ask again */
        return KMIP_STATUS_OK;
    default: /* Completed, or Unavailable: the key may exist */
        break;
    }

    kmip_attributes *wanted = kmip_attributes_new();
    if (!kmip_attributes_add_name(wanted, name, KMIP_NAME_TYPE_UNINTERPRETED_TEXT_STRING)) {
        kmip_attributes_free(wanted); /* without the name, Locate finds every object */
        return KMIP_STATUS_INVALID_ARGUMENT;
    }
    kmip_locate_request locate = KMIP_LOCATE_REQUEST_INIT;
    locate.attributes = wanted;
    kmip_locate_response found = KMIP_LOCATE_RESPONSE_INIT;
    status = kmip_locate(client, &locate, &found, error);
    for (size_t i = 0; status == KMIP_STATUS_OK && i < found.unique_identifiers.count; i++) {
        kmip_destroy_request destroy = KMIP_DESTROY_REQUEST_INIT; /* it was never Active */
        destroy.unique_identifier = found.unique_identifiers.items[i];
        kmip_destroy_response destroyed = KMIP_DESTROY_RESPONSE_INIT;
        status = kmip_destroy(client, &destroy, &destroyed, error);
        kmip_response_free(&destroyed);
    }
    *clean = status == KMIP_STATUS_OK;
    kmip_response_free(&found);
    kmip_attributes_free(wanted);
    return status;
}
```

**Check what `kmip_attributes_add_*` returns before a *Destroy***: it is
`false`, and nothing is added, if the text is null or not UTF-8
([Locate](locate.md#basic-example)).

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `asynchronous_correlation_value` | `kmip_bytes` | **Required.** *Asynchronous Correlation Value* of the request to cancel. |

## The response

| Field | Type | What it is |
|---|---|---|
| `asynchronous_correlation_value` | `kmip_bytes` | *Asynchronous Correlation Value* of the request. |
| `cancellation_result` | `uint32_t` | *Cancellation Result*: whether it was cancelled. Values of `CancellationResult`. |

## What can go wrong

- **Looking only at whether the call failed**: the answer may be that it was not canceled.
- **What was half done**: after a cancel that did not arrive in time, the object may exist. Look for it.

## Related

[Poll](poll.md), [Query Asynchronous Requests](query-asynchronous-requests.md).

<!-- /generated -->
