# Query Asynchronous Requests (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

With nothing in the request, all of this client's; with correlation
values or operations, those alone. Each comes with its state. It finds
again the requests of a program that was stopped. It is new in KMIP 2.1.

| | |
|---|---|
| KMIP | 2.1, 3.0 |
| Call | `kmip_query_asynchronous_requests` |
| Request | `kmip_query_asynchronous_requests_request` |
| Response | `kmip_query_asynchronous_requests_response` |

<!-- /generated -->

## Basic example

Lists the requests that the server still has: which operation each one is,
and whether it is done.

```c
kmip_query_asynchronous_requests_request request = KMIP_QUERY_ASYNCHRONOUS_REQUESTS_REQUEST_INIT;
kmip_query_asynchronous_requests_response list = KMIP_QUERY_ASYNCHRONOUS_REQUESTS_RESPONSE_INIT;
if (kmip_query_asynchronous_requests(client, &request, &list, &error) == KMIP_STATUS_OK) {
    for (size_t i = 0; i < list.asynchronous_requests.count; i++) {
        const kmip_item *one = list.asynchronous_requests.items[i];
        uint32_t operation = 0, stage = 0;
        kmip_item_get_enumeration(kmip_item_child(one, KMIP_TAG_OPERATION), &operation);
        kmip_item_get_enumeration(kmip_item_child(one, KMIP_TAG_PROCESSING_STAGE), &stage);
        const char *what = kmip_value_name(KMIP_TAG_OPERATION, operation);
        const char *how = kmip_value_name(KMIP_TAG_PROCESSING_STAGE, stage);
        printf("%s: %s\n", what != NULL ? what : "?", how != NULL ? how : "?");
    }
}
kmip_response_free(&list);
```

## Advanced example

Asks, after a restart, for the keys that the program had asked for and whose
*Asynchronous Correlation Value* it had stored. One that is not in the answer
was collected before, or the server forgot it.

```c
/* `stored` are the values the program wrote down; `done[i]` says that Poll has the result. */
static kmip_status check_stored(kmip_client *client, const kmip_bytes *stored, size_t count,
                                bool *done, kmip_error **error)
{
    kmip_item *values = kmip_item_structure(KMIP_TAG_ASYNCHRONOUS_CORRELATION_VALUES);
    for (size_t i = 0; i < count; i++) {
        done[i] = false;
        kmip_item_add(values, kmip_item_bytes(KMIP_TAG_ASYNCHRONOUS_CORRELATION_VALUE,
                                              stored[i].data, stored[i].len));
    }
    kmip_item *operations = kmip_item_structure(KMIP_TAG_OPERATIONS); /* only the creates */
    kmip_item_add(operations, kmip_item_enumeration(KMIP_TAG_OPERATION, KMIP_OPERATION_CREATE));

    kmip_query_asynchronous_requests_request ask = KMIP_QUERY_ASYNCHRONOUS_REQUESTS_REQUEST_INIT;
    ask.asynchronous_correlation_values = values;
    ask.operations = operations;
    kmip_query_asynchronous_requests_response list = KMIP_QUERY_ASYNCHRONOUS_REQUESTS_RESPONSE_INIT;
    kmip_status status = kmip_query_asynchronous_requests(client, &ask, &list, error);
    for (size_t i = 0; i < list.asynchronous_requests.count; i++) {
        const kmip_item *one = list.asynchronous_requests.items[i];
        kmip_bytes value =
            kmip_item_get_bytes(kmip_item_child(one, KMIP_TAG_ASYNCHRONOUS_CORRELATION_VALUE));
        uint32_t stage = 0;
        kmip_item_get_enumeration(kmip_item_child(one, KMIP_TAG_PROCESSING_STAGE), &stage);
        for (size_t j = 0; j < count; j++) {
            if (value.len > 0 && value.len == stored[j].len &&
                memcmp(value.data, stored[j].data, value.len) == 0) {
                done[j] = stage == KMIP_PROCESSING_STAGE_COMPLETED;
            }
        }
    }
    kmip_response_free(&list);
    kmip_item_free(operations);
    kmip_item_free(values);
    return status;
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `asynchronous_correlation_values` | `const kmip_item *` | *Asynchronous Correlation Values*: only these requests. An item with tag `KMIP_TAG_ASYNCHRONOUS_CORRELATION_VALUES`. |
| `operations` | `const kmip_item *` | *Operations*: only the requests of these operations. An item with tag `KMIP_TAG_OPERATIONS`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `asynchronous_requests` | `kmip_item_list` | *Asynchronous Request*, once for each request that matches. Items with tag `KMIP_TAG_ASYNCHRONOUS_REQUEST`. |

## What can go wrong

- **The connection is in 2.0**: the library refuses it before sending anything.
- **An empty list**: every result was collected, or the server does not keep them.

## Related

[Poll](poll.md), [Process](process.md), [Cancel](cancel.md).

<!-- /generated -->
