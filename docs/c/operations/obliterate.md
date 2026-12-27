# Obliterate (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

Where *Destroy* leaves the attributes as a record, this removes them
too: the server then answers *Object Not Found* to that identifier, and
another object may use it. It is new in KMIP 3.0.

> [!WARNING]
> **It cannot be undone, and leaves no record** of the object: what only that
> key could decrypt is lost.

| | |
|---|---|
| KMIP | 3.0 |
| Call | `kmip_obliterate` |
| Request | `kmip_obliterate_request` |
| Response | `kmip_obliterate_response` |

<!-- /generated -->

## Basic example

Removes an object and everything the server knows about it. The answer has
no fields: the status is all there is.

```c
kmip_obliterate_request request = KMIP_OBLITERATE_REQUEST_INIT;
request.unique_identifier.text = key;
kmip_obliterate_response answer = KMIP_OBLITERATE_RESPONSE_INIT;
if (kmip_obliterate(client, &request, &answer, &error) == KMIP_STATUS_OK) {
    printf("%s is gone\n", key);
}
kmip_response_free(&answer);
```

## Advanced example

Destroys a Deactivated key, removes its record, and checks that the server
does not know it any more. Use it when the names and dates of the object
must not stay in the server either.

```c
/* `gone` is true only if the server says that there is no such object. */
static kmip_status erase_for_good(kmip_client *client, const char *key, bool *gone,
                                  kmip_error **error)
{
    *gone = false;
    kmip_destroy_request destroy = KMIP_DESTROY_REQUEST_INIT;
    destroy.unique_identifier.text = key;
    kmip_destroy_response destroyed = KMIP_DESTROY_RESPONSE_INIT;
    kmip_status status = kmip_destroy(client, &destroy, &destroyed, error);
    kmip_response_free(&destroyed);

    if (status == KMIP_STATUS_OK) {
        kmip_obliterate_request obliterate = KMIP_OBLITERATE_REQUEST_INIT;
        obliterate.unique_identifier.text = key;
        kmip_obliterate_response removed = KMIP_OBLITERATE_RESPONSE_INIT;
        status = kmip_obliterate(client, &obliterate, &removed, error);
        kmip_response_free(&removed);
    }

    if (status == KMIP_STATUS_OK) {
        kmip_get_attribute_list_request look = KMIP_GET_ATTRIBUTE_LIST_REQUEST_INIT;
        look.unique_identifier.text = key;
        kmip_get_attribute_list_response found = KMIP_GET_ATTRIBUTE_LIST_RESPONSE_INIT;
        kmip_error *refused = NULL;
        if (kmip_get_attribute_list(client, &look, &found, &refused) == KMIP_STATUS_SERVER) {
            uint32_t reason = kmip_error_result_reason(refused);
            *gone = reason == KMIP_RESULT_REASON_OBJECT_NOT_FOUND ||
                    reason == KMIP_RESULT_REASON_ITEM_NOT_FOUND; /* some servers say this */
        }
        kmip_error_free(refused);
        kmip_response_free(&found);
    }
    return status;
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | **Required.** *Unique Identifier* of the object to obliterate. |

## The response

No fields.

## What can go wrong

- **The connection is in 2.0 or 2.1**: the library refuses it before sending anything.
- **The server refuses**: KMIP asks for a special permission, and Utimaco ESKM 8.54.9 denies the operation.

## Related

[Destroy](destroy.md), [Deactivate](deactivate.md).

<!-- /generated -->
