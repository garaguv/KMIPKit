# Deactivate (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

Makes the object Deactivated, with its *Deactivation Date* now. It may
have a *Deactivation Reason*. It is new in KMIP 3.0: in 2.0 and 2.1 the
same is done with *Revoke* and a reason that is not a compromise.

| | |
|---|---|
| KMIP | 3.0 |
| Call | `kmip_deactivate` |
| Request | `kmip_deactivate_request` |
| Response | `kmip_deactivate_response` |

<!-- /generated -->

## Basic example

Ends the use of a key that is no longer needed. Without a reason, the server
takes it as *Unspecified*.

```c
kmip_deactivate_request request = KMIP_DEACTIVATE_REQUEST_INIT;
request.unique_identifier.text = key;
kmip_deactivate_response deactivated = KMIP_DEACTIVATE_RESPONSE_INIT;
if (kmip_deactivate(client, &request, &deactivated, &error) == KMIP_STATUS_OK) {
    printf("%s is deactivated\n", deactivated.unique_identifier.text);
}
kmip_response_free(&deactivated);
```

## Advanced example

Deactivates a key and leaves the reason in the server, for whoever looks at
the key later. Then it reads the *State* to check that it changed.

```c
static kmip_status deactivate_because(kmip_client *client, const char *key, const char *message,
                                      kmip_error **error)
{
    kmip_item *reason = kmip_item_structure(KMIP_TAG_DEACTIVATION_REASON);
    bool built = kmip_item_add(reason,
                               kmip_item_enumeration(KMIP_TAG_DEACTIVATION_REASON_CODE,
                                                     KMIP_DEACTIVATION_REASON_CODE_UNSPECIFIED));
    built &= kmip_item_add(reason, kmip_item_text(KMIP_TAG_DEACTIVATION_MESSAGE, message));

    kmip_deactivate_request request = KMIP_DEACTIVATE_REQUEST_INIT;
    request.unique_identifier.text = key;
    request.deactivation_reason = reason;
    kmip_deactivate_response deactivated = KMIP_DEACTIVATE_RESPONSE_INIT;
    kmip_status status = KMIP_STATUS_INVALID_ARGUMENT;
    if (built) {
        status = kmip_deactivate(client, &request, &deactivated, error);
    }
    kmip_response_free(&deactivated);
    kmip_item_free(reason);
    if (status != KMIP_STATUS_OK) {
        return status;
    }

    kmip_item *wanted = kmip_item_attribute_reference(KMIP_TAG_STATE);
    const kmip_item *const references[] = {wanted};
    kmip_get_attributes_request get = KMIP_GET_ATTRIBUTES_REQUEST_INIT;
    get.unique_identifier.text = key;
    get.attribute_references.items = references;
    get.attribute_references.count = 1;
    kmip_get_attributes_response read = KMIP_GET_ATTRIBUTES_RESPONSE_INIT;
    status = kmip_get_attributes(client, &get, &read, error);
    uint32_t state = 0;
    if (status == KMIP_STATUS_OK &&
        kmip_item_get_enumeration(kmip_attributes_get(read.attributes, KMIP_TAG_STATE), &state)) {
        const char *shown = kmip_value_name(KMIP_TAG_STATE, state);
        printf("%s: %s\n", key, shown != NULL ? shown : "?"); /* Deactivated */
    }
    kmip_response_free(&read);
    kmip_item_free(wanted);
    return status;
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | **Required.** *Unique Identifier* of the object to deactivate. |
| `deactivation_reason` | `const kmip_item *` | *Deactivation Reason*. An item with tag `KMIP_TAG_DEACTIVATION_REASON`. |
| `deactivation_date` | `const int64_t *` | *Deactivation Date*: when the deactivation happened, in seconds since the Unix epoch. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the object. |

## What can go wrong

- **The connection is in 2.0 or 2.1**: the library refuses it before sending anything. Use *Revoke*.
- **There is no way back**: a deactivated object is not activated again.

## Related

[Revoke](revoke.md), [Destroy](destroy.md), [Activate](activate.md).

<!-- /generated -->
