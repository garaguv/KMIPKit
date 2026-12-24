# Delete Attribute (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

An attribute is named by its value, which removes that value alone, or
by its reference, which removes it whole.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `kmip_delete_attribute` |
| Request | `kmip_delete_attribute_request` |
| Response | `kmip_delete_attribute_response` |

<!-- /generated -->

## Basic example

Removes the *Contact Information* of a key, named by its reference. For an
attribute with several values, this removes all of them.

```c
kmip_item *contact = kmip_item_attribute_reference(KMIP_TAG_CONTACT_INFORMATION);
kmip_delete_attribute_request request = KMIP_DELETE_ATTRIBUTE_REQUEST_INIT;
request.unique_identifier.text = key;
request.attribute_reference = contact;
kmip_delete_attribute_response deleted = KMIP_DELETE_ATTRIBUTE_RESPONSE_INIT;
if (kmip_delete_attribute(client, &request, &deleted, &error) == KMIP_STATUS_OK) {
    printf("%s has no contact\n", deleted.unique_identifier.text);
}
kmip_response_free(&deleted);
kmip_item_free(contact);
```

## Advanced example

Takes one name off a key and leaves the others, for example when no program
uses the old name any more. A name that is already gone is not a problem
here, so that the function can be called twice.

```c
static kmip_status drop_name(kmip_client *client, const char *key, const char *name,
                             kmip_error **error)
{
    kmip_item *current = kmip_item_name(name); /* the value: only this one goes */
    kmip_delete_attribute_request request = KMIP_DELETE_ATTRIBUTE_REQUEST_INIT;
    request.unique_identifier.text = key;
    request.current_attribute = current;
    kmip_error *refused = NULL;
    kmip_delete_attribute_response deleted = KMIP_DELETE_ATTRIBUTE_RESPONSE_INIT;
    kmip_status status = kmip_delete_attribute(client, &request, &deleted, &refused);
    kmip_response_free(&deleted);
    kmip_item_free(current);

    uint32_t reason = kmip_error_result_reason(refused); /* 0 if it worked */
    if (reason == KMIP_RESULT_REASON_ATTRIBUTE_NOT_FOUND ||
        reason == KMIP_RESULT_REASON_ATTRIBUTE_INSTANCE_NOT_FOUND) {
        kmip_error_free(refused);
        refused = NULL;
        status = KMIP_STATUS_OK;
    }
    if (error != NULL) {
        *error = refused;
    } else {
        kmip_error_free(refused);
    }
    return status;
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the object to delete the attribute from. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `current_attribute` | `const kmip_item *` | *Current Attribute*: the attribute and value to delete. The item of one attribute. |
| `attribute_reference` | `const kmip_item *` | *Attribute Reference*: the attribute to delete, with all its values. An item with tag `KMIP_TAG_ATTRIBUTE_REFERENCE`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the object. |

## What can go wrong

- **The object does not have it**: it is an error, not a success.
- **Every object needs it**: what KMIP requires of an object (its *State*, its *Object Type*...) is not removed.

## Related

[Add Attribute](add-attribute.md), [Modify Attribute](modify-attribute.md), [Get Attributes](get-attributes.md).

<!-- /generated -->
