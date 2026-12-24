# Get Attribute List (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

The names alone. To know the values too, *Get Attributes* without a list
does both in one request.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `kmip_get_attribute_list` |
| Request | `kmip_get_attribute_list_request` |
| Response | `kmip_get_attribute_list_response` |

<!-- /generated -->

## Basic example

Prints the name of every attribute the object has. An attribute of KMIP comes
as its tag; one of a vendor, as a structure with its name.

```c
kmip_get_attribute_list_request request = KMIP_GET_ATTRIBUTE_LIST_REQUEST_INIT;
request.unique_identifier.text = key;
kmip_get_attribute_list_response list = KMIP_GET_ATTRIBUTE_LIST_RESPONSE_INIT;
if (kmip_get_attribute_list(client, &request, &list, &error) == KMIP_STATUS_OK) {
    for (size_t i = 0; i < list.attribute_references.count; i++) {
        const kmip_item *reference = list.attribute_references.items[i];
        uint32_t tag = 0;
        if (kmip_item_get_enumeration(reference, &tag)) {
            const char *name = kmip_tag_name(tag);
            printf("%s\n", name != NULL ? name : "unknown");
        } else {
            char *name = kmip_item_copy_text(kmip_item_child(reference, KMIP_TAG_ATTRIBUTE_NAME));
            printf("%s, of a vendor\n", name != NULL ? name : "unknown");
            kmip_string_free(name);
        }
    }
}
kmip_response_free(&list);
```

## Advanced example

Gives a key a *Contact Information* only if it does not have one, so that
what somebody else wrote is never replaced.

```c
static kmip_status add_contact_if_missing(kmip_client *client, const char *key,
                                          const char *contact, kmip_error **error)
{
    kmip_get_attribute_list_request ask = KMIP_GET_ATTRIBUTE_LIST_REQUEST_INIT;
    ask.unique_identifier.text = key;
    kmip_get_attribute_list_response list = KMIP_GET_ATTRIBUTE_LIST_RESPONSE_INIT;
    kmip_status status = kmip_get_attribute_list(client, &ask, &list, error);
    bool has_it = false;
    if (status == KMIP_STATUS_OK) {
        for (size_t i = 0; i < list.attribute_references.count; i++) {
            uint32_t tag = 0;
            has_it = has_it ||
                     (kmip_item_get_enumeration(list.attribute_references.items[i], &tag) &&
                      tag == KMIP_TAG_CONTACT_INFORMATION);
        }
    }
    kmip_response_free(&list);
    if (status != KMIP_STATUS_OK || has_it) {
        return status;
    }

    kmip_item *attribute = kmip_item_text(KMIP_TAG_CONTACT_INFORMATION, contact);
    kmip_add_attribute_request add = KMIP_ADD_ATTRIBUTE_REQUEST_INIT;
    add.unique_identifier.text = key;
    add.new_attribute = attribute;
    kmip_add_attribute_response added = KMIP_ADD_ATTRIBUTE_RESPONSE_INIT;
    status = kmip_add_attribute(client, &add, &added, error);
    kmip_response_free(&added);
    kmip_item_free(attribute);
    return status;
}
```

It uses *Add Attribute*, not *Set Attribute*: if another program adds one in
between, *Add Attribute* does not change it.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the object whose attributes are listed. Absent, only in KMIP 2.x, means the ID Placeholder. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the object. |
| `attribute_references` | `kmip_item_list` | *Attribute Reference*: the attributes the object has. Items with tag `KMIP_TAG_ATTRIBUTE_REFERENCE`. |

## What can go wrong

- **An attribute of a vendor** comes as a reference with the vendor's name, not as one of KMIP's.

## Related

[Get Attributes](get-attributes.md).

<!-- /generated -->
