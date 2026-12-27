# Add Attribute (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

For an attribute that may have several values (a *Name*, a *Link*), it
adds another and leaves the others. For one that has a single value, it
sets it, if the object has none. It never changes an existing value.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `kmip_add_attribute` |
| Request | `kmip_add_attribute_request` |
| Response | `kmip_add_attribute_response` |

<!-- /generated -->

## Basic example

Gives a key a second name. The first one stays. `kmip_item_name` makes the
*Name* in the form that the KMIP version of the connection has.

```c
kmip_item *name = kmip_item_name("payments-backup");
kmip_add_attribute_request request = KMIP_ADD_ATTRIBUTE_REQUEST_INIT;
request.unique_identifier.text = key;
request.new_attribute = name;
kmip_add_attribute_response added = KMIP_ADD_ATTRIBUTE_RESPONSE_INIT;
if (kmip_add_attribute(client, &request, &added, &error) == KMIP_STATUS_OK) {
    printf("%s has another name\n", added.unique_identifier.text);
}
kmip_response_free(&added);
kmip_item_free(name);
```

## Advanced example

Keeps with the key something KMIP has no attribute for, here the number of a
ticket. An attribute of your own has a *Vendor Identification*, which says
whose it is, a name and a value.

```c
static kmip_status note_ticket(kmip_client *client, const char *key, const char *ticket,
                               kmip_error **error)
{
    /* The value may have any type: a text, a number, a date... */
    kmip_item *attribute = kmip_item_vendor_attribute(
        "example.com", "ticket", kmip_item_text(KMIP_TAG_ATTRIBUTE_VALUE, ticket));

    kmip_add_attribute_request request = KMIP_ADD_ATTRIBUTE_REQUEST_INIT;
    request.unique_identifier.text = key;
    request.new_attribute = attribute;
    kmip_add_attribute_response added = KMIP_ADD_ATTRIBUTE_RESPONSE_INIT;
    kmip_status status = KMIP_STATUS_INVALID_ARGUMENT;
    if (attribute != NULL) {
        status = kmip_add_attribute(client, &request, &added, error);
    }
    if (status == KMIP_STATUS_OK) {
        printf("ticket %s noted in %s\n", ticket, added.unique_identifier.text);
    }
    kmip_response_free(&added);
    kmip_item_free(attribute);
    return status;
}
```

[Get Attributes](get-attributes.md) reads it back by the vendor and the
name. KMIP reserves the vendors `x` and `y`: use a name of your own.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the object to add the attribute to. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `new_attribute` | `const kmip_item *` | **Required.** *New Attribute*: the attribute to add. The item of one attribute. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the object. |

## What can go wrong

- **The object already has it**: use *Set Attribute* or *Modify Attribute*.
- **The attribute is read-only**: the server sets it (dates, *State*, *Digest*...).

## Related

[Set Attribute](set-attribute.md), [Modify Attribute](modify-attribute.md), [Delete Attribute](delete-attribute.md), [Get Attributes](get-attributes.md).

<!-- /generated -->
