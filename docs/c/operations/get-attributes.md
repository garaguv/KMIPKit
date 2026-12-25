# Get Attributes (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

With a list of attributes, it returns those the object has; without it,
all of them. An attribute the object does not have is missing from the
answer, and that is not an error.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `kmip_get_attributes` |
| Request | `kmip_get_attributes_request` |
| Response | `kmip_get_attributes_response` |

<!-- /generated -->

## Basic example

Reads two attributes of a key by their tags.

```c
kmip_item *state = kmip_item_attribute_reference(KMIP_TAG_STATE);
kmip_item *length = kmip_item_attribute_reference(KMIP_TAG_CRYPTOGRAPHIC_LENGTH);
const kmip_item *const wanted[] = {state, length};

kmip_get_attributes_request request = KMIP_GET_ATTRIBUTES_REQUEST_INIT;
request.unique_identifier.text = key;
request.attribute_references.items = wanted;
request.attribute_references.count = 2;
kmip_get_attributes_response read = KMIP_GET_ATTRIBUTES_RESPONSE_INIT;
if (kmip_get_attributes(client, &request, &read, &error) == KMIP_STATUS_OK) {
    uint32_t value = 0;
    int32_t bits = 0;
    /* Each getter returns false if the attribute is missing. */
    if (kmip_item_get_enumeration(kmip_attributes_get(read.attributes, KMIP_TAG_STATE), &value)) {
        printf("active: %s\n", value == KMIP_STATE_ACTIVE ? "yes" : "no");
    }
    if (kmip_item_get_integer(
            kmip_attributes_get(read.attributes, KMIP_TAG_CRYPTOGRAPHIC_LENGTH), &bits)) {
        printf("%d bits\n", (int)bits);
    }
}
kmip_response_free(&read);
kmip_item_free(state);
kmip_item_free(length);
```

## Advanced example

Prints every attribute of an object, for a report or to find out what a
server keeps. After that, it reads one attribute of a vendor, which is named
by the vendor and a text because KMIP has no tag for it.

```c
static kmip_status print_attributes(kmip_client *client, const char *id, kmip_error **error)
{
    kmip_get_attributes_request all = KMIP_GET_ATTRIBUTES_REQUEST_INIT;
    all.unique_identifier.text = id; /* no list: every attribute */
    kmip_get_attributes_response read = KMIP_GET_ATTRIBUTES_RESPONSE_INIT;
    kmip_status status = kmip_get_attributes(client, &all, &read, error);
    for (size_t i = 0; i < kmip_attributes_count(read.attributes); i++) {
        /* Names instead of numbers, whatever the type of the attribute. */
        char *text = kmip_item_describe(kmip_attributes_at(read.attributes, i));
        printf("%s\n", text != NULL ? text : "?");
        kmip_string_free(text);
    }
    kmip_response_free(&read);
    return status;
}

static kmip_status print_vendor_attribute(kmip_client *client, const char *id, const char *vendor,
                                          const char *name, kmip_error **error)
{
    kmip_item *reference = kmip_item_structure(KMIP_TAG_ATTRIBUTE_REFERENCE);
    kmip_item_add(reference, kmip_item_text(KMIP_TAG_VENDOR_IDENTIFICATION, vendor));
    kmip_item_add(reference, kmip_item_text(KMIP_TAG_ATTRIBUTE_NAME, name));
    const kmip_item *const wanted[] = {reference};

    kmip_get_attributes_request request = KMIP_GET_ATTRIBUTES_REQUEST_INIT;
    request.unique_identifier.text = id;
    request.attribute_references.items = wanted;
    request.attribute_references.count = 1;
    kmip_get_attributes_response read = KMIP_GET_ATTRIBUTES_RESPONSE_INIT;
    kmip_status status = kmip_get_attributes(client, &request, &read, error);
    if (status == KMIP_STATUS_OK) {
        /* Null all the way if the object does not have it. */
        const kmip_item *found = kmip_attributes_get(read.attributes, KMIP_TAG_ATTRIBUTE);
        char *value = kmip_item_copy_text(kmip_item_child(found, KMIP_TAG_ATTRIBUTE_VALUE));
        printf("%s: %s\n", name, value != NULL ? value : "not there, or not a text");
        kmip_string_free(value);
    }
    kmip_response_free(&read);
    kmip_item_free(reference);
    return status;
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the object whose attributes are wanted. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `attribute_references` | `kmip_item_list` | *Attribute Reference*: the attributes wanted; all of them if empty. Items with tag `KMIP_TAG_ATTRIBUTE_REFERENCE`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the object. |
| `attributes` | `const kmip_attributes *` | *Attributes*: those of the requested attributes that the object has. |

## What can go wrong

- **An attribute is missing**: the object does not have it, or the server does not support it. The answer is the same.
- **The server sends one that cannot be read**: Cosmian KMS 5.30.0 and Utimaco ESKM 8.54.9 write some attributes otherwise than KMIP defines them. The library can keep them apart instead of failing (the setting *unreadable attributes*).

## Related

[Get Attribute List](get-attribute-list.md), [Locate](locate.md), [Set Attribute](set-attribute.md), [Get](get.md).

<!-- /generated -->
