# Create Group (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

An object that others join with a *Group Link*. It is new in KMIP 3.0,
where it takes the place of the *Object Group* attribute of 2.0 and 2.1.

| | |
|---|---|
| KMIP | 3.0 |
| Call | `kmip_create_group` |
| Request | `kmip_create_group_request` |
| Response | `kmip_create_group_response` |

<!-- /generated -->

## Basic example

Makes a group with a name.

```c
kmip_attributes *attributes = kmip_attributes_new();
kmip_attributes_add_name(attributes, "payments", KMIP_NAME_TYPE_UNINTERPRETED_TEXT_STRING);
kmip_create_group_request request = KMIP_CREATE_GROUP_REQUEST_INIT;
request.attributes = attributes;
kmip_create_group_response created = KMIP_CREATE_GROUP_RESPONSE_INIT;
if (kmip_create_group(client, &request, &created, &error) == KMIP_STATUS_OK) {
    printf("the group is %s\n", created.unique_identifier.text);
}
kmip_response_free(&created);
kmip_attributes_free(attributes);
```

## Advanced example

Puts in the group a key that already exists, and lists who is in it. The
membership is in the member, as a *Group Link* to the group: the group itself
has no list.

```c
static kmip_status add_to_group(kmip_client *client, const char *group, const char *key,
                                kmip_error **error)
{
    kmip_item *link = kmip_item_reference(KMIP_TAG_GROUP_LINK, group);
    kmip_add_attribute_request request = KMIP_ADD_ATTRIBUTE_REQUEST_INIT;
    request.unique_identifier.text = key;
    request.new_attribute = link; /* an object may be in several groups */
    kmip_add_attribute_response added = KMIP_ADD_ATTRIBUTE_RESPONSE_INIT;
    kmip_status status = kmip_add_attribute(client, &request, &added, error);
    kmip_response_free(&added);
    kmip_item_free(link);
    return status;
}

static kmip_status print_members(kmip_client *client, const char *group, kmip_error **error)
{
    kmip_attributes *wanted = kmip_attributes_new();
    if (!kmip_attributes_add_item(wanted, kmip_item_reference(KMIP_TAG_GROUP_LINK, group))) {
        kmip_attributes_free(wanted); /* without the group, Locate finds every object */
        return KMIP_STATUS_INVALID_ARGUMENT;
    }
    kmip_locate_request request = KMIP_LOCATE_REQUEST_INIT;
    request.attributes = wanted;
    kmip_locate_response found = KMIP_LOCATE_RESPONSE_INIT;
    kmip_status status = kmip_locate(client, &request, &found, error);
    for (size_t i = 0; i < found.unique_identifiers.count; i++) {
        printf("%s\n", found.unique_identifiers.items[i].text);
    }
    kmip_response_free(&found);
    kmip_attributes_free(wanted);
    return status;
}
```

A new key can be in the group from the start: give the same *Group Link* in
the attributes of [Create](create.md).

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `attributes` | `const kmip_attributes *` | *Attributes* of the new object. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the new object. |

## What can go wrong

- **The connection is in 2.0 or 2.1**: the library refuses it before sending anything. There, give the objects an *Object Group*.
- **The server refuses**: making groups may be for administrators.

## Related

[Create User](create-user.md), [Create Credential](create-credential.md), [Add Attribute](add-attribute.md).

<!-- /generated -->
