# Locate (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

The server answers with the identifiers of the objects that have every
attribute given, the newest first. With no attributes, it answers with
every object this client may see.

Two values of the same date attribute are a range. A *Cryptographic
Usage Mask* matches the objects that have at least those uses.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `kmip_locate` |
| Request | `kmip_locate_request` |
| Response | `kmip_locate_response` |

<!-- /generated -->

## Basic example

Finds objects by name. No object found is not an error: the list is empty.

```c
kmip_attributes *wanted = kmip_attributes_new();
bool built =
    kmip_attributes_add_name(wanted, "payments-2027", KMIP_NAME_TYPE_UNINTERPRETED_TEXT_STRING);

kmip_locate_request request = KMIP_LOCATE_REQUEST_INIT;
request.attributes = wanted;
kmip_locate_response found = KMIP_LOCATE_RESPONSE_INIT;
if (built && kmip_locate(client, &request, &found, &error) == KMIP_STATUS_OK) {
    for (size_t i = 0; i < found.unique_identifiers.count; i++) {
        printf("%s\n", found.unique_identifiers.items[i].text);
    }
}
kmip_response_free(&found);
kmip_attributes_free(wanted);
```

A *Locate* with one attribute less finds more objects, and one without any
attribute finds every object. So what `kmip_attributes_add_*` cannot add (a text
that is null or not UTF-8, a null item) is never left out in silence: it returns
`false`, and a *Locate* with that list fails before it is sent
([attributes](../messages.md#attributes)).

## Advanced example

Lists the Active AES keys made between two dates, a hundred at a time. Use
pages when there may be more objects than the server returns at once.

```c
/* `from` and `until` are seconds since 1970-01-01 UTC. */
static kmip_status list_active_aes_keys(kmip_client *client, int64_t from, int64_t until,
                                        kmip_error **error)
{
    kmip_attributes *wanted = kmip_attributes_new();
    bool built = kmip_attributes_add_enumeration(wanted, KMIP_TAG_OBJECT_TYPE,
                                                 KMIP_OBJECT_TYPE_SYMMETRIC_KEY);
    built &= kmip_attributes_add_enumeration(wanted, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                             KMIP_CRYPTOGRAPHIC_ALGORITHM_AES);
    built &= kmip_attributes_add_enumeration(wanted, KMIP_TAG_STATE, KMIP_STATE_ACTIVE);
    /* The same date twice is a range. */
    built &= kmip_attributes_add_date_time(wanted, KMIP_TAG_INITIAL_DATE, from);
    built &= kmip_attributes_add_date_time(wanted, KMIP_TAG_INITIAL_DATE, until);
    if (!built) {
        kmip_attributes_free(wanted);
        return KMIP_STATUS_INVALID_ARGUMENT;
    }

    const int32_t page = 100;
    int32_t offset = 0;
    kmip_locate_request request = KMIP_LOCATE_REQUEST_INIT;
    request.attributes = wanted;
    request.maximum_items = &page;
    request.offset_items = &offset; /* read on each call */

    kmip_status status;
    size_t count;
    do {
        kmip_locate_response found = KMIP_LOCATE_RESPONSE_INIT;
        status = kmip_locate(client, &request, &found, error);
        count = status == KMIP_STATUS_OK ? found.unique_identifiers.count : 0;
        for (size_t i = 0; i < count; i++) {
            printf("%s\n", found.unique_identifiers.items[i].text);
        }
        offset += (int32_t)count;
        kmip_response_free(&found);
    } while (count > 0);

    kmip_attributes_free(wanted);
    return status;
}
```

A key made while the loop runs moves the others one place, because the
newest comes first: one of them may then appear twice.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `maximum_items` | `const int32_t *` | *Maximum Items*: return at most this many identifiers. |
| `offset_items` | `const int32_t *` | *Offset Items*: skip this many matches first. |
| `storage_status_mask` | `const uint32_t *` | *Storage Status Mask*: search online objects, archived ones, destroyed ones or any combination (online only, if absent). |
| `object_group_member` | `uint32_t` | *Object Group Member*: which members of an object group to return. KMIP 2.x. Values of `ObjectGroupMember`; 0 if absent. |
| `object_class_mask` | `const uint32_t *` | *Object Class Mask*: which classes of object to search (user objects only, if absent). KMIP 3.0. |
| `attributes` | `const kmip_attributes *` | *Attributes* an object must have to match; all objects match if empty. |

## The response

| Field | Type | What it is |
|---|---|---|
| `located_items` | `const int32_t *` | *Located Items*: how many objects match in total, which may be more than those returned. |
| `unique_identifiers` | `kmip_id_list` | *Unique Identifier* of each object found. |

## What can go wrong

- **Nothing found is not an error**: the answer is an empty list.
- **Not all of them**: the server may limit how many it returns. Ask for pages, with *Maximum Items* and *Offset Items*.
- **Destroyed and archived objects do not appear** unless the *Storage Status Mask* asks for them.
- **An attribute the server ignores** finds more objects than it should: check what is found before destroying it.

## Related

[Get Attributes](get-attributes.md), [Get](get.md), [Destroy](destroy.md).

<!-- /generated -->
