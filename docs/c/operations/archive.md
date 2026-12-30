# Archive (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

The client says that, for its part, the object need not be at hand. When
it is moved, and where, is the server's decision. An archived object
is brought back with *Recover* before it is used.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `kmip_archive` |
| Request | `kmip_archive_request` |
| Response | `kmip_archive_response` |

<!-- /generated -->

## Basic example

Tells the server that a key does not have to be at hand any more.

```c
kmip_archive_request request = KMIP_ARCHIVE_REQUEST_INIT;
request.unique_identifier.text = key;
kmip_archive_response archived = KMIP_ARCHIVE_RESPONSE_INIT;
if (kmip_archive(client, &request, &archived, &error) == KMIP_STATUS_OK) {
    printf("%s may be archived\n", archived.unique_identifier.text);
}
kmip_response_free(&archived);
```

## Advanced example

Lists the symmetric keys that are in the archive, for example to find one
that has to be brought back. *Locate* does not show them unless the *Storage
Status Mask* asks for them.

```c
static kmip_status list_archived_keys(kmip_client *client, kmip_error **error)
{
    kmip_attributes *wanted = kmip_attributes_new();
    bool built = kmip_attributes_add_enumeration(wanted, KMIP_TAG_OBJECT_TYPE,
                                                 KMIP_OBJECT_TYPE_SYMMETRIC_KEY);

    /* Only the archive. Add ON_LINE_STORAGE to the mask for both. */
    const uint32_t where = KMIP_STORAGE_STATUS_MASK_ARCHIVAL_STORAGE;
    kmip_locate_request request = KMIP_LOCATE_REQUEST_INIT;
    request.attributes = wanted;
    request.storage_status_mask = &where;
    kmip_locate_response found = KMIP_LOCATE_RESPONSE_INIT;
    kmip_status status =
        built ? kmip_locate(client, &request, &found, error) : KMIP_STATUS_INVALID_ARGUMENT;
    if (status == KMIP_STATUS_OK) {
        printf("%zu archived\n", found.unique_identifiers.count);
        for (size_t i = 0; i < found.unique_identifiers.count; i++) {
            printf("%s\n", found.unique_identifiers.items[i].text);
        }
    }
    kmip_response_free(&found);
    kmip_attributes_free(wanted);
    return status;
}
```

A key that was archived a moment ago may not be in the list yet: the server
decides when it moves it.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the object to archive. Absent, only in KMIP 2.x, means the ID Placeholder. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the object. |

## What can go wrong

- **Nothing seems to change**: the server may archive it later, or never.
- **Later operations fail**: an archived object is not found by *Locate*, unless asked for, nor returned by *Get*.
- **Not every server has it**: Eviden KMS (formerly Cosmian KMS) 5.30.0 does not. *Query* lists the operations of a server.

## Related

[Recover](recover.md), [Locate](locate.md), [Destroy](destroy.md).

<!-- /generated -->
