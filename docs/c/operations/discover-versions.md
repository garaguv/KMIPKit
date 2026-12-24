# Discover Versions (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

The answer has them from the one it prefers to the one it likes least.
The library sends it by itself when it connects without a version fixed,
to choose one; a program needs it only to show them.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `kmip_discover_versions` |
| Request | `kmip_discover_versions_request` |
| Response | `kmip_discover_versions_response` |

<!-- /generated -->

## Basic example

Prints the versions of KMIP that the server has, its preferred one first.

```c
kmip_discover_versions_request request = KMIP_DISCOVER_VERSIONS_REQUEST_INIT;
kmip_discover_versions_response answer = KMIP_DISCOVER_VERSIONS_RESPONSE_INIT;
if (kmip_discover_versions(client, &request, &answer, &error) == KMIP_STATUS_OK) {
    for (size_t i = 0; i < answer.protocol_versions.count; i++) {
        uint32_t version = 0;
        if (kmip_item_get_protocol_version(answer.protocol_versions.items[i], &version)) {
            printf("KMIP %u.%u\n", (unsigned)(version >> 8), (unsigned)(version & 0xFF));
        }
    }
}
kmip_response_free(&answer);
```

## Advanced example

Sends the versions that this program accepts, and takes the first one that
both ends have. Use it to say clearly why a server does not serve, before
the program starts.

```c
static kmip_item *protocol_version(int32_t major, int32_t minor)
{
    kmip_item *version = kmip_item_structure(KMIP_TAG_PROTOCOL_VERSION);
    kmip_item_add(version, kmip_item_integer(KMIP_TAG_PROTOCOL_VERSION_MAJOR, major));
    kmip_item_add(version, kmip_item_integer(KMIP_TAG_PROTOCOL_VERSION_MINOR, minor));
    return version;
}

/* `chosen` receives a KMIP_VERSION_*, or 0 if there is none in common. */
static kmip_status choose_version(kmip_client *client, uint32_t *chosen, kmip_error **error)
{
    kmip_item *newest = protocol_version(3, 0);
    kmip_item *other = protocol_version(2, 1);
    const kmip_item *const accepted[] = {newest, other}; /* the preferred one first */
    kmip_discover_versions_request request = KMIP_DISCOVER_VERSIONS_REQUEST_INIT;
    request.protocol_versions.items = accepted;
    request.protocol_versions.count = 2;
    kmip_discover_versions_response answer = KMIP_DISCOVER_VERSIONS_RESPONSE_INIT;
    kmip_status status = kmip_discover_versions(client, &request, &answer, error);

    *chosen = 0;
    if (status == KMIP_STATUS_OK && answer.protocol_versions.count > 0) {
        kmip_item_get_protocol_version(answer.protocol_versions.items[0], chosen);
    }
    if (status == KMIP_STATUS_OK && *chosen == 0) {
        fprintf(stderr, "the server has neither KMIP 3.0 nor 2.1\n");
    }
    kmip_response_free(&answer);
    kmip_item_free(newest);
    kmip_item_free(other);
    return status;
}
```

To use the version, give it in `versions` of the options when connecting
([connecting](../connecting.md)).

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `protocol_versions` | `kmip_item_list` | *Protocol Version*: the versions the sender supports, the preferred one first. If empty, the receiver answers with all of its own. Items with tag `KMIP_TAG_PROTOCOL_VERSION`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `protocol_versions` | `kmip_item_list` | *Protocol Version*: the versions the receiver supports among those asked for, its preferred one first. Items with tag `KMIP_TAG_PROTOCOL_VERSION`. |

## What can go wrong

- **An empty list**: the server has none of the versions the request named.

## Related

[Query](query.md), [Ping](ping.md).

<!-- /generated -->
