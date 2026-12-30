# Discover Versions, sent by the server (C)

<!-- generated: about -->

Part of the [C guide](../../../c-abi.md): [every operation](../../operations.md).

The library answers by itself with 3.0, 2.1 and 2.0, or with those of
the server's list that it has. There is nothing to write in the program,
unless it wants to say fewer: from 1.7.0 on a handler can answer.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Who sends it | The server; the client answers ([how](../../server-requests.md)) |
| Request | `kmip_discover_versions_request` |
| Response | `kmip_discover_versions_response` |

<!-- /generated -->

## Basic example

There is nothing to write: any program that listens answers it. The function
[`on_discover_versions`](../../server-requests.md#answering-discover-versions-and-set-endpoint-role)
of `kmip_handler` is to answer something else.

```c
static kmip_status serve(kmip_connection *connection, kmip_error **error)
{
    kmip_handler handler = KMIP_HANDLER_INIT; /* with your on_put and on_notify */
    uint32_t how = 0;
    /* Discover Versions is answered in here: 3.0, 2.1 and 2.0. */
    return kmip_connection_serve(connection, &handler, &how, error);
}
```

## Advanced example

Learns which version the server chose. After *Discover Versions* the server
sends its messages in one of the versions, and `on_message` is told the
version of every message, before the function that answers it. Use it to
know when no server needs an old version any more.

```c
static void note_version(void *user, uint32_t version)
{
    uint32_t *seen = user;
    *seen = version; /* of the last message */
}

static kmip_status serve_and_tell(kmip_connection *connection, kmip_error **error)
{
    uint32_t seen = 0;
    kmip_handler handler = KMIP_HANDLER_INIT; /* with your on_put and on_notify */
    handler.user = &seen;
    handler.on_message = note_version;
    uint32_t how = 0;
    kmip_status status = kmip_connection_serve(connection, &handler, &how, error);

    char *peer = kmip_connection_peer(connection);
    const char *name = kmip_version_name(seen);
    printf("%s: KMIP %s\n", peer != NULL ? peer : "?",
           seen != 0 && name != NULL ? name : "not known, no message came");
    kmip_string_free(peer);
    return status;
}
```

*Discover Versions* itself is a message too, in a version that the server chose
before it knew yours: what counts is the last one.

<!-- generated: reference -->

## What the server sends

| Field | Type | What it is |
|---|---|---|
| `protocol_versions` | `kmip_item_list` | *Protocol Version*: the versions the sender supports, the preferred one first. If empty, the receiver answers with all of its own. Items with tag `KMIP_TAG_PROTOCOL_VERSION`. |

## What the client answers

| Field | Type | What it is |
|---|---|---|
| `protocol_versions` | `kmip_item_list` | *Protocol Version*: the versions the receiver supports among those asked for, its preferred one first. Items with tag `KMIP_TAG_PROTOCOL_VERSION`. |

## What can go wrong

- **No version in common**: the answer is an empty list, and the server has nothing to go on with.
- **A handler that answers another version**, which the library does not speak or the server did not list: the server is told *General Failure*.

## Related

[Query](../query.md), [Put](../server/put.md).

<!-- /generated -->
