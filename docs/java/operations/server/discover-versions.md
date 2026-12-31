# Discover Versions, sent by the server (Java)

<!-- generated: about -->

Part of the [Java guide](../../../java.md): [every operation](../../operations.md).

The library answers by itself with 3.0, 2.1 and 2.0, or with those of
the server's list that it has. There is nothing to write in the program,
unless it wants to say fewer: from 2.0.0 on a handler can answer.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Who sends it | The server; the client answers ([how](../../server-requests.md)) |
| Request | `DiscoverVersionsRequest` |
| Response | `DiscoverVersionsResponse` |

<!-- /generated -->

## Basic example

There is nothing to write. Every handler answers, also one that sets no
function.

```java
Handler defaults = new Handler();
ServeEnd end = client.serve(defaults);            // a Discover Versions is answered here
System.out.println("the connection ended: " + end);
```

## Advanced example

Shows what the library answers, without a server: the program plays its
part. This is useful in a test. `Client.over` sends the request to a
function, and the function gives it to the handler.

```java
static List<ProtocolVersion> answered(Handler handler, List<ProtocolVersion> asked) {
    Transport toTheHandler = request -> Kmip.respond(handler, request).reply();
    try (Client server = Client.over(toTheHandler, KmipVersion.V2_1)) {
        DiscoverVersionsResponse answer = server.discoverVersions(new DiscoverVersionsRequest()
            .protocolVersions(asked.stream().map(ProtocolVersion::item).toList()));
        return ProtocolVersion.all(answer.protocolVersions());
    }
}

static void show() {
    Handler handler = new Handler();
    System.out.println(answered(handler, List.of()));                             // 3.0, 2.1 and 2.0
    System.out.println(answered(handler, List.of(new ProtocolVersion(2, 1))));    // 2.1
    System.out.println(answered(handler, List.of(new ProtocolVersion(1, 4))));    // none
}
```

The version the server uses in each message is told to
[`onMessage`](../../server-requests.md#what-a-handlers-function-does), before the
functions for its requests; it is also the second argument of `onQuery`.

<!-- generated: reference -->

## What the server sends

| Field | Type | What it is |
|---|---|---|
| `protocolVersions` | `List<Item>` | *Protocol Version*: the versions the sender supports, the preferred one first. If empty, the receiver answers with all of its own. Items with tag `Tag.PROTOCOL_VERSION`. |

## What the client answers

| Field | Type | What it is |
|---|---|---|
| `protocolVersions` | `List<Item>` | *Protocol Version*: the versions the receiver supports among those asked for, its preferred one first. Items with tag `Tag.PROTOCOL_VERSION`. |

## What can go wrong

- **No version in common**: the answer is an empty list, and the server has nothing to go on with.
- **A handler that answers another version**, which the library does not speak or the server did not list: the server is told *General Failure*.

## Related

[Query](../query.md), [Put](../server/put.md).

<!-- /generated -->
