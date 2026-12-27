# Discover Versions (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

The answer has them from the one it prefers to the one it likes least.
The library sends it by itself when it connects without a version fixed,
to choose one; a program needs it only to show them.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.discoverVersions` |
| Request | `DiscoverVersionsRequest` |
| Response | `DiscoverVersionsResponse` |

<!-- /generated -->

## Basic example

Prints the KMIP versions the server speaks, the one it prefers first.

```java
DiscoverVersionsResponse answer = client.discoverVersions(new DiscoverVersionsRequest());
for (ProtocolVersion version : ProtocolVersion.all(answer.protocolVersions())) {
    System.out.println("KMIP " + version);
}
```

## Advanced example

A program that was tested with two versions only, and prefers one of them.
It gives the server its list; the answer has the ones both speak.

```java
static Optional<KmipVersion> common(Client client) {
    List<Item> accepted = List.of(
        ProtocolVersion.of(KmipVersion.V2_1).item(),      // the preferred one first
        ProtocolVersion.of(KmipVersion.V2_0).item());
    List<ProtocolVersion> both = ProtocolVersion.all(client.discoverVersions(
        new DiscoverVersionsRequest().protocolVersions(accepted)).protocolVersions());
    for (Item item : accepted) {
        ProtocolVersion version = ProtocolVersion.of(item);
        if (both.contains(version)) {
            return version.kmipVersion();
        }
    }
    return Optional.empty();                      // nothing in common
}
```

The library agrees on a version by itself when it connects, but by the server's
order: the first of the server's list that the options allow. To limit the
versions of a connection, give them to the options:
`options.versions(KmipVersion.V2_1, KmipVersion.V2_0)`; their order does not count. To have
the one the program prefers, give that one alone: `options.versions(KmipVersion.V2_1)`.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `protocolVersions` | `List<Item>` | *Protocol Version*: the versions the sender supports, the preferred one first. If empty, the receiver answers with all of its own. Items with tag `Tag.PROTOCOL_VERSION`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `protocolVersions` | `List<Item>` | *Protocol Version*: the versions the receiver supports among those asked for, its preferred one first. Items with tag `Tag.PROTOCOL_VERSION`. |

## What can go wrong

- **An empty list**: the server has none of the versions the request named.

## Related

[Query](query.md), [Ping](ping.md).

<!-- /generated -->
