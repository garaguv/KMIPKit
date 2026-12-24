# Discover Versions (C#)

<!-- generated: about -->

Part of the [C# guide](../../csharp.md): [every operation](../operations.md).

The answer has them from the one it prefers to the one it likes least.
The library sends it by itself when it connects without a version fixed,
to choose one; a program needs it only to show them.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.DiscoverVersions` |
| Request | `DiscoverVersionsRequest` |
| Response | `DiscoverVersionsResponse` |

<!-- /generated -->

## Basic example

Prints the KMIP versions the server speaks, the one it prefers first.

```csharp
DiscoverVersionsResponse answer = client.DiscoverVersions(new DiscoverVersionsRequest());
foreach (Item item in answer.ProtocolVersions ?? [])
{
    if (item.ProtocolVersionValue() is ProtocolVersion version)
    {
        Console.WriteLine($"KMIP {version}");
    }
}
```

## Advanced example

A program that was tested with two versions only, and prefers one of them.
It gives the server its list; the answer has the ones both speak.

```csharp
static KmipVersion? Common(Client client)
{
    static Item VersionItem(int major, int minor) => Item.Structure(Tag.ProtocolVersion,
        Item.Integer(Tag.ProtocolVersionMajor, major),
        Item.Integer(Tag.ProtocolVersionMinor, minor));

    IReadOnlyList<Item> accepted = [VersionItem(2, 1), VersionItem(2, 0)]; // the preferred one first
    var both = new HashSet<ProtocolVersion>();
    foreach (Item item in client.DiscoverVersions(
        new DiscoverVersionsRequest().WithProtocolVersions(accepted)).ProtocolVersions ?? [])
    {
        if (item.ProtocolVersionValue() is ProtocolVersion version)
        {
            both.Add(version);
        }
    }
    if (both.Contains(new ProtocolVersion(2, 1))) return KmipVersion.V2_1;
    if (both.Contains(new ProtocolVersion(2, 0))) return KmipVersion.V2_0;
    return null;                                  // nothing in common
}
```

The library does this by itself when it connects. To limit the versions of a
connection, give them to the options:
`options.WithVersions(KmipVersion.V2_1, KmipVersion.V2_0)`.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `ProtocolVersions` | `IReadOnlyList<Item>?` | *Protocol Version*: the versions the sender supports, the preferred one first. If empty, the receiver answers with all of its own. Items with tag `Tag.ProtocolVersion`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `ProtocolVersions` | `IReadOnlyList<Item>?` | *Protocol Version*: the versions the receiver supports among those asked for, its preferred one first. Items with tag `Tag.ProtocolVersion`. |

## What can go wrong

- **An empty list**: the server has none of the versions the request named.

## Related

[Query](query.md), [Ping](ping.md).

<!-- /generated -->
