# Discover Versions (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

The answer has them from the one it prefers to the one it likes least.
The library sends it by itself when it connects without a version fixed,
to choose one; a program needs it only to show them.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.discover_versions` |
| Request | `DiscoverVersionsRequest` |
| Response | `DiscoverVersionsResponse` |

<!-- /generated -->

## Basic example

Ask the server which KMIP protocol versions it supports:

```cpp
kmipkit::DiscoverVersionsRequest req{};
auto res = client.discover_versions(req);
std::cout << "Server reported " << res.protocol_versions.size() << " version(s)\n";
```

## Advanced example

Propose a specific preference list of protocol versions (2.1 and 2.0) to check mutual support:

```cpp
auto make_ver = [](std::int32_t major, std::int32_t minor) {
    return kmipkit::Item::structure(
        kmipkit::spec::Tag::ProtocolVersion,
        {
            kmipkit::Item::integer(kmipkit::spec::Tag::ProtocolVersionMajor, major),
            kmipkit::Item::integer(kmipkit::spec::Tag::ProtocolVersionMinor, minor),
        });
};

kmipkit::DiscoverVersionsRequest req{};
req.protocol_versions = {make_ver(2, 1), make_ver(2, 0)};
auto res = client.discover_versions(req);
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `protocol_versions` | `std::vector<Item>` | *Protocol Version*: the versions the sender supports, the preferred one first. If empty, the receiver answers with all of its own. Items with tag `Tag::ProtocolVersion`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `protocol_versions` | `std::vector<Item>` | *Protocol Version*: the versions the receiver supports among those asked for, its preferred one first. Items with tag `Tag::ProtocolVersion`. |

## What can go wrong

- **An empty list**: the server has none of the versions the request named.

## Related

[Query](query.md), [Ping](ping.md).

<!-- /generated -->
