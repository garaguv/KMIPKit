# Discover Versions, sent by the server (C++)

<!-- generated: about -->

Part of the [C++ guide](../../../cpp.md): [every operation](../../operations.md).

The library answers by itself with 3.0, 2.1 and 2.0, or with those of
the server's list that it has. There is nothing to write in the program,
unless it wants to say fewer: from 1.7.0 on a handler can answer.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Who sends it | The server; the client answers ([how](../../server-requests.md)) |
| Request | `DiscoverVersionsRequest` |
| Response | `DiscoverVersionsResponse` |

<!-- /generated -->

## Basic example

The library answers server-sent *Discover Versions* automatically; `Handler::on_message` is told the KMIP version of each message that arrives:

```cpp
kmipkit::Handler handler{};
handler.on_message = [](kmipkit::Version version) {
    std::cout << "Server speaks KMIP " << kmipkit::version_name(version) << '\n';
};
```

## Advanced example

Process a raw server-sent *Discover Versions* message offline with `kmipkit::respond` (useful in tests):

```cpp
kmipkit::Handler handler{};
auto reply = kmipkit::respond(handler, raw_request_bytes);
std::cout << "Encoded reply bytes: " << reply.response.size() << '\n';
```

<!-- generated: reference -->

## What the server sends

| Field | Type | What it is |
|---|---|---|
| `protocol_versions` | `std::vector<Item>` | *Protocol Version*: the versions the sender supports, the preferred one first. If empty, the receiver answers with all of its own. Items with tag `Tag::ProtocolVersion`. |

## What the client answers

| Field | Type | What it is |
|---|---|---|
| `protocol_versions` | `std::vector<Item>` | *Protocol Version*: the versions the receiver supports among those asked for, its preferred one first. Items with tag `Tag::ProtocolVersion`. |

## What can go wrong

- **No version in common**: the answer is an empty list, and the server has nothing to go on with.
- **A handler that answers another version**, which the library does not speak or the server did not list: the server is told *General Failure*.

## Related

[Query](../query.md), [Put](../server/put.md).

<!-- /generated -->
