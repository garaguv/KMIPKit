# Discover Versions, sent by the server (Python)

<!-- generated: about -->

Part of the [Python guide](../../../python.md): [every operation](../../operations.md).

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

There is nothing to write: the library answers with 3.0, 2.1 and 2.0, in that
order.

```python
from kmipkit import Handler
from kmipkit.operations import PutRequest


class Keys(Handler):
    def on_put(self, request: PutRequest) -> None:
        print("received", request.unique_identifier)


client.serve(Keys())  # answers Discover Versions too
```

## Advanced example

Shows the answer without a server: a client and a handler in the same
program, joined by `respond`. It is also a way to test a handler.

```python
from kmipkit import Client, Handler, Item, respond
from kmipkit.constants import Version


class SameProgram:
    """Carries each message of the client to the handler."""

    def __init__(self, handler: Handler) -> None:
        self.handler = handler

    def exchange(self, request: bytes) -> bytes:
        answer, _role = respond(self.handler, request)
        return answer


def versions(server: Client, *asked: int) -> list[str]:
    wanted = [Item.protocol_version(version) for version in asked]
    answer = server.discover_versions(protocol_versions=wanted)
    return [str(item.get_protocol_version()) for item in answer.protocol_versions or ()]


# Here the client plays the part of the server, which is who asks.
with Client.over(SameProgram(Handler()), Version.V2_1) as server:
    print(versions(server))  # ['3.0', '2.1', '2.0']
    print(versions(server, 0x0104, Version.V2_1))  # ['2.1']: 0x0104 is KMIP 1.4
    print(versions(server, 0x0104))  # []
```

A handler with `on_discover_versions` is told which versions were asked for, and
answers itself ([how](../../server-requests.md#answering-discover-versions-and-set-endpoint-role)).
The version the server uses in each message is told to
[`on_message`](../../server-requests.md#what-a-handler-does), before the
methods for its requests; `on_query` receives it too.

<!-- generated: reference -->

## What the server sends

| Field | Type | What it is |
|---|---|---|
| `protocol_versions` | `Sequence[Item] \| None` | *Protocol Version*: the versions the sender supports, the preferred one first. If empty, the receiver answers with all of its own. Items with tag `Tag.PROTOCOL_VERSION`. |

## What the client answers

| Field | Type | What it is |
|---|---|---|
| `protocol_versions` | `tuple[Item, ...] \| None` | *Protocol Version*: the versions the receiver supports among those asked for, its preferred one first. Items with tag `Tag.PROTOCOL_VERSION`. |

## What can go wrong

- **No version in common**: the answer is an empty list, and the server has nothing to go on with.
- **A handler that answers another version**, which the library does not speak or the server did not list: the server is told *General Failure*.

## Related

[Query](../query.md), [Put](../server/put.md).

<!-- /generated -->
