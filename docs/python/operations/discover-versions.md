# Discover Versions (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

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

Prints the KMIP versions of the server, the preferred one first.

```python
answer = client.discover_versions()
for item in answer.protocol_versions or ():
    version = item.get_protocol_version()
    print("KMIP", version)
```

## Advanced example

Chooses the version to work with. The program says which ones it accepts, the
preferred one first, and the server answers with those it has too. Then the
program connects with the one that was chosen.

```python
import dataclasses

from kmipkit import Client, Item, Options
from kmipkit.constants import Version

ACCEPTED = (Version.V3_0, Version.V2_1)  # in the order this program prefers


def connect_with_common_version(settings: Options) -> Client:
    asked = [Item.protocol_version(version) for version in ACCEPTED]
    with Client(settings) as first:
        answer = first.discover_versions(protocol_versions=asked)
    offered = {item.get_protocol_version() for item in answer.protocol_versions or ()}
    for version in ACCEPTED:
        if version in offered:
            return Client(dataclasses.replace(settings, version=version))
    raise RuntimeError("the server has none of the versions this program accepts")


with connect_with_common_version(options) as chosen:
    print("connected with KMIP", chosen.version)
```

A client does this by itself when its `Options` have no `version`
([the KMIP version](../connecting.md#the-kmip-version)). Write it only to
choose in another way.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `protocol_versions` | `Sequence[Item \| Structure] \| None` | *Protocol Version*: the versions the sender supports, the preferred one first. If empty, the receiver answers with all of its own. Items with tag `Tag.PROTOCOL_VERSION`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `protocol_versions` | `tuple[Item, ...] \| None` | *Protocol Version*: the versions the receiver supports among those asked for, its preferred one first. Items with tag `Tag.PROTOCOL_VERSION`. |

## What can go wrong

- **An empty list**: the server has none of the versions the request named.

## Related

[Query](query.md), [Ping](ping.md).

<!-- /generated -->
