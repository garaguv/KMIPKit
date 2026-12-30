# Notify, sent by the server (Python)

<!-- generated: about -->

Part of the [Python guide](../../../python.md): [every operation](../../operations.md).

For a client that keeps a copy of what the server has: the notification
has the identifier of the object, the attributes that changed, with
their new values, and those that were deleted.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Who sends it | The server; the client answers ([how](../../server-requests.md)) |
| Request | `NotifyRequest` |
| Response | `NotifyResponse` |

<!-- /generated -->

## Basic example

A handler that prints what changed in an object.

```python
from kmipkit import Handler
from kmipkit.operations import NotifyRequest


class Changes(Handler):
    def on_notify(self, request: NotifyRequest) -> None:
        print(request.unique_identifier, "changed:")
        for attribute in request.attributes or ():
            print("  now", attribute.describe(), end="")
        for reference in request.deleted_attributes or ():
            print("  deleted", reference.describe(), end="")


client.serve(Changes())
```

For a server that connects to the program, give the handler to a
[listener](../../server-requests.md#running-a-listener).

## Advanced example

Keeps in order a copy of the keys in memory. The handler only drops the key
that changed, which takes no time, and the program reads it again the next
time it needs it, with another connection.

```python
import threading

from kmipkit import Client, Handler
from kmipkit.operations import NotifyRequest


class KeyCache(Handler):
    def __init__(self, client: Client) -> None:
        self.client = client  # not the one that serves: that one is busy
        self._keys: dict[str, bytes] = {}
        self._changes = 0
        self._lock = threading.Lock()

    def on_notify(self, request: NotifyRequest) -> None:
        with self._lock:
            self._changes += 1
            self._keys.pop(str(request.unique_identifier), None)

    def get(self, identifier: str) -> bytes:
        with self._lock:
            if identifier in self._keys:
                return self._keys[identifier]
            before = self._changes
        material = self.client.get(identifier).object.key_bytes(self.client.version)
        with self._lock:
            # Do not keep it if something changed while it was being read.
            if self._changes == before:
                self._keys[identifier] = material
        return material


def start(serving: Client, reading: Client) -> KeyCache:
    cache = KeyCache(reading)
    threading.Thread(target=serving.serve, args=(cache,), daemon=True).start()
    return cache
```

A change can be lost if the connection is down when it happens. Empty the
cache when you connect again.

<!-- generated: reference -->

## What the server sends

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id \| None` | **Required.** *Unique Identifier* of the object. |
| `attributes` | `Attributes \| None` | *Attributes* that changed, with their new values; the *Last Change Date* is among them. |
| `deleted_attributes` | `Sequence[Item \| Structure] \| None` | *Attribute Reference*, once for each attribute that was deleted. Items with tag `Tag.ATTRIBUTE_REFERENCE`. |

## What the client answers

No fields.

## What can go wrong

- **It does not bring the object**: if the key changed, read it with *Get*.
- **One may be lost** while the client is not listening: do not count on having seen them all.

## Related

[Put](../server/put.md), [Get Attributes](../get-attributes.md), [Set Endpoint Role](../set-endpoint-role.md).

<!-- /generated -->
