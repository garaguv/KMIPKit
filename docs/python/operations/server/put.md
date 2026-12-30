# Put, sent by the server (Python)

<!-- generated: about -->

Part of the [Python guide](../../../python.md): [every operation](../../operations.md).

The server sends a key, a certificate or another object without being
asked: a new one, or one that takes the place of another (*Put
Function*). The client answers that it has it, with nothing else, or
refuses it.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Who sends it | The server; the client answers ([how](../../server-requests.md)) |
| Request | `PutRequest` |
| Response | `PutResponse` |

<!-- /generated -->

## Basic example

A handler that stores the object that the server sends. Returning from
`on_put` accepts it: the library writes the answer.

```python
from kmipkit import Handler, Id, Item, Refusal
from kmipkit.constants import ResultReason
from kmipkit.operations import PutRequest


class Keys(Handler):
    def __init__(self) -> None:
        self.received: dict[str | Id, Item] = {}

    def on_put(self, request: PutRequest) -> None:
        identifier = request.unique_identifier
        if identifier is None or request.object is None:
            raise Refusal(ResultReason.INVALID_MESSAGE, "no identifier or no object")
        self.received[identifier] = request.object
        print("received", identifier)


client.serve(Keys())
```

`client.serve` uses the connection of the client. If it is the server that
connects to the program, use a
[listener](../../server-requests.md#running-a-listener) with the same handler.

## Advanced example

A handler that accepts only symmetric keys, replaces the old key when the
server says so, and answers only when the new one is on the disk. If it
answered first and then failed, the server would believe that the client has
the key.

```python
import os
import tempfile
import threading
from pathlib import Path

from kmipkit import Handler, Refusal
from kmipkit.constants import PutFunction, ResultReason, Tag, Version
from kmipkit.operations import PutRequest


class KeyFolder(Handler):
    def __init__(self, folder: Path) -> None:
        self.folder = folder  # of this user only
        self.lock = threading.Lock()  # several servers may send at once

    def path(self, identifier: object) -> Path:
        if not isinstance(identifier, str):  # an index, for example
            raise Refusal(ResultReason.INVALID_FIELD, "an identifier is not a text")
        # It comes from outside: it must not choose the folder.
        return self.folder / identifier.encode().hex()

    def on_put(self, request: PutRequest) -> None:
        sent = request.object
        if sent is None or sent.tag != Tag.SYMMETRIC_KEY:
            raise Refusal(ResultReason.INVALID_OBJECT_TYPE, "only symmetric keys are stored here")

        target = old = self.path(request.unique_identifier)
        if request.put_function == PutFunction.REPLACE:
            old = self.path(request.replaced_unique_identifier)
        # A new file that only this user can read. Better still: encrypt it before writing it.
        descriptor, temporary = tempfile.mkstemp(dir=self.folder)
        try:
            with os.fdopen(descriptor, "wb") as file:
                # Any version will do (on_message is told the real one): the bytes of a
                # symmetric key are the same in all.
                file.write(sent.key_bytes(Version.V2_1))
                file.flush()
                os.fsync(file.fileno())
            with self.lock:
                os.replace(temporary, target)  # all or nothing
                if old != target:
                    old.unlink(missing_ok=True)  # it may be new to this client
        except BaseException:
            Path(temporary).unlink(missing_ok=True)
            raise
        # Returning is the answer: from here on, the server counts on it.
```

If the disk fails, the exception is enough: the server gets a *General
Failure*, without the text of the error, and can send the key again.

<!-- generated: reference -->

## What the server sends

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id \| None` | **Required.** *Unique Identifier* of the object. |
| `put_function` | `int` | **Required.** *Put Function*: whether the object is new or replaces another. Values of `PutFunction`. |
| `replaced_unique_identifier` | `str \| Id \| None` | *Replaced Unique Identifier* of the object this one replaces. If the client does not have that object, this one is new to it. |
| `object` | `Item \| Structure \| None` | **Required.** The object. An item whose tag is the type of the object. |
| `attributes` | `Attributes \| None` | *Attributes* the server sends with the object. |

## What the client answers

No fields.

## What can go wrong

- **Answering before storing it**: the server understands that the client has the object. Store it first.
- **Replacing one that is not there**: KMIP says to take it as new.
- **It is key material from outside**: what arrives is trusted because of the certificate of who sends it. Never accept a server without one.

## Related

[Notify](../server/notify.md), [Get](../get.md), [Set Endpoint Role](../set-endpoint-role.md).

<!-- /generated -->
