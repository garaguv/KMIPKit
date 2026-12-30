# Set Endpoint Role, sent by the server (Python)

<!-- generated: about -->

Part of the [Python guide](../../../python.md): [every operation](../../operations.md).

On a connection where the roles were exchanged, the server ends its turn
with this operation. The library answers it, stops serving and tells the
program, which can send requests again. From 1.7.0 on a handler can refuse,
and then the role is the one it was: if this is the only request of the
message, the library goes on serving.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Who sends it | The server; the client answers ([how](../../server-requests.md)) |
| Request | `SetEndpointRoleRequest` |
| Response | `SetEndpointRoleResponse` |

<!-- /generated -->

## Basic example

Serves on the connection of the client until the server gives the role back,
and then goes on as a client. `serve` returns when that happens.

```python
from kmipkit import Handler
from kmipkit.constants import ServeEnd
from kmipkit.operations import PutRequest


class Keys(Handler):
    def on_put(self, request: PutRequest) -> None:
        print("received", request.unique_identifier)


end = client.serve(Keys())
if end == ServeEnd.ROLES_RESTORED:
    client.ping()  # it can send requests again
```

## Advanced example

A service that is always ready for the server. It goes on after the two ways
in which a turn ends: the role given back, and the connection closed (a
restart of the server, for example). In the second it connects again.

```python
import dataclasses
import threading

from kmipkit import Client, Handler, KmipError, Options
from kmipkit.constants import ServeEnd


def serve_always(options: Options, handler: Handler, stop: threading.Event) -> None:
    # Wait for as long as the server has nothing to send.
    patient = dataclasses.replace(options, timeout_ms=-1, connect_timeout_ms=10_000)
    pause = 1.0
    while not stop.is_set():
        try:
            with Client(patient) as serving:
                while not stop.is_set():
                    end = serving.serve(handler)
                    pause = 1.0  # it worked: the next wait is short again
                    if end == ServeEnd.CLOSED:
                        print("the server closed the connection")
                        break
                    # The server gave the role back. This is the moment to send
                    # requests of our own; then it is offered the role again.
                    serving.ping()
                    stop.wait(pause)
        except KmipError as error:
            print("no connection:", error.message)
        stop.wait(pause)
        pause = min(pause * 2, 60)
```

After connecting again, ask the server for what may have changed in the
meantime: KMIP does not say that a server sends again what it could not
send.

<!-- generated: reference -->

## What the server sends

| Field | Type | What it is |
|---|---|---|
| `endpoint_role` | `int` | **Required.** *Endpoint Role* the receiver should take. Values of `EndpointRole`. |

## What the client answers

| Field | Type | What it is |
|---|---|---|
| `endpoint_role` | `int` | *Endpoint Role* the receiver took. Values of `EndpointRole`. |

## What can go wrong

- **The server closes the connection instead**: the program is told that too, and it is another ending. Connect again.
- **On a connection the server opened** there is no role to give back: the client only answers there.

## Related

[Put](../server/put.md), [Notify](../server/notify.md).

<!-- /generated -->
