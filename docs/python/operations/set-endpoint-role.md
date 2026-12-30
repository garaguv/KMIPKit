# Set Endpoint Role (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

After it, the server sends requests on the same connection and the
client answers them, which lets a server reach a client that nobody can
connect to. The library sends it when a program asks to serve on its
connection, and goes on to answer: a program hardly ever sends it itself.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.set_endpoint_role` |
| Request | `SetEndpointRoleRequest` |
| Response | `SetEndpointRoleResponse` |

<!-- /generated -->

## Basic example

Lets the server send its requests over the connection of the client.
`client.serve` sends *Set Endpoint Role* and then answers with the
[handler](../server-requests.md#what-a-handler-does) until the server ends.

```python
from kmipkit import Handler
from kmipkit.operations import NotifyRequest


class Changes(Handler):
    def on_notify(self, request: NotifyRequest) -> None:
        print(request.unique_identifier, "changed")


end = client.serve(Changes())
print("the server finished:", end.name)
```

`client.set_endpoint_role(...)` sends the request alone. Use `serve`: it also
does what comes after it.

## Advanced example

A program that receives the changes of the server on a thread, while its
other client goes on working. It tells a server that cannot do this from
the two ways in which serving ends.

```python
import dataclasses
import threading

from kmipkit import Client, Handler, Options, ServerError, TimeoutFailure
from kmipkit.constants import ServeEnd


def receive(settings: Options, changes: Handler) -> None:
    # A connection of its own: while it serves, it cannot send requests.
    # It waits for as long as the server has nothing to say.
    patient = dataclasses.replace(settings, timeout_ms=-1, connect_timeout_ms=10_000)
    try:
        listening = Client(patient)
    except TimeoutFailure:
        print("the server did not open in time")
        return
    with listening:
        try:
            end = listening.serve(changes)
        except ServerError as refused:
            print("this server does not exchange roles:", refused.message)
            return
        if end == ServeEnd.ROLES_RESTORED:
            # This client can send again, for example to look for what it missed.
            listening.ping()
            print("the server has finished")
        else:
            print("the server closed the connection")


receiver = threading.Thread(target=receive, args=(options, handler), daemon=True)
receiver.start()
print(client.get_attributes(key).attributes.name)  # the other client is free
```

This needs a connection over TLS that stays open: over HTTPS, `serve` raises
`ConfigurationError`.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `endpoint_role` | `int` | **Required.** *Endpoint Role* the receiver should take. Values of `EndpointRole`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `endpoint_role` | `int` | *Endpoint Role* the receiver took. Values of `EndpointRole`. |

## What can go wrong

- **The connection has to stay open**: with one connection for each request there is nobody to ask.
- **Nothing else can be sent meanwhile**: until the roles are exchanged back, this end only answers.
- **Not every server has it**: of the servers tested, PQCToday KMIP 0.17.0 and keytend-kmip-server 0.10.0-rc.1 do; Eviden KMS (formerly Cosmian KMS) 5.30.0 and Utimaco ESKM 8.54.9 refuse it, and PyKMIP 0.11.0 cannot read it.

## Related

[Put](server/put.md), [Notify](server/notify.md), [Query](query.md).

<!-- /generated -->
