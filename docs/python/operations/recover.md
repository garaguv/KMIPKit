# Recover (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

Once the server answers, the object is at hand again and can be read and
used as before. It may take long if the archive is slow: a server may
answer later, to a request sent asynchronously.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.recover` |
| Request | `RecoverRequest` |
| Response | `RecoverResponse` |

<!-- /generated -->

## Basic example

Brings a key back from the archive and then reads it.

```python
client.recover(unique_identifier=key)
got = client.get(key)
print(got.unique_identifier, "is available")
```

## Advanced example

An archive can be slow, for example when it is on tape. This lets the server
answer later, and asks with *Poll* every ten seconds until the key is back.

```python
import time

from kmipkit import Call, Pending
from kmipkit.constants import AsynchronousIndicator


def recover(identifier: str, pause: float = 10.0) -> None:
    later = Call(asynchronous=AsynchronousIndicator.OPTIONAL)
    try:
        client.recover(unique_identifier=identifier, call=later)
        return  # recovered at once
    except Pending as pending:
        correlation_value = pending.correlation_value
    while True:
        time.sleep(pause)
        try:
            client.poll(asynchronous_correlation_value=correlation_value)
            return
        except Pending:
            print("still in the archive")


recover(key)
print(client.get(key).unique_identifier, "is available")
```

If the server has no asynchronous operations, give this call a longer limit
of its own: `Call(exchange_timeout_ms=...)` ([call](../settings.md#call)).
Each read still waits `timeout_ms` of `Options` at most
([timeouts](../settings.md#timeouts)).

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id \| None` | *Unique Identifier* of the object to recover. Absent, only in KMIP 2.x, means the ID Placeholder. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id` | *Unique Identifier* of the object. |

## What can go wrong

- **It takes longer than the client waits**: raise the limit of this exchange and the timeout of the connection, which bounds each read, or send it asynchronously and *Poll*.

## Related

[Archive](archive.md), [Get](get.md), [Poll](poll.md).

<!-- /generated -->
