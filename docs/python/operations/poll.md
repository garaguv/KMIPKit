# Poll (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

A request sent with an *Asynchronous Indicator* may be answered with an
*Asynchronous Correlation Value* instead of a result. *Poll* asks for
that result: it is pending, or it is the answer the request would have
had.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.poll` |
| Request | `PollRequest` |
| Response | `PollResponse` |

<!-- /generated -->

## Basic example

Asks for a key pair without waiting for it, and then asks until it is
ready.

```python
import time

from kmipkit import Call, Pending
from kmipkit.constants import AsynchronousIndicator, CryptographicAlgorithm, Tag

try:
    later = Call(asynchronous=AsynchronousIndicator.MANDATORY)
    client.create_key_pair(CryptographicAlgorithm.RSA, 4096, call=later)
except Pending as pending:
    while True:
        time.sleep(1)
        try:
            done = client.poll(asynchronous_correlation_value=pending.correlation_value)
            break
        except Pending:
            print("not yet")
    for field in done.fields or ():
        if field.tag == Tag.PRIVATE_KEY_UNIQUE_IDENTIFIER:
            print("private key:", field.get_text())
```

`done.fields` has what the operation would have returned.

## Advanced example

Waits with a limit. The pause grows, so that a long operation does not fill
the server with questions, and when the time is up the request is cancelled.

```python
import time

from kmipkit import Call, Item, Pending
from kmipkit.constants import AsynchronousIndicator, CryptographicAlgorithm, Tag


def wait(correlation_value: bytes, limit: float) -> tuple[Item, ...]:
    """The fields of the answer, or TimeoutError when `limit` seconds pass."""
    deadline = time.monotonic() + limit
    pause = 0.5
    while True:
        try:
            done = client.poll(asynchronous_correlation_value=correlation_value)
            return done.fields or ()
        except Pending:
            remaining = deadline - time.monotonic()
        if remaining <= 0:
            client.cancel(asynchronous_correlation_value=correlation_value)
            raise TimeoutError(f"not ready in {limit} seconds")
        time.sleep(min(pause, remaining))
        pause = min(pause * 2, 10)


later = Call(asynchronous=AsynchronousIndicator.OPTIONAL)
try:
    pair = client.create_key_pair(CryptographicAlgorithm.RSA, 4096, call=later)
    print("at once:", pair.private_key_unique_identifier)
except Pending as pending:
    for field in wait(pending.correlation_value, limit=60):
        if field.tag == Tag.PRIVATE_KEY_UNIQUE_IDENTIFIER:
            print("private key:", field.get_text())
```

If the operation failed, *Poll* raises its `ServerError`. The server may
finish before it reads the *Cancel*: [Cancel](cancel.md) says what to do
then.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `asynchronous_correlation_value` | `Bytes \| None` | **Required.** *Asynchronous Correlation Value* of the request polled. |

## The response

| Field | Type | What it is |
|---|---|---|
| `fields` | `tuple[Item, ...] \| None` | The fields of the payload, except those with a vendor's tag. |

## What can go wrong

- **Asking without a pause**: wait between one and the next.
- **A limit looked at between requests**: one on its way can take as long as the timeout of the connection.
- **The value may be of no use twice**: once the result is given, the server may forget it.
- **The server did it at once**: one that is asked to answer later may not, and the first answer is the result.

## Related

[Cancel](cancel.md), [Process](process.md), [Query Asynchronous Requests](query-asynchronous-requests.md).

<!-- /generated -->
