# Process (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

The next *Poll* of that request will have its result, and not be
pending. It is new in KMIP 2.1.

| | |
|---|---|
| KMIP | 2.1, 3.0 |
| Call | `client.process` |
| Request | `ProcessRequest` |
| Response | `ProcessResponse` |

<!-- /generated -->

## Basic example

Asks the server to finish now a request that it left for later, and reads
its answer. After *Process*, the next *Poll* does not say "pending".

```python
def finish(correlation_value: bytes) -> None:
    client.process(asynchronous_correlation_value=correlation_value)
    done = client.poll(asynchronous_correlation_value=correlation_value)
    for field in done.fields or ():
        print(field.describe(), end="")
```

`correlation_value` came with the [`Pending`](poll.md) of the request.

## Advanced example

Finishes everything that is waiting, before a maintenance stop for example.
*Query Asynchronous Requests* says what there is, so the program does not
need to have kept anything.

```python
from kmipkit import ServerError, value_name
from kmipkit.constants import ProcessingStage, Tag


def finish_all() -> None:
    waiting = client.query_asynchronous_requests().asynchronous_requests or ()
    for request in waiting:
        correlation = request.child(Tag.ASYNCHRONOUS_CORRELATION_VALUE)
        operation = request.child(Tag.OPERATION)
        stage = request.child(Tag.PROCESSING_STAGE)
        value = correlation.get_bytes() if correlation is not None else None
        if value is None:
            continue
        number = operation.get_enumeration() if operation is not None else None
        name = value_name(Tag.OPERATION, number or 0) or "request"
        try:
            if stage is None or stage.get_enumeration() != ProcessingStage.COMPLETED:
                client.process(asynchronous_correlation_value=value)
            client.poll(asynchronous_correlation_value=value)
            print(name, "finished")
        except ServerError as refused:
            print(name, "failed:", refused.message)


finish_all()
```

After a *Process* the server finishes the request before it answers the
*Poll*, so the whole list can take a long time: use a client with longer
[time limits](../settings.md#timeouts).

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `asynchronous_correlation_value` | `Bytes \| None` | **Required.** *Asynchronous Correlation Value* of the request to process. |

## The response

| Field | Type | What it is |
|---|---|---|
| `asynchronous_correlation_value` | `bytes \| None` | *Asynchronous Correlation Value* of the request. |

## What can go wrong

- **The connection is in 2.0**: the library refuses it before sending anything.
- **It does not return the result**: *Poll* does.
- **The requests before it in the same batch** may have to be done first.

## Related

[Poll](poll.md), [Cancel](cancel.md), [Query Asynchronous Requests](query-asynchronous-requests.md).

<!-- /generated -->
