# Query Asynchronous Requests (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

With nothing in the request, all of this client's; with correlation
values or operations, those alone. Each comes with its state. It finds
again the requests of a program that was stopped. It is new in KMIP 2.1.

| | |
|---|---|
| KMIP | 2.1, 3.0 |
| Call | `client.query_asynchronous_requests` |
| Request | `QueryAsynchronousRequestsRequest` |
| Response | `QueryAsynchronousRequestsResponse` |

<!-- /generated -->

## Basic example

Lists the requests that the server has not delivered yet.

```python
from kmipkit import value_name
from kmipkit.constants import Tag

answer = client.query_asynchronous_requests()
for request in answer.asynchronous_requests or ():
    operation = request.child(Tag.OPERATION)
    stage = request.child(Tag.PROCESSING_STAGE)
    if operation is not None and stage is not None:
        print(
            value_name(Tag.OPERATION, operation.get_enumeration() or 0),
            value_name(Tag.PROCESSING_STAGE, stage.get_enumeration() or 0),
        )
```

## Advanced example

After a restart, the program goes on with the keys it had asked for. It asks
only for the *Create* requests, and it keeps those that have finished and
those that are still running apart.

```python
from kmipkit import Item
from kmipkit.constants import Operation, ProcessingStage, Tag
from kmipkit.operations import CreateResponse


def pending_creations() -> tuple[list[bytes], list[bytes]]:
    """The correlation values of the finished ones, and of the rest."""
    answer = client.query_asynchronous_requests(
        operations=Item.structure(Tag.OPERATIONS, Item.enumeration(Tag.OPERATION, Operation.CREATE))
    )
    finished: list[bytes] = []
    running: list[bytes] = []
    for request in answer.asynchronous_requests or ():
        value = request.child(Tag.ASYNCHRONOUS_CORRELATION_VALUE)
        stage = request.child(Tag.PROCESSING_STAGE)
        correlation_value = value.get_bytes() if value is not None else None
        if correlation_value is None or stage is None:
            continue
        done = stage.get_enumeration() == ProcessingStage.COMPLETED
        (finished if done else running).append(correlation_value)
    return finished, running


finished, running = pending_creations()
for correlation_value in finished:
    polled = client.poll(asynchronous_correlation_value=correlation_value)
    print("ready:", CreateResponse.from_poll(polled, client.version).unique_identifier)
print(len(running), "still running")
```

If the program saved its correlation values, it can ask for those only, with
`asynchronous_correlation_values=`.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `asynchronous_correlation_values` | `Item \| Structure \| None` | *Asynchronous Correlation Values*: only these requests. An item with tag `Tag.ASYNCHRONOUS_CORRELATION_VALUES`. |
| `operations` | `Item \| Structure \| None` | *Operations*: only the requests of these operations. An item with tag `Tag.OPERATIONS`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `asynchronous_requests` | `tuple[Item, ...] \| None` | *Asynchronous Request*, once for each request that matches. Items with tag `Tag.ASYNCHRONOUS_REQUEST`. |

## What can go wrong

- **The connection is in 2.0**: the library refuses it before sending anything.
- **An empty list**: every result was collected, or the server does not keep them.

## Related

[Poll](poll.md), [Process](process.md), [Cancel](cancel.md).

<!-- /generated -->
