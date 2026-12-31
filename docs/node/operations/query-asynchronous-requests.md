# Query Asynchronous Requests (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

With nothing in the request, all of this client's; with correlation
values or operations, those alone. Each comes with its state. It finds
again the requests of a program that was stopped. It is new in KMIP 2.1.

| | |
|---|---|
| KMIP | 2.1, 3.0 |
| Call | `client.queryAsynchronousRequests` |
| Request | `QueryAsynchronousRequestsRequest` |
| Response | `QueryAsynchronousRequestsResponse` |

<!-- /generated -->

## Basic example

Lists the requests that the server has not delivered yet.

```ts
import { Tag, valueName } from 'kmipkit';

const answer = await client.queryAsynchronousRequests();
for (const request of answer.asynchronousRequests ?? []) {
  const operation = request.child(Tag.OPERATION)?.getEnumeration();
  const stage = request.child(Tag.PROCESSING_STAGE)?.getEnumeration();
  if (operation != null && stage != null) {
    console.log(
      valueName(Tag.OPERATION, operation),
      valueName(Tag.PROCESSING_STAGE, stage),
    );
  }
}
```

## Advanced example

After a restart, the program goes on with the keys it had asked for. It asks
only for the *Create* requests, and it keeps those that have finished and
those that are still running apart.

```ts
import { CreateResponse, Item, Operation, ProcessingStage, Tag } from 'kmipkit';

/** The correlation values of the finished ones, and of the rest. */
async function pendingCreations(): Promise<{ finished: Buffer[]; running: Buffer[] }> {
  const answer = await client.queryAsynchronousRequests({
    operations: Item.structure(
      Tag.OPERATIONS,
      Item.enumeration(Tag.OPERATION, Operation.CREATE),
    ),
  });
  const finished: Buffer[] = [];
  const running: Buffer[] = [];
  for (const request of answer.asynchronousRequests ?? []) {
    const value = request.child(Tag.ASYNCHRONOUS_CORRELATION_VALUE)?.getBytes();
    const stage = request.child(Tag.PROCESSING_STAGE)?.getEnumeration();
    if (value == null || stage == null) continue;
    (stage === ProcessingStage.COMPLETED ? finished : running).push(value);
  }
  return { finished, running };
}

const { finished, running } = await pendingCreations();
for (const correlationValue of finished) {
  const polled = await client.poll({ asynchronousCorrelationValue: correlationValue });
  console.log('ready:', CreateResponse.fromPoll(polled, client.version).uniqueIdentifier);
}
console.log(running.length, 'still running');
```

If the program saved its correlation values, it can ask for those only, with
`asynchronousCorrelationValues`.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `asynchronousCorrelationValues` | `Item \| Given<types.AsynchronousCorrelationValues>` | *Asynchronous Correlation Values*: only these requests. An item with tag `Tag.ASYNCHRONOUS_CORRELATION_VALUES`. |
| `operations` | `Item \| Given<types.Operations>` | *Operations*: only the requests of these operations. An item with tag `Tag.OPERATIONS`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `asynchronousRequests` | `readonly Item[] \| null` | *Asynchronous Request*, once for each request that matches. Items with tag `Tag.ASYNCHRONOUS_REQUEST`. |

## What can go wrong

- **The connection is in 2.0**: the library refuses it before sending anything.
- **An empty list**: every result was collected, or the server does not keep them.

## Related

[Poll](poll.md), [Process](process.md), [Cancel](cancel.md).

<!-- /generated -->
