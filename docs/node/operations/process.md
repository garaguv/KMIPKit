# Process (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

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

```ts
async function finish(correlationValue: Buffer): Promise<void> {
  await client.process({ asynchronousCorrelationValue: correlationValue });
  const done = await client.poll({ asynchronousCorrelationValue: correlationValue });
  for (const field of done.fields ?? []) {
    console.log(field.describe());
  }
}
```

`correlationValue` came with the [`Pending`](poll.md) of the request.

## Advanced example

Finishes everything that is waiting, before a maintenance stop for example.
*Query Asynchronous Requests* says what there is, so the program does not
need to have kept anything.

```ts
import { ProcessingStage, ServerError, Tag, valueName } from 'kmipkit';

async function finishAll(): Promise<void> {
  const waiting = (await client.queryAsynchronousRequests()).asynchronousRequests ?? [];
  for (const request of waiting) {
    const value = request.child(Tag.ASYNCHRONOUS_CORRELATION_VALUE)?.getBytes();
    if (value == null) continue;
    const operation = request.child(Tag.OPERATION)?.getEnumeration();
    const stage = request.child(Tag.PROCESSING_STAGE)?.getEnumeration();
    const name = valueName(Tag.OPERATION, operation ?? 0) ?? 'request';
    try {
      if (stage !== ProcessingStage.COMPLETED) {
        await client.process({ asynchronousCorrelationValue: value });
      }
      await client.poll({ asynchronousCorrelationValue: value });
      console.log(name, 'finished');
    } catch (error) {
      if (!(error instanceof ServerError)) throw error;
      console.log(name, 'failed:', error.message);
    }
  }
}

await finishAll();
```

After a *Process* the server finishes the request before it answers the
*Poll*, so the whole list can take a long time: use a client with longer
[time limits](../settings.md#timeouts).

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `asynchronousCorrelationValue` | `Uint8Array` | **Required.** *Asynchronous Correlation Value* of the request to process. |

## The response

| Field | Type | What it is |
|---|---|---|
| `asynchronousCorrelationValue` | `Buffer \| null` | *Asynchronous Correlation Value* of the request. |

## What can go wrong

- **The connection is in 2.0**: the library refuses it before sending anything.
- **It does not return the result**: *Poll* does.
- **The requests before it in the same batch** may have to be done first.

## Related

[Poll](poll.md), [Cancel](cancel.md), [Query Asynchronous Requests](query-asynchronous-requests.md).

<!-- /generated -->
