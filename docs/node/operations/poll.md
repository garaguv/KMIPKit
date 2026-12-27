# Poll (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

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

```ts
import { setTimeout as sleep } from 'node:timers/promises';
import {
  AsynchronousIndicator,
  CreateKeyPairResponse,
  CryptographicAlgorithm,
  Pending,
  PollResponse,
} from 'kmipkit';

async function whenReady(correlationValue: Buffer): Promise<PollResponse> {
  for (;;) {
    await sleep(1000);
    try {
      return await client.poll({ asynchronousCorrelationValue: correlationValue });
    } catch (error) {
      if (!(error instanceof Pending)) throw error;
      console.log('not yet');
    }
  }
}

try {
  await client.createKeyPair(CryptographicAlgorithm.RSA, 4096, {
    call: { asynchronous: AsynchronousIndicator.MANDATORY },
  });
} catch (pending) {
  if (!(pending instanceof Pending)) throw pending;
  const done = await whenReady(pending.correlationValue);
  const pair = CreateKeyPairResponse.fromPoll(done);
  console.log('private key:', pair.privateKeyUniqueIdentifier);
}
```

`fromPoll`, which every response has (from 1.4.0 on), reads the answer as
that of the operation polled. `done.fields` has the same, as items.

## Advanced example

Waits with a limit. The pause grows, so that a long operation does not fill
the server with questions, and when the time is up the request is cancelled.

```ts
import { setTimeout as sleep } from 'node:timers/promises';
import {
  AsynchronousIndicator,
  CreateKeyPairResponse,
  CryptographicAlgorithm,
  Pending,
  PollResponse,
} from 'kmipkit';

/** The answer, or an error when `limitMs` pass. */
async function wait(correlationValue: Buffer, limitMs: number): Promise<PollResponse> {
  const deadline = performance.now() + limitMs;
  for (let pause = 500; ; pause = Math.min(pause * 2, 10_000)) {
    try {
      return await client.poll({ asynchronousCorrelationValue: correlationValue });
    } catch (error) {
      if (!(error instanceof Pending)) throw error;
    }
    const remaining = deadline - performance.now();
    if (remaining <= 0) {
      await client.cancel({ asynchronousCorrelationValue: correlationValue });
      throw new Error(`not ready in ${limitMs} ms`);
    }
    await sleep(Math.min(pause, remaining));
  }
}

try {
  const pair = await client.createKeyPair(CryptographicAlgorithm.RSA, 4096, {
    call: { asynchronous: AsynchronousIndicator.OPTIONAL },
  });
  console.log('at once:', pair.privateKeyUniqueIdentifier);
} catch (pending) {
  if (!(pending instanceof Pending)) throw pending;
  const pair = CreateKeyPairResponse.fromPoll(
    await wait(pending.correlationValue, 60_000),
  );
  console.log('private key:', pair.privateKeyUniqueIdentifier);
}
```

If the operation failed, *Poll* rejects with its `ServerError`. The server may
finish before it reads the *Cancel*: [Cancel](cancel.md) says what to do
then.

The answer of *Poll* does not say in which version it was written, so it is read
in the first of KMIP 2.1, 2.0 and 3.0 that it fits. The fields of a vendor that
came with it are in the response (`extensions`). With the version of the connection,
`fromPoll(done, client.version)`, from 1.5.0 on, reads it in that version and no
other, as an answer given at once.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `asynchronousCorrelationValue` | `Uint8Array` | **Required.** *Asynchronous Correlation Value* of the request polled. |

## The response

| Field | Type | What it is |
|---|---|---|
| `fields` | `readonly Item[] \| null` | The fields of the payload, except those with a vendor's tag. |

## What can go wrong

- **Asking without a pause**: wait between one and the next.
- **A limit looked at between requests**: one on its way can take as long as the timeout of the connection.
- **The value may be of no use twice**: once the result is given, the server may forget it.
- **The server did it at once**: one that is asked to answer later may not, and the first answer is the result.

## Related

[Cancel](cancel.md), [Process](process.md), [Query Asynchronous Requests](query-asynchronous-requests.md).

<!-- /generated -->
