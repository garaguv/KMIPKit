# Recover (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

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

```ts
await client.recover({ uniqueIdentifier: key });
const got = await client.get(key);
console.log(got.uniqueIdentifier, 'is available');
```

## Advanced example

An archive can be slow, for example when it is on tape. This lets the server
answer later, and asks with *Poll* every ten seconds until the key is back.

```ts
import { setTimeout as sleep } from 'node:timers/promises';
import { AsynchronousIndicator, Pending } from 'kmipkit';

async function recover(identifier: string, pauseMs = 10_000): Promise<void> {
  let correlationValue: Buffer;
  try {
    await client.recover({
      uniqueIdentifier: identifier,
      call: { asynchronous: AsynchronousIndicator.OPTIONAL },
    });
    return; // recovered at once
  } catch (pending) {
    if (!(pending instanceof Pending)) throw pending;
    correlationValue = pending.correlationValue;
  }
  for (;;) {
    await sleep(pauseMs);
    try {
      await client.poll({ asynchronousCorrelationValue: correlationValue });
      return;
    } catch (error) {
      if (!(error instanceof Pending)) throw error;
      console.log('still in the archive');
    }
  }
}

await recover(key);
console.log((await client.get(key)).uniqueIdentifier, 'is available');
```

If the server has no asynchronous operations, give this call a longer limit
of its own: `call: { exchangeTimeoutMs: 600_000 }` ([call](../settings.md#call)).
Each read still waits `timeoutMs` of `Options` at most
([timeouts](../settings.md#timeouts)).

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier` | *Unique Identifier* of the object to recover. Absent, only in KMIP 2.x, means the ID Placeholder. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier` | *Unique Identifier* of the object. |

## What can go wrong

- **It takes longer than the client waits**: raise the limit of this exchange and the timeout of the connection, which bounds each read, or send it asynchronously and *Poll*.

## Related

[Archive](archive.md), [Get](get.md), [Poll](poll.md).

<!-- /generated -->
