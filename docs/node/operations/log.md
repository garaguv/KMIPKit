# Log (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

So that what the program did is next to what the server recorded. The
answer is empty.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.log` |
| Request | `LogRequest` |
| Response | `LogResponse` |

<!-- /generated -->

## Basic example

Writes a message in the log of the server.

```ts
await client.log({ logMessage: 'backup of 2026-12-11 finished' });
```

## Advanced example

Leaves a trace of a job in the log of the server, next to the operations it
did. Each message has the identifier of the run. The job does not fail if
the server cannot write the message.

```ts
import { randomUUID } from 'node:crypto';
import { KmipError, ResultReason, ServerError } from 'kmipkit';

class JobLog {
  readonly #prefix: string;
  #supported = true;

  constructor(job: string) {
    this.#prefix = `${job} ${randomUUID().slice(0, 8)}`;
  }

  async write(message: string): Promise<void> {
    const text = `${this.#prefix}: ${message}`;
    console.info(text);
    if (!this.#supported) return;
    try {
      await client.log({ logMessage: text });
    } catch (error) {
      if (!(error instanceof KmipError)) throw error;
      if (
        error instanceof ServerError &&
        error.resultReason === ResultReason.OPERATION_NOT_SUPPORTED
      ) {
        this.#supported = false; // do not ask again
      }
      console.warn("not in the server's log:", error.message);
    }
  }
}

const log = new JobLog('rotation');
await log.write('started');
const { uniqueIdentifier } = await client.reKey(key);
await log.write(`${key} replaced by ${uniqueIdentifier}`);
```

Never put a key or a password in a message: other people read that log.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `logMessage` | `string` | **Required.** *Log Message*: the message. |

## The response

No fields.

## What can go wrong

- **Others read that log**: no keys, passwords or personal data in it.
- **It may be nowhere to be seen**: where the server writes it is its own matter.

## Related

[Query](query.md).

<!-- /generated -->
