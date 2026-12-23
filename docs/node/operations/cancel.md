# Cancel (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

The answer has a *Cancellation Result*: *Canceled*, *Unable to Cancel*,
*Completed* (it was already done), *Failed* or *Unavailable* (the server
knows no such request).

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.cancel` |
| Request | `CancelRequest` |
| Response | `CancelResponse` |

<!-- /generated -->

## Basic example

Stops a request that the server has not finished. `correlationValue` came
with the [`Pending`](poll.md) of that request.

```ts
import { CancellationResult, Tag, valueName } from 'kmipkit';

async function cancel(correlationValue: Buffer): Promise<boolean> {
  const answer = await client.cancel({
    asynchronousCorrelationValue: correlationValue,
  });
  console.log(valueName(Tag.CANCELLATION_RESULT, answer.cancellationResult));
  return answer.cancellationResult === CancellationResult.CANCELED;
}
```

## Advanced example

Cancels the creation of a key and does not leave a key behind. If the
cancellation came too late, the answer of the request is read with *Poll*
and the key is destroyed.

```ts
import {
  CancellationResult,
  Pending,
  revocationReason,
  RevocationReasonCode,
  ServerError,
  Tag,
} from 'kmipkit';

async function cancelCreation(correlationValue: Buffer): Promise<string> {
  const answer = await client.cancel({
    asynchronousCorrelationValue: correlationValue,
  });
  const result = answer.cancellationResult;
  if (result === CancellationResult.CANCELED) {
    return 'cancelled: no key was made';
  }
  if (result === CancellationResult.UNAVAILABLE) {
    return 'the server does not know this request any more';
  }
  if (result === CancellationResult.FAILED) {
    return 'the cancellation failed: ask again later';
  }
  if (result === CancellationResult.UNABLE_TO_CANCEL) {
    return 'it cannot be stopped: wait for it with Poll';
  }

  // Completed: it finished before the Cancel arrived.
  let done;
  try {
    done = await client.poll({ asynchronousCorrelationValue: correlationValue });
  } catch (error) {
    if (error instanceof Pending) {
      return 'not finished yet: ask again later';
    } else if (error instanceof ServerError) {
      return `the creation had failed: ${error.message}`;
    } else {
      throw error;
    }
  }
  const reason = revocationReason(
    RevocationReasonCode.CESSATION_OF_OPERATION,
    'not needed',
  );
  for (const field of done.fields ?? []) {
    if (field.tag === Tag.UNIQUE_IDENTIFIER) {
      await client.retire(field.getText() ?? '', reason);
      return `made too late, and destroyed: ${field.getText()}`;
    }
  }
  return 'completed, with no key in the answer';
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `asynchronousCorrelationValue` | `Uint8Array` | **Required.** *Asynchronous Correlation Value* of the request to cancel. |

## The response

| Field | Type | What it is |
|---|---|---|
| `asynchronousCorrelationValue` | `Buffer` | *Asynchronous Correlation Value* of the request. |
| `cancellationResult` | `CancellationResult` | *Cancellation Result*: whether it was cancelled. Values of `CancellationResult`. |

## What can go wrong

- **Looking only at whether the call failed**: the answer may be that it was not canceled.
- **What was half done**: after a cancel that did not arrive in time, the object may exist. Look for it.

## Related

[Poll](poll.md), [Query Asynchronous Requests](query-asynchronous-requests.md).

<!-- /generated -->
