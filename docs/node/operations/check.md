# Check (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

The request says what the client wants to do: some uses
(*Cryptographic Usage Mask*), an amount (*Usage Limits Count*) or a time
(*Lease Time*). If it is allowed, the server answers with the object's
identifier. If not, it answers with the values that are not.

KMIP means it for a batch, between a *Locate* and a *Get*: if the check
fails, the rest has no object to work on.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.check` |
| Request | `CheckRequest` |
| Response | `CheckResponse` |

<!-- /generated -->

## Basic example

Asks whether a key may encrypt, without encrypting anything.

```ts
import { CryptographicUsageMask, ServerError } from 'kmipkit';

let allowed;
try {
  const answer = await client.check({
    uniqueIdentifier: key,
    cryptographicUsageMask: CryptographicUsageMask.ENCRYPT,
  });
  // A mask in the answer is the use that is denied; one that does not name
  // the key allows nothing.
  allowed = answer.uniqueIdentifier !== null && answer.cryptographicUsageMask === null;
} catch (error) {
  if (!(error instanceof ServerError)) throw error;
  console.log(error.message);
  allowed = false;
}
console.log(allowed ? 'may encrypt' : 'may not encrypt');
```

## Advanced example

What *Check* was made for: find a key by its name, check it and read it, in
one message. Each request works on the object of the one before
(`Id.placeholder()`). If the check fails, the key is not sent:
Eviden KMS (formerly Cosmian KMS) 5.30.0, Utimaco ESKM 8.54.9 and PQCToday KMIP 0.17.0
refuse the *Check*. KMIP has another answer for a use that is denied, a
success with the values denied and no identifier, after which the *Get* has
no object to read: look at the answer to the *Check* before using the key.

```ts
import {
  BatchErrorContinuationOption,
  CryptographicUsageMask,
  Id,
} from 'kmipkit';

async function keyToEncrypt(name: string): Promise<Buffer | null> {
  const batch = client.batch({ errorContinuation: BatchErrorContinuationOption.STOP });
  const located = batch.locate({ name });
  const checked = batch.check({
    uniqueIdentifier: Id.placeholder(),
    cryptographicUsageMask: CryptographicUsageMask.ENCRYPT,
  });
  const fetched = batch.get(Id.placeholder());
  const results = await client.sendBatch(batch);

  const found = results.get(located).uniqueIdentifiers ?? [];
  if (found.length !== 1) {
    console.log(`${found.length} objects have the name ${name}`);
    return null;
  }
  const denied = results.error(checked);
  if (denied !== null) {
    console.log('the check failed:', denied.message);
    return null;
  }
  // Without an error, the answer says what is denied, as in the basic example.
  const answer = results.get(checked);
  if (answer.uniqueIdentifier === null || answer.cryptographicUsageMask !== null) {
    console.log('the key may not encrypt');
    return null;
  }
  return results.get(fetched).object.keyBytes(client.version);
}
```

The last line throws an error if the server did not return the key:
`NotPerformed`, if it stopped before it.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier` | *Unique Identifier* of the object to check. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `usageLimitsCount` | `number \| bigint` | *Usage Limits Count*: the amount of usage the client intends. |
| `cryptographicUsageMask` | `number` | *Cryptographic Usage Mask*: the uses the client intends. |
| `leaseTime` | `number` | *Lease Time* the client wants, in seconds. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier \| null` | *Unique Identifier* of the object, if the use is allowed. Absent if it is not: the other fields then say what was denied. |
| `usageLimitsCount` | `bigint \| null` | *Usage Limits Count*: returned if the amount asked for is not available. |
| `cryptographicUsageMask` | `number \| null` | *Cryptographic Usage Mask*: returned if the uses asked for are not all allowed. |
| `leaseTime` | `number \| null` | *Lease Time*: returned if the lease asked for is too long. |

## What can go wrong

- **A denial may come without an error**: look at the fields of the answer. One that repeats a value of the request is saying no to it.
- **A refusal instead**: Eviden KMS (formerly Cosmian KMS) 5.30.0, Utimaco ESKM 8.54.9 and PQCToday KMIP 0.17.0 refuse the operation (*Incompatible Cryptographic Usage Mask*) instead of answering with the values.
- **It reserves nothing**: what was allowed may not be a moment later. *Get Usage Allocation* reserves.

## Related

[Get Usage Allocation](get-usage-allocation.md), [Obtain Lease](obtain-lease.md), [Locate](locate.md), [Get](get.md).

<!-- /generated -->
