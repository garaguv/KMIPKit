# Destroy (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

The server destroys the key, or makes it impossible to reach. What it
knows about the object (its name, its dates, its state) stays, as a
record that it existed.

Only an object that is not Active is destroyed: a new one, or one that
was deactivated or revoked before.

> [!WARNING]
> **It cannot be undone**: what only that key could decrypt is lost.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.destroy` |
| Request | `DestroyRequest` |
| Response | `DestroyResponse` |

<!-- /generated -->

## Basic example

Destroys a key that is already out of use (Deactivated).

```ts
import { ServerError } from 'kmipkit';

try {
  const destroyed = await client.destroy(key);
  console.log(destroyed.uniqueIdentifier, 'is destroyed');
} catch (error) {
  if (!(error instanceof ServerError)) throw error;
  console.log(error.message);
}
```

## Advanced example

Destroys the two keys of a pair, whatever their state. `client.retire` is
not an operation of KMIP: it reads the *State*, takes the key out of use if
it is Active (*Revoke*, or *Deactivate* in KMIP 3.0) and sends *Destroy*.

```ts
import {
  ResultReason,
  revocationReason,
  RevocationReasonCode,
  ServerError,
} from 'kmipkit';

// The two reasons KMIP has for an object that is not there: a server gives one or the other.
const NOT_THERE: number[] = [
  ResultReason.ITEM_NOT_FOUND,
  ResultReason.OBJECT_NOT_FOUND,
];

const reason = revocationReason(
  RevocationReasonCode.CESSATION_OF_OPERATION,
  'the service was closed',
);
for (const identifier of [privateKey, publicKey]) {
  try {
    await client.retire(identifier, reason);
    console.log(identifier, 'is destroyed');
  } catch (error) {
    if (!(error instanceof ServerError)) throw error;
    if (!NOT_THERE.includes(error.resultReason)) {
      throw error;
    }
    // Not there any more: another program destroyed it, or the server did.
    console.log(identifier, 'was already gone');
  }
}
```

It sends up to three messages. If one fails, what was done before it stays
done, and calling it again goes on from there. If the program knows the
state, it is the third argument, which saves the first message:
`client.retire(identifier, reason, State.ACTIVE)`.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier` | *Unique Identifier* of the object to destroy. Absent, only in KMIP 2.x, means the ID Placeholder. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier` | *Unique Identifier* of the object. |

## What can go wrong

- **It is still Active**: revoke it first (*Revoke*, or *Deactivate* in 3.0).
- **A pair is two objects**: each key is destroyed with a request of its own.
- **The name may stay taken** by the record of the destroyed object.

## Related

[Revoke](revoke.md), [Deactivate](deactivate.md), [Obliterate](obliterate.md), [Archive](archive.md).

<!-- /generated -->
