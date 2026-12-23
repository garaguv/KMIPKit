# Activate (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

Moves an object from the state Pre-Active to Active, with its
*Activation Date* now. Only an Active key encrypts, signs or derives.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.activate` |
| Request | `ActivateRequest` |
| Response | `ActivateResponse` |

<!-- /generated -->

## Basic example

Makes a new key usable.

```ts
const activated = await client.activate(key);
console.log(activated.uniqueIdentifier, 'is Active');
```

## Advanced example

Creates a key and activates it in one message instead of two.
`Id.placeholder()` is the object of the request before, whose identifier the
program does not know yet. Each request of the batch has its own result.

```ts
import { Batch, CryptographicUsageMask, Id } from 'kmipkit';

const batch = new Batch();
const created = batch.createAesKey(256, {
  name: 'sessions-2026',
  usage: CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT,
});
const activated = batch.activate(Id.placeholder());
const results = await client.sendBatch(batch);

const keyId = results.get(created).uniqueIdentifier; // throws if the key was not made
const failure = results.error(activated);
if (failure === null) {
  console.log(keyId, 'is Active');
} else {
  console.log(`${keyId} was made, but it is not Active: ${failure.message}`);
}
```

Another way, without a batch, is to give the *Activation Date* when the key
is made ([Create](create.md)).

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier` | *Unique Identifier* of the object to activate. Absent, only in KMIP 2.x, means the ID Placeholder. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier` | *Unique Identifier* of the object. |

## What can go wrong

- **It is not Pre-Active**: an object is activated once. One that is already Active is refused by most servers.
- **A pair is two objects**: the private and the public key are activated each on its own.

## Related

[Create](create.md), [Encrypt](encrypt.md), [Revoke](revoke.md), [Destroy](destroy.md).

<!-- /generated -->
