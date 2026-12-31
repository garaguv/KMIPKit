# Deactivate (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

Makes the object Deactivated, with its *Deactivation Date* now. It may
have a *Deactivation Reason*. It is new in KMIP 3.0: in 2.0 and 2.1 the
same is done with *Revoke* and a reason that is not a compromise.

| | |
|---|---|
| KMIP | 3.0 |
| Call | `client.deactivate` |
| Request | `DeactivateRequest` |
| Response | `DeactivateResponse` |

<!-- /generated -->

## Basic example

Ends the use of a key that is not compromised.

```ts
const deactivated = await client.deactivate({ uniqueIdentifier: key });
console.log(deactivated.uniqueIdentifier, 'is no longer in use');
```

## Advanced example

Says why the key is taken out of use, and checks the result. The message
stays with the key, for whoever asks later.

```ts
import { DeactivationReasonCode, Item, State, Tag } from 'kmipkit';

const reason = Item.structure(
  Tag.DEACTIVATION_REASON,
  Item.enumeration(Tag.DEACTIVATION_REASON_CODE, DeactivationReasonCode.UNSPECIFIED),
  Item.text(Tag.DEACTIVATION_MESSAGE, 'replaced by invoices-2027'),
);
await client.deactivate({ uniqueIdentifier: key, deactivationReason: reason });

const wanted = [Tag.STATE, Tag.DEACTIVATION_REASON];
const attributes = (await client.getAttributes(key, { attributeReferences: wanted }))
  .attributes;
const state = attributes.get(Tag.STATE);
if (state === null || state.getEnumeration() !== State.DEACTIVATED) {
  throw new Error(`${key} is still in use`);
}
const kept = attributes.get(Tag.DEACTIVATION_REASON);
const message = kept !== null ? kept.child(Tag.DEACTIVATION_MESSAGE) : null;
console.log('deactivated:', message !== null ? message.getText() : 'no message kept');
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier` | **Required.** *Unique Identifier* of the object to deactivate. |
| `deactivationReason` | `Item \| Given<types.DeactivationReason>` | *Deactivation Reason*. An item with tag `Tag.DEACTIVATION_REASON`. |
| `deactivationDate` | `number \| bigint` | *Deactivation Date*: when the deactivation happened, in seconds since the Unix epoch. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier` | *Unique Identifier* of the object. |

## What can go wrong

- **The connection is in 2.0 or 2.1**: the library refuses it before sending anything. Use *Revoke*.
- **There is no way back**: a deactivated object is not activated again.

## Related

[Revoke](revoke.md), [Destroy](destroy.md), [Activate](activate.md).

<!-- /generated -->
