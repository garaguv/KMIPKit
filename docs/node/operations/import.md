# Import (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

The other half of *Export*. The object is stored under the *Unique
Identifier* the request gives, and every attribute has the value given,
also those only a server sets in any other case (dates, state).

With *Replace Existing* an object with the same identifier is replaced;
without it, the server refuses if there is one.

> [!WARNING]
> **With *Replace Existing* the object that was there is lost**, its key with it.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.import` |
| Request | `ImportRequest` |
| Response | `ImportResponse` |

<!-- /generated -->

## Basic example

Copies an object from one server to another, with its identifier and its
attributes. `source` and `target` are two connected clients.

```ts
import { Client } from 'kmipkit';

async function copyObject(
  source: Client,
  target: Client,
  identifier: string,
): Promise<void> {
  const exported = await source.export({ uniqueIdentifier: identifier });
  const imported = await target.import({
    uniqueIdentifier: exported.uniqueIdentifier,
    objectType: exported.objectType,
    attributes: exported.attributes,
    object: exported.object,
  });
  console.log('stored as', imported.uniqueIdentifier);
}
```

If the target refuses some attribute (a *Link* to an object it does not
have, for example), build an `Attributes` with only those you want to keep.

## Advanced example

Restores an object from a backup. If the server already has an object with
that identifier, it is replaced only when the caller says so.

```ts
import { ExportResponse, ResultReason, ServerError } from 'kmipkit';

/** Whether the object of the backup was stored. */
async function restore(backup: ExportResponse, overwrite = false): Promise<boolean> {
  try {
    await client.import({
      uniqueIdentifier: backup.uniqueIdentifier,
      objectType: backup.objectType,
      attributes: backup.attributes,
      object: backup.object,
      replaceExisting: overwrite,
    });
  } catch (error) {
    if (!(error instanceof ServerError)) throw error;
    if (error.resultReason !== ResultReason.OBJECT_ALREADY_EXISTS) {
      throw error;
    }
    console.log(`${backup.uniqueIdentifier} exists: nothing was changed`);
    return false;
  }
  return true;
}
```

With `restore(backup, true)` the key that was there is lost. Read it with *Export*
first if something may still need it.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier` | **Required.** *Unique Identifier* the object must have. |
| `objectType` | `ObjectType` | **Required.** *Object Type* of the object. Values of `ObjectType`. |
| `replaceExisting` | `boolean` | *Replace Existing*: replace an object with the same identifier, if there is one, instead of failing. |
| `keyWrapType` | `KeyWrapType` | *Key Wrap Type*: if the key is wrapped, whether the server stores it as it is or unwraps it first. Required then, and refused with any other object, before anything is sent. Values of `KeyWrapType`; 0 if absent. |
| `attributes` | `Attributes` | *Attributes* of the object: all of them, as exported. |
| `object` | `Item \| ManagedObject` | **Required.** The object. An item whose tag is the type of the object. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier` | *Unique Identifier* of the object imported. |

## What can go wrong

- **The object already exists**: *Replace Existing* was not given, or the server does not allow it.
- **The state comes with it**: an object exported Active is Active here at once. One exported Destroyed has no key.

## Related

[Export](export.md), [Register](register.md), [Get](get.md).

<!-- /generated -->
