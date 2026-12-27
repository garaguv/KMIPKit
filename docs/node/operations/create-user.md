# Create User (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

An object that stands for who uses the server, with its name and, by a
*Credential Link*, what it authenticates with. It is new in KMIP 3.0:
before, users are managed outside KMIP.

| | |
|---|---|
| KMIP | 3.0 |
| Call | `client.createUser` |
| Request | `CreateUserRequest` |
| Response | `CreateUserResponse` |

<!-- /generated -->

## Basic example

Creates a user with a name, who enters with a credential the server already
has ([Create Credential](create-credential.md)).

```ts
import type { Identifier } from 'kmipkit';
import { Attributes, Item, Tag } from 'kmipkit';

async function createUser(name: string, credentialId: string): Promise<Identifier> {
  const created = await client.createUser({
    attributes: new Attributes()
      .addName(name)
      .addItem(Item.reference(Tag.CREDENTIAL_LINK, credentialId)),
  });
  return created.uniqueIdentifier;
}
```

## Advanced example

Registers a new service: its password, its user and its group, in the order
in which each one needs the one before. If a step fails, what was made is
removed, so that no credential is left without an owner.

```ts
import type { Identifier } from 'kmipkit';
import {
  Attributes,
  CredentialType,
  Item,
  KmipError,
  revocationReason,
  RevocationReasonCode,
  Tag,
} from 'kmipkit';

/** The user and the group. `password` comes from your store of secrets. */
async function addService(name: string, password: string): Promise<[Identifier, Identifier]> {
  const made: Identifier[] = [];
  try {
    const credential = (
      await client.createCredential({
        credentialType: CredentialType.PASSWORD,
        credential: Item.structure(
          Tag.PASSWORD_CREDENTIAL,
          Item.text(Tag.PASSWORD, password),
        ),
      })
    ).uniqueIdentifier;
    made.push(credential);

    const group = await client.createGroup({
      attributes: new Attributes().addName(`${name}-group`),
    });
    made.push(group.uniqueIdentifier);

    const user = await client.createUser({
      attributes: new Attributes()
        .addName(name)
        .addItem(Item.reference(Tag.CREDENTIAL_LINK, String(credential)))
        .addItem(Item.reference(Tag.GROUP_LINK, String(group.uniqueIdentifier))),
    });
    return [user.uniqueIdentifier, group.uniqueIdentifier];
  } catch (error) {
    if (!(error instanceof KmipError)) throw error;
    const reason = revocationReason(
      RevocationReasonCode.CESSATION_OF_OPERATION,
      'not finished',
    );
    for (const identifier of made.toReversed()) {
      try {
        await client.retire(identifier, reason);
      } catch (error) {
        if (!(error instanceof KmipError)) throw error;
        console.log(`remove ${String(identifier)} by hand: ${error.message}`);
      }
    }
    throw error;
  }
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `attributes` | `Attributes` | *Attributes* of the new object. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier` | *Unique Identifier* of the new object. |

## What can go wrong

- **The connection is in 2.0 or 2.1**: the library refuses it before sending anything.
- **The server refuses**: making users is for administrators.
- **A user without a credential** cannot authenticate: make the credential first.

## Related

[Create Credential](create-credential.md), [Create Group](create-group.md), [Deactivate](deactivate.md), [Destroy](destroy.md).

<!-- /generated -->
