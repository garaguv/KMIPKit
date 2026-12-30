# Create Credential (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

A password, a certificate or another credential, as an object a user is
linked to. It is new in KMIP 3.0.

| | |
|---|---|
| KMIP | 3.0 |
| Call | `client.createCredential` |
| Request | `CreateCredentialRequest` |
| Response | `CreateCredentialResponse` |

<!-- /generated -->

## Basic example

Creates a password for a user. The program reads it from the environment, so
it is not written in the code.

```ts
import { CredentialType, Item, Tag } from 'kmipkit';

const password = process.env.NEW_USER_PASSWORD;
if (!password) throw new Error('NEW_USER_PASSWORD is not set');

const created = await client.createCredential({
  credentialType: CredentialType.PASSWORD,
  credential: Item.structure(
    Tag.PASSWORD_CREDENTIAL,
    Item.text(Tag.PASSWORD, password),
  ),
});
console.log('credential:', created.uniqueIdentifier);
```

## Advanced example

Creates the credential of a service that enters with a TLS certificate, and
gives it to the user of that service. There is no secret to keep or to send:
the certificate is public.

```ts
import { X509Certificate } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import type { Identifier } from 'kmipkit';
import {
  Attributes,
  certificate,
  CertificateType,
  CredentialType,
  Item,
  Tag,
} from 'kmipkit';

async function userWithCertificate(name: string, file: string): Promise<Identifier> {
  // The certificate goes in DER; the file is in PEM.
  const der = new X509Certificate(await readFile(file)).raw;
  const credential = await client.createCredential({
    credentialType: CredentialType.CERTIFICATE,
    credential: certificate(CertificateType.X_509, der),
    attributes: new Attributes().addName(`${name}-certificate`),
  });
  const link = Item.reference(Tag.CREDENTIAL_LINK, String(credential.uniqueIdentifier));
  const user = await client.createUser({
    attributes: new Attributes().addName(name).addItem(link),
  });
  return user.uniqueIdentifier;
}

console.log('user:', await userWithCertificate('backup-service', 'backup-service.pem'));
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `credentialType` | `CredentialType` | **Required.** *Credential Type* of the credential. Values of `CredentialType`. |
| `attributes` | `Attributes` | *Attributes* to give the new object. |
| `credential` | `Item \| { toItem(): Item }` | **Required.** The credential: a *Password Credential*, *Device Credential*, *Hashed Password Credential*, *OTP Credential* or *Certificate*. An item whose tag is the type of the object. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier` | *Unique Identifier* of the new object. |

## What can go wrong

- **The connection is in 2.0 or 2.1**: the library refuses it before sending anything.
- **The server refuses**: making credentials is for administrators.
- **The type and the credential have to agree**: the *Credential Type* says which structure follows.

## Related

[Create User](create-user.md), [Create Group](create-group.md), [Login](login.md).

<!-- /generated -->
