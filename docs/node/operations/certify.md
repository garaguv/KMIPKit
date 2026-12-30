# Certify (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

The server signs a certificate and stores it; who signs is the server's
to say. The request names a public key of the server or brings a
certificate request (PKCS#10) made elsewhere. The certificate is then
read with *Get*.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.certify` |
| Request | `CertifyRequest` |
| Response | `CertifyResponse` |

<!-- /generated -->

## Basic example

Asks for a certificate for a public key of the server, and reads it. The
subject goes in the attributes.

```ts
import { Attributes, CertificateType, Tag } from 'kmipkit';

const subject = new Attributes()
  .addEnumeration(Tag.CERTIFICATE_TYPE, CertificateType.X_509)
  .addText(Tag.CERTIFICATE_SUBJECT_CN, 'orders.example.com')
  .addText(Tag.CERTIFICATE_SUBJECT_O, 'Example');
const certified = await client.certify(publicKey, { attributes: subject });

const { object } = await client.get(certified.uniqueIdentifier);
const der = object.child(Tag.CERTIFICATE_VALUE)?.getBytes();
console.log(certified.uniqueIdentifier, der?.length, 'bytes of DER');
```

## Advanced example

Issues a certificate for a key that is not on the server, from a PKCS#10
request (DER) made by another program. It is signed by the authority whose
private key is `authority`, and it starts tomorrow and lasts 90 days.

```ts
import { readFile } from 'node:fs/promises';
import type { Identifier } from 'kmipkit';
import { Attributes, CertificateRequestType, Item, LinkType, Tag } from 'kmipkit';

const DAY = 24 * 60 * 60;

async function issue(
  requestFile: string,
  authority: string,
  days = 90,
): Promise<Identifier> {
  const issuer = Item.link(LinkType.PRIVATE_KEY_LINK, authority, client.version);
  const start = Math.floor(Date.now() / 1000) + DAY;
  // null: no public key of the server, it is in the request.
  const certified = await client.certify(null, {
    certificateRequestType: CertificateRequestType.PKCS_10,
    certificateRequestValue: await readFile(requestFile),
    attributes: new Attributes(issuer)
      .addDateTime(Tag.ACTIVATION_DATE, start)
      .addDateTime(Tag.DEACTIVATION_DATE, start + days * DAY),
  });
  return certified.uniqueIdentifier;
}

console.log('issued:', await issue('partner.csr', privateKey));
```

Who signs is the server's to say: Eviden KMS (formerly Cosmian KMS) 5.30.0 wants the issuer named
in a *Link* to its private key, as here, and Utimaco ESKM 8.54.9 signs with
an authority of its own. Read the certificate after issuing it, and look in
the documentation of the server ([vendors](../vendors.md)).

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier` | *Unique Identifier* of the public key or of the certificate request object to certify. If absent, the ID Placeholder is used. |
| `certificateRequestType` | `CertificateRequestType` | *Certificate Request Type*, if the request carries a certificate request. Values of `CertificateRequestType`; 0 if absent. |
| `certificateRequestValue` | `Uint8Array` | *Certificate Request Value*: the certificate request. |
| `attributes` | `Attributes` | *Attributes* for the new certificate. |
| `protectionStorageMasks` | `readonly number[]` | *Protection Storage Masks*: the acceptable ways of protecting the new object in storage, any of which the server may use. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier` | *Unique Identifier* of the new certificate. |

## What can go wrong

- **No authority is configured** in the server, or this client may not use it.
- **The subject is missing**: without a certificate request, it goes in the attributes. Eviden KMS (formerly Cosmian KMS) 5.30.0 reads it only from a structure of its own.
- **The request and the attributes disagree**: the certificate request wins.

## Related

[Re-certify](re-certify.md), [Get](get.md), [Validate](validate.md), [Create Key Pair](create-key-pair.md).

<!-- /generated -->
