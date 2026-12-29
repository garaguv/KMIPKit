# Re-certify (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

The server issues a new certificate for the key of an existing one, with
its name, and links each to the other. The old one stays until it is
revoked or expires.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.reCertify` |
| Request | `ReCertifyRequest` |
| Response | `ReCertifyResponse` |

<!-- /generated -->

## Basic example

Renews a certificate: same key, same subject, new dates. `certificateId` is
the identifier of the one that is going to expire.

```ts
import type { Identifier } from 'kmipkit';

async function renew(certificateId: Identifier): Promise<Identifier> {
  const renewed = await client.reCertify({ uniqueIdentifier: certificateId });
  console.log(`${certificateId} is replaced by ${renewed.uniqueIdentifier}`);
  return renewed.uniqueIdentifier;
}
```

The *Name* moves to the new certificate, and the server links the two.

## Advanced example

Renews a certificate with a new PKCS#10 request, to be used from next week,
and finds which one is the current one by following the links to the last.

```ts
import type { Identifier } from 'kmipkit';
import { CertificateRequestType, Item, LinkType } from 'kmipkit';

async function replacement(identifier: string): Promise<string | undefined> {
  const wanted = Item.linkTag(LinkType.REPLACEMENT_OBJECT_LINK, client.version);
  const { attributes } = await client.getAttributes(identifier, {
    attributeReferences: [wanted],
  });
  return [...attributes]
    .map((attribute) => attribute.asLink())
    .find((link) => link?.linkType === LinkType.REPLACEMENT_OBJECT_LINK)?.linkedObject;
}

async function newest(identifier: string): Promise<string> {
  const seen = new Set([identifier]);
  for (;;) {
    const following = await replacement(identifier);
    if (following === undefined || seen.has(following)) return identifier;
    seen.add(following);
    identifier = following;
  }
}

async function renewNextWeek(
  certificateId: string,
  requestDer: Buffer,
): Promise<Identifier> {
  const renewed = await client.reCertify({
    uniqueIdentifier: await newest(certificateId),
    certificateRequestType: CertificateRequestType.PKCS_10,
    certificateRequestValue: requestDer,
    offset: 7 * 24 * 60 * 60, // seconds
  });
  return renewed.uniqueIdentifier;
}
```

KMIP says to renew a certificate only once, because its *Name* goes to the
new one: that is why `newest` is called first. Until the *Offset* passes, go
on presenting the old one.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier` | *Unique Identifier* of the certificate to renew. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `certificateRequestUniqueIdentifier` | `Identifier` | *Certificate Request Unique Identifier* of a certificate request object. |
| `certificateRequestType` | `CertificateRequestType` | *Certificate Request Type*, if the request carries a certificate request. Values of `CertificateRequestType`; 0 if absent. |
| `certificateRequestValue` | `Uint8Array` | *Certificate Request Value*: the certificate request. |
| `offset` | `number` | *Offset*: seconds between the *Initial Date* and the *Activation Date* of the new certificate. |
| `attributes` | `Attributes` | *Attributes* for the new certificate. |
| `protectionStorageMasks` | `readonly number[]` | *Protection Storage Masks*: the acceptable ways of protecting the new object in storage, any of which the server may use. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier` | *Unique Identifier* of the new certificate. |

## What can go wrong

- **The dates are those of the old one**: without an *Offset* they are copied, and the new certificate may be born expired.
- **Only once for each certificate**: the next time, the one to renew is the new one.
- **A new key needs *Certify***: this keeps the key.

## Related

[Certify](certify.md), [Validate](validate.md), [Re-key Key Pair](re-key-key-pair.md).

<!-- /generated -->
