# Keys, certificates and attributes

Part of the [Node.js guide](../node.md). What a program does with the objects
of a KMIP server. The programs are
[`key-lifecycle.ts`](../../bindings/node/examples/key-lifecycle.ts),
[`wrap-export.ts`](../../bindings/node/examples/wrap-export.ts) and
[`certificate.ts`](../../bindings/node/examples/certificate.ts); the fragments
below use a connected `client` ([connecting](connecting.md)).

| To | Read |
|---|---|
| Create, find, activate, rotate, revoke and destroy a key | [The life of a key](#the-life-of-a-key) |
| Make a key pair or derive a key | [Other key types](#other-key-types) |
| Read, set, change and delete attributes | [Attributes](#attributes) |
| Find objects by what they are | [Locate](#locate) |
| Bring a key you have; take one out, in the clear or wrapped | [Importing and exporting keys](#importing-and-exporting-keys) |
| Have a key pair certified | [Certificates](#certificates) |

## The life of a key

A key on a KMIP server has a *state*. It is created Pre-Active (nobody can
use it yet), becomes Active, and is Deactivated or Compromised when it is
revoked. KMIP destroys an object that is not Active, so an Active key is
revoked first. The library does not check the state; the server does.

```ts
import {
  CryptographicUsageMask,
  revocationReason,
  RevocationReasonCode,
} from 'kmipkit';

// The server makes the key; it never has to leave the server.
const { uniqueIdentifier: made } = await client.createAesKey(256, {
  name: 'payments-2026',
  usage: CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT,
});
await client.activate(made); // usable from now on

// Rotate: a new key with the same attributes; the server links the two.
const { uniqueIdentifier: next } = await client.reKey(made);
await client.activate(next);

// Out of use, whatever its state: revoked if it is Active, then destroyed.
const reason = revocationReason(
  RevocationReasonCode.CESSATION_OF_OPERATION,
  'the contract ended',
);
await client.retire(String(made), reason);
```

- The usage mask says what the key may do; the server refuses the rest.
- `client.retire` is a convenience of this library over standard operations
  ([what it sends](shortcuts.md#retiring-an-object)). `revoke`, `deactivate`
  and `destroy` are methods too.
- **In KMIP 3.0, *Revoke* always makes the object Compromised.** To end the
  use of a key that is not, there is *Deactivate*, which 2.0 and 2.1 do not
  have. `retire` sends the one that is due.
- A *Create* whose answer was lost may have made the key, so it is never sent
  again by itself: look for its name before trying again
  ([what is sent again](../connections.md#what-is-sent-again-and-what-is-not)).

Servers differ in the details. Cosmian KMS 5.30.0 refuses to revoke a
Pre-Active key, leaves the old key of a *Re-key* Deactivated, and refuses a
*Get* of a Deactivated key with *Permission Denied*: `client.export({
uniqueIdentifier: key })` gives it
([D17](../interop/cosmian-kms-5.30.0.md#d17-get-of-a-deactivated-key-is-denied)).

### Other key types

A key pair is two objects, made by one *Create Key Pair*. `usage` is the mask
of the private key, then that of the public key. An elliptic curve goes in
the common attributes:

```ts
import {
  Attributes,
  CryptographicAlgorithm,
  cryptographicDomainParameters,
  CryptographicUsageMask,
  RecommendedCurve,
} from 'kmipkit';

const curve = cryptographicDomainParameters({ recommendedCurve: RecommendedCurve.P_256 });
const ec = await client.createKeyPair(CryptographicAlgorithm.EC, 256, {
  name: 'signing-2026',
  commonAttributes: new Attributes(curve),
  usage: [CryptographicUsageMask.SIGN, CryptographicUsageMask.VERIFY],
});
console.log('private key', ec.privateKeyUniqueIdentifier);
```

`privateKeyAttributes` and `publicKeyAttributes` are for one key only;
`client.reKeyKeyPair(privateKey)` rotates a pair. A key derived from another
is *[Derive Key](operations/derive-key.md)*, and a split key *[Create Split
Key](operations/create-split-key.md)*. A secret that is not a key (a
password, a seed) is a *Secret Data* object, stored with *Register*. Which
algorithms, lengths and curves there are is the server's to say.

## Attributes

They are given to *Create* and *Register* as a list
([how lists are built](requests.md#attributes)). On an object that exists
they are read and changed one by one, each an `Item`:

```ts
import { Item, name, State, Tag } from 'kmipkit';

// Read some, by tag; without any, the server returns them all.
const read = await client.getAttributes(key, { attributeReferences: [Tag.STATE] });
if (read.attributes?.get(Tag.STATE)?.getEnumeration() === State.ACTIVE) {
  console.log('in use');
}

// Set (add or replace), add one more, change one, delete.
await client.setAttribute(key, Item.text(Tag.CONTACT_INFORMATION, 'payments team'));
await client.addAttribute(key, name('payments-current'));
await client.addAttribute(key, Item.text(Tag.OBJECT_GROUP, 'audit'));
await client.modifyAttribute(key, Item.text(Tag.OBJECT_GROUP, 'audit-2026'), {
  currentAttribute: Item.text(Tag.OBJECT_GROUP, 'audit'),
});
await client.deleteAttribute(key, Tag.CONTACT_INFORMATION); // every value, by tag
await client.deleteAttribute(key, null, {
  currentAttribute: Item.text(Tag.OBJECT_GROUP, 'audit-2026'), // this value only
});
```

A server may refuse to change the attributes it manages itself (*State*,
*Unique Identifier*): that is a `ServerError`. `client.getAttributeList`
names the attributes an object has. An attribute of a vendor is named by its
vendor and its name
([vendors](vendors.md#vendor-attributes-by-vendor-and-name)).

A link to another object is a *Link* with a *Link Type* in KMIP 2.0 and 2.1,
and an attribute for each kind of link in 3.0. `Item.linkTag` and `asLink`
hide the difference:

```ts
import { Item, LinkType } from 'kmipkit';

const tag = Item.linkTag(LinkType.REPLACEMENT_OBJECT_LINK, client.version);
const { attributes } = await client.getAttributes(key, { attributeReferences: [tag] });
for (const attribute of attributes ?? []) {
  const link = attribute.asLink();
  if (link?.linkType === LinkType.REPLACEMENT_OBJECT_LINK) {
    console.log('replaced by', link.linkedObject);
  }
}
```

## Locate

*Locate* finds the objects that have the attributes given:

```ts
import { Attributes, ObjectType, Tag } from 'kmipkit';

const found = await client.locate({
  name: 'payments-2026',
  attributes: new Attributes()
    .addEnumeration(Tag.OBJECT_TYPE, ObjectType.SYMMETRIC_KEY)
    .addText(Tag.OBJECT_GROUP, 'finance'),
  maximumItems: 100,
});
for (const identifier of found.uniqueIdentifiers ?? []) console.log(identifier);
```

`maximumItems` and `offsetItems` page through many results; `locatedItems`
says how many there are, if the server tells. Nothing found is not an error:
`uniqueIdentifiers` is `null` or empty.

## Importing and exporting keys

**Bringing a key in** is *Register*:

```ts
import { randomBytes } from 'node:crypto';

import {
  CryptographicAlgorithm,
  CryptographicUsageMask,
  KeyFormatType,
  symmetricKey,
} from 'kmipkit';

const material = randomBytes(32); // the key, from wherever it comes
const object = symmetricKey({
  keyFormatType: KeyFormatType.RAW,
  keyMaterial: material,
  cryptographicAlgorithm: CryptographicAlgorithm.AES,
  cryptographicLength: 256,
});
material.fill(0); // the item has its own copy
try {
  const registered = await client.register(object, {
    name: 'imported-key',
    usage: CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT,
  });
  console.log(registered.uniqueIdentifier);
} finally {
  object.dispose(); // erased now, not when it is collected
}
```

| Object | Built with | Usually in |
|---|---|---|
| *Symmetric Key* | `symmetricKey({ ... })` | `KeyFormatType.RAW` |
| *Private Key* | `privateKey({ ... })` | `KeyFormatType.PKCS_8` |
| *Public Key* | `publicKey({ ... })` | `KeyFormatType.X_509` (SubjectPublicKeyInfo) |
| *Secret Data* | `secretData(SecretDataType.PASSWORD, { ... })` | `KeyFormatType.OPAQUE` |
| *Certificate* | `certificate(CertificateType.X_509, der)` | DER |

**Taking it out in the clear** is *Get*; `keyBytes` reads the key out of the
object. A server allows it only if the key is extractable and not sensitive.

```ts
const got = await client.get(key);
const keyMaterial = got.object!.keyBytes(client.version); // a Buffer: erase it when done
keyMaterial.fill(0);
got.object!.dispose();
```

**Taking it out wrapped** is the same *Get*, with a *Key Wrapping
Specification* that names the key to wrap it with. AES Key Wrap without
encoding gives what any implementation of RFC 3394 unwraps:

```ts
import {
  BlockCipherMode,
  cryptographicParameters,
  EncodingOption,
  Item,
  Tag,
  WrappingMethod,
} from 'kmipkit';

const specification = Item.structure(
  Tag.KEY_WRAPPING_SPECIFICATION,
  Item.enumeration(Tag.WRAPPING_METHOD, WrappingMethod.ENCRYPT),
  Item.structure(
    Tag.ENCRYPTION_KEY_INFORMATION,
    // Inside an item the identifier has the type of the connection's version.
    Item.uniqueIdentifier(Tag.UNIQUE_IDENTIFIER, wrappingKey, client.version),
    cryptographicParameters({ blockCipherMode: BlockCipherMode.NISTKEYWRAP }),
  ),
  Item.enumeration(Tag.ENCODING_OPTION, EncodingOption.NO_ENCODING),
);
const wrapped = await client.get(key, { keyWrappingSpecification: specification });
const bytes = wrapped.object?.find(Tag.KEY_VALUE)?.getBytes(); // 40 bytes for a 256-bit key
```

*[Export](operations/export.md)* and *[Import](operations/import.md)* do the
same with the attributes of the object.

## Certificates

The server issues a certificate for a public key with *Certify*:

```ts
import { Attributes, CertificateType, Tag } from 'kmipkit';

const certified = await client.certify(publicKey, {
  attributes: new Attributes()
    .addEnumeration(Tag.CERTIFICATE_TYPE, CertificateType.X_509)
    .addText(Tag.CERTIFICATE_SUBJECT_CN, 'payments.example.com'),
});
const { object } = await client.get(certified.uniqueIdentifier);
const der = object?.child(Tag.CERTIFICATE_VALUE)?.getBytes(); // the certificate, in DER
```

Without an issuer the certificate is self-signed with the private key of the
pair. A request made elsewhere is given as `certificateRequestType` and
`certificateRequestValue`, without the public key. Servers differ in how they
read the subject: Cosmian KMS 5.30.0 reads a structure of its own
([vendors](vendors.md#cosmian-kms-the-subject-of-a-certificate)).
