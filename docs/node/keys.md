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
| Make a key that does one thing, ready to use | [Keys made for one thing](#keys-made-for-one-thing) |
| Read, set, change and delete attributes | [Attributes](#attributes) |
| Find objects by what they are | [Locate](#locate) |
| Read a password when the program starts | [A secret for the program's settings](#a-secret-for-the-programs-settings) |
| Bring a key you have; take one out, in the clear or wrapped | [Importing and exporting keys](#importing-and-exporting-keys) |
| Have a key pair certified | [Certificates](#certificates) |

## The life of a key

A key on a KMIP server has a *state*. It is created Pre-Active (nobody can
use it yet), becomes Active, and is Deactivated or Compromised when it is
revoked. KMIP destroys an object that is not Active, so an Active key is
revoked first. The library does not check the state; the server does.

```ts
import {
  KeyPurpose,
  revocationReason,
  RevocationReasonCode,
} from 'kmipkit';

// The server makes the key; it never has to leave the server.
const { uniqueIdentifier: made } = await client.createAesKey(256, KeyPurpose.ENCRYPT, {
  name: 'payments-2026',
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

Servers differ in the details. Eviden KMS (formerly Cosmian KMS) 5.30.0 refuses to revoke a
Pre-Active key unless the reason is a compromise, leaves the old key of a
*Re-key* Deactivated (KMIP leaves it in the state it had), and refuses a
*Get* of a Deactivated key with *Permission Denied*: `client.export({
uniqueIdentifier: key })` gives it
([D17](../interop/cosmian-kms-5.31.0.md#d17-get-of-a-deactivated-key-is-denied)).

### Other key types

A key pair is two objects, made by one *Create Key Pair*, each with its part of
the purpose. An elliptic curve goes in the common attributes:

```ts
import {
  Attributes,
  CryptographicAlgorithm,
  cryptographicDomainParameters,
  KeyPurpose,
  RecommendedCurve,
} from 'kmipkit';

const curve = cryptographicDomainParameters({ recommendedCurve: RecommendedCurve.P_256 });
const ec = await client.createKeyPair(CryptographicAlgorithm.EC, 256, KeyPurpose.SIGN, {
  commonAttributes: new Attributes(curve),
  name: ['signing-2026', 'signing-2026-public'],
});
console.log('private key', ec.privateKeyUniqueIdentifier);
```

`name` says what each key gets, the private one first: in KMIP a name is of one
object only. So does `usage`, two masks, for one that does more than its purpose. `privateKeyAttributes` and `publicKeyAttributes` are for
any other attribute of one key;
`client.reKeyKeyPair(privateKey)` rotates a pair. A key derived from another
is *[Derive Key](operations/derive-key.md)*, and a split key *[Create Split
Key](operations/create-split-key.md)*. A secret that is not a key (a
password, a seed) is a *Secret Data* object, stored with *Register*. Which
algorithms, lengths and curves there are is the server's to say.

## Keys made for one thing

One call makes a key, or a pair, of one kind, with the usage that its purpose
needs and nothing else: a key that encrypts does not wrap, and the public key
of a pair that signs only verifies. The purpose is `KeyPurpose.ENCRYPT`,
`KeyPurpose.WRAP`, `KeyPurpose.SIGN` or `KeyPurpose.KEY_AGREEMENT`.

```ts
import { CryptographicAlgorithm, KeyPurpose, RecommendedCurve } from 'kmipkit';

const payments = await client.createAesKey(256, KeyPurpose.ENCRYPT, {
  name: 'payments',
  active: true,
});
const signer = await client.createEcKeyPair(RecommendedCurve.P_256, KeyPurpose.SIGN, {
  name: ['signer', 'signer-public'],
  active: true,
});
// KMIP 3.0.
const ofTomorrow = await client.createKeyPairOf(CryptographicAlgorithm.ML_DSA_65, { active: true });
```

| | |
|---|---|
| `createAesKey(length, purpose)` | An AES key of 128, 192 or 256 bits, to encrypt or to wrap |
| `createHmacKey(hashingAlgorithm, length)` | A key of 112 bits or more, to make and verify HMAC codes |
| `createRsaKeyPair(length, purpose)` | An RSA pair of 2048 bits or more, to sign, to encrypt or to wrap |
| `createEcKeyPair(curve, purpose)` | A pair of a curve of 224 bits or more, with its length, to sign or to agree on a secret |
| `createKeyPairOf(algorithm)` | A pair of an algorithm whose name says all: Ed25519, Ed448, ML-DSA and SLH-DSA, to sign; X25519 and X448, to agree on a secret; ML-KEM and its hybrids, to encapsulate one |
| `createSymmetricKey(algorithm, length, purpose)` | A key of any other symmetric algorithm, to encrypt or to wrap |
| `createKeyPair(algorithm, length, purpose)` | A pair of any other algorithm, each key with its part of the purpose |

X25519, X448, ML-DSA, SLH-DSA, ML-KEM and its hybrids need KMIP 3.0. In 2.0
and 2.1 a pair of Curve25519 is a `createKeyPair` of *ECDH* and 256 bits, with
the *Recommended Curve* CURVE25519 in the *Cryptographic Domain Parameters*.

A usage or an *Activation Date* in the `attributes` given takes the place of
these.

What is not of the table is an `InvalidRequest`, and nothing is sent: an RSA
pair of 1024 bits, an AES key to sign, a curve whose name does not say its
length. The two general ones check neither the
length nor the algorithm: the server says it.

`active: true` makes the new object *Active*, ready to use, in the same
request, so that no program finds it half made; it is of *Create*, *Create Key
Pair* and *Register*. It is an *Activation Date* that has passed, one hour ago
(KMIP 2.1 §4.57). **The answer does not have the state.** If a server does not
take the date as one that has passed, because its clock is more than an hour
behind for example, the object is there and is *Pre-Active*, and using it
fails with *Wrong Key Lifecycle State*. `client.getAttributes(id, {
attributeReferences: [Tag.STATE] })` says its state, and `client.activate(id)`
activates it. In the request form, `Attributes.addActive()` adds it. A server
may refuse the date instead, with *Invalid Field*, as PyKMIP 0.11.0 does:
nothing is made then, and the program asks again without `active: true` and
sends an *Activate*.

- **X25519, X448 and the curves for a secret** have *Key Agreement* and *Derive
  Key*, the operation of KMIP that agrees on it.
- **ML-KEM and its hybrids** have *Key Agreement* in both keys: KMIP has no
  usage for encapsulating. They go without a length, as ML-DSA and SLH-DSA do.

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

In KMIP 3.0 a link may say the *Name* of the object instead of its identifier: `Item.link` takes an `Id` too
(`Id.byName('new-key')`), and `item.linkedId()` tells one from the other. From 1.6.0 on.

`item.objectType()` says the *Object Type* of a managed object built as an item (a *Symmetric Key*, a *Certificate*...),
from its tag. From 1.6.0 on.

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
  EncodingOption,
  WrappingMethod,
  types,
} from 'kmipkit';

const specification = types.keyWrappingSpecification.toItem({
  wrappingMethod: WrappingMethod.ENCRYPT,
  encryptionKeyInformation: {
    uniqueIdentifier: wrappingKey,
    cryptographicParameters: { blockCipherMode: BlockCipherMode.NISTKEYWRAP },
  },
  encodingOption: EncodingOption.NO_ENCODING,
});
const wrapped = await client.get(key, { keyWrappingSpecification: specification });
const { keyBlock } = types.symmetricKey.fromItem(wrapped.object);
const bytes = keyBlock.wrappedKeyValue; // 40 bytes for a 256-bit key; null if it is not wrapped
```

The wrapping key needs `CryptographicUsageMask.WRAP_KEY`, and must be active. Its own
*Cryptographic Parameters* have to be those that the request says, or the server refuses (KMIP
2.1, *Key Wrapping Specification*): make it with them, as
[`wrap-export.ts`](../../bindings/node/examples/wrap-export.ts) does.

*[Export](operations/export.md)* and *[Import](operations/import.md)* do the
same with the attributes of the object.

## Keys and certificates of a file

One call registers a key or a certificate as a file has it, in PEM or in DER,
with the attributes that KMIP requires of a *Register*, and one more writes in
PEM or DER what a server gives.

```ts
import { readFileSync, writeFileSync } from 'node:fs';
import { CryptographicUsageMask } from 'kmipkit';

await client.registerPrivateKey(readFileSync('signer.pem'), CryptographicUsageMask.SIGN, {
  name: 'signer',
  active: true,
});
const stored = await client.registerCertificate(
  readFileSync('signer-certificate.pem'),
  CryptographicUsageMask.VERIFY,
);

const given = await client.get(stored.uniqueIdentifier);
writeFileSync('copy.pem', given.object!.toPem());
```

| | |
|---|---|
| `registerSymmetricKey(algorithm, key, usage)` | The bytes of a key of AES, Triple DES, Camellia, ARIA, SM4, ChaCha20, ChaCha20-Poly1305 or HMAC, whose length they are: 192 bits for the 24 bytes of a Triple DES key. One of 168 bits is registered as an object, whose *Key Block* says it |
| `registerPrivateKey(key, usage, passphrase)` | A private key: PKCS#8, encrypted or not, PKCS#1 or SEC 1 |
| `registerPublicKey(key, usage)` | A public key: a SubjectPublicKeyInfo, or an RSA one of PKCS#1 |
| `registerCertificate(certificate, usage)` | An X.509 certificate, whose key is for the usage given |
| `item.toDer()`, `item.toPem()` | What a server gave: an X.509 certificate, a PKCS#10 request, a public key as a SubjectPublicKeyInfo or a private one in PKCS#8, not encrypted. A private key is read in PKCS#8, PKCS#1, *ECPrivateKey* or *Transparent EC Private Key* |

What cannot be read is a `ConfigurationError`, a missing usage an
`InvalidRequest`, and nothing is sent. No error says what the file has.

- **The usage** is always said, because KMIP requires it and a server may not
  change it later: *Sign* for a key that signs, *Verify* for its public key
  and its certificate.
- **An encrypted key** needs its passphrase, which is null for one that is
  not. Without it, or with an empty one, the call fails: nothing is asked for
  on the terminal. The key is sent without that encryption, inside TLS.
- **The algorithm** is read in the key: RSA, elliptic curves (*EC*), DSA, DH,
  Ed25519, Ed448 and, in KMIP 3.0, X25519, X448 and ML-DSA. One that is not
  known is refused, and never sent as another.
- **One of each.** A PEM with two keys, or with a chain of certificates, is
  refused: each is registered on its own. A certificate goes with its
  *Certificate Type* and *Certificate Length*, and the algorithm and the
  length of its key. A server that refuses one of them takes the certificate
  as an object.
- **Anything else** is an object: `client.register(item)` takes a *Secret
  Data*, an *Opaque Object*, a key wrapped by another or one of another
  algorithm. The key and the certificate of a PKCS#12 file are taken out of it
  first (`openssl pkcs12 -in FILE -nodes`), and a certificate request goes to
  *Certify*.
- **A private key that comes in another format**, RSA or DSA as numbers for
  example, has no DER here: `keyFormatType: KeyFormatType.PKCS_8` of the *Get*
  asks for one that has.

## A secret for the program's settings

A password or a token that lives in the KMS, read when the program starts:
the configuration has its name (`name=database-password`) or its Unique
Identifier. The rules it follows, and how to change a secret, are in
[secrets in a program's configuration](../config-secrets.md). It takes a
*Secret Data*, and no other object of that page, and it accepts one whose
*State* the KMS does not give. Copy this function, from
[`config-secret.ts`](../../bindings/node/examples/config-secret.ts), with the
imports it needs:

```ts
import { isUtf8 } from 'node:buffer';

import { type Client, State, Tag } from 'kmipkit';
```

<!-- node-example: bindings/node/examples/config-secret.ts#secret -->
```ts
/** The text of the secret `reference` names: `name=NAME`, or a Unique Identifier. It fails if there is
 * not exactly one, if it was revoked, if its state cannot be read, if it is empty or if it is not
 * text; no message has the value. */
export async function secret(client: Client, reference: string): Promise<string> {
  let id: string | Id = reference;
  if (reference.startsWith('name=')) {
    const located = await client.locate({ name: reference.slice('name='.length) });
    const found = located.uniqueIdentifiers ?? [];
    // A server may give the first alone, and say how many there are.
    const count = found.length === 1 ? Math.max(1, located.locatedItems ?? 1) : found.length;
    if (count !== 1) {
      throw new Error(`${reference}: the KMS has ${String(count)} objects with that name`);
    }
    id = found[0]!;
  }
  const read = await client.getAttributes(id, { attributeReferences: [Tag.STATE] });
  // Set apart, and not an error, with UnreadableAttributes.KEEP or a profile that has it.
  if (read.unreadAttributes.some((item) => item.tag === Tag.STATE)) {
    throw new Error(`${reference}: its state cannot be read`);
  }
  const state = read.attributes?.get(Tag.STATE)?.getEnumeration();
  if (state !== undefined && state !== State.PRE_ACTIVE && state !== State.ACTIVE) {
    throw new Error(`${reference}: it was revoked or destroyed`);
  }
  const { object } = await client.get(id);
  if (object.tag !== Tag.SECRET_DATA) throw new Error(`${reference}: it is not a Secret Data`);
  const value = object.keyBytes(client.version);
  try {
    if (value.length === 0) throw new Error(`${reference}: it is empty`);
    if (!isUtf8(value)) throw new Error(`${reference}: it is not text in UTF-8`);
    return value.toString();
  } finally {
    value.fill(0);
  }
}
```

It gives a `string`, which any library takes: the `password` of a `Pool` of `pg`, or the
value of a schema after `dotenv` or `convict` read the rest. In an ES module, read it at the top
level, before the server listens:

```ts
const settings = {
  user: process.env['DB_USER'],
  password: await secret(client, process.env['DB_PASSWORD_REF'] ?? 'name=database-password'),
};
```

If the secret cannot be read it throws, and the program does not start: do not
replace the error with an empty password. For a new value, restart the program.
`console.log(settings)` prints the password: do not log the settings whole.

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

The request names no authority, and KMIP leaves to the server which one
signs then. Eviden KMS 5.30.0 signs with the private key of the same pair
(self-signed), which is why `certificate.ts` makes that key with
*Certificate Sign*. A request made elsewhere is given as `certificateRequestType` and
`certificateRequestValue`, without the public key. Servers differ in how they
read the subject: Eviden KMS 5.30.0 reads a structure of its own
([vendors](vendors.md#cosmian-kms-the-subject-of-a-certificate)).
