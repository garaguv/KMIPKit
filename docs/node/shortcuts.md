# Shortcuts

Part of the [Node.js guide](../node.md).

The operations used most have a method that takes what they need first, in
the order of the Rust library, and everything else by name. What each fills
in is the same in every language ([shortcuts.md](../shortcuts.md)), so a
program in one can be read by who knows another.

<!-- node-example: bindings/node/tests/guide.ts#shortcuts -->
```ts
// Rust: client.create_aes_key(256, KeyPurpose::Encrypt)?.name("backups").send()
const { uniqueIdentifier: key } = await client.createAesKey(256, KeyPurpose.ENCRYPT, {
  name: 'backups',
});
// Rust: client.get(&key).key_format(KeyFormatType::Raw).send()
const got = await client.get(key, { keyFormatType: KeyFormatType.RAW });
console.log(got.object.keyBytes(client.version).length, 'bytes');

// Rust: client.create_aes_key(256, KeyPurpose::Encrypt)?.name("backups").into_request()
const request = createAesKeyRequest(256, KeyPurpose.ENCRYPT, { name: 'backups' });
await client.validateRequest(request);
console.log(await client.previewRequest(request));
```

<!-- node-output: guide#shortcuts -->
```text
32 bytes
RequestMessage
  RequestHeader
    ProtocolVersion
      ProtocolVersionMajor: 2
      ProtocolVersionMinor: 1
    BatchCount: 1
  BatchItem
    Operation: Create
    RequestPayload
      ObjectType: SymmetricKey
      Attributes
        CryptographicAlgorithm: AES
        CryptographicLength: 256
        CryptographicUsageMask: Encrypt Decrypt
        Name
          NameValue: backups
          NameType: UninterpretedTextString
```

`Client` and `AsyncPool` have these methods, and so does `Batch`, where each
adds its request and gives its receipt. A `Pool` lends clients, which have
them.

## The methods

| Rust | Node.js | Operation |
|---|---|---|
| `create(object_type)` | `create(objectType)` | *Create* |
| `create_symmetric_key(algorithm, length, purpose)` | `createSymmetricKey(algorithm, length, purpose)` | *Create* of a *Symmetric Key* |
| `create_aes_key(length, purpose)` | `createAesKey(length, purpose)` | the same, AES |
| `create_key_pair(algorithm, length, purpose)` | `createKeyPair(algorithm, length, purpose)` | *Create Key Pair* |
| `create_hmac_key(hashing_algorithm, length)` | `createHmacKey(hashingAlgorithm, length)` | *Create* |
| `create_rsa_key_pair(length, purpose)` | `createRsaKeyPair(length, purpose)` | *Create Key Pair* |
| `create_ec_key_pair(curve, purpose)` | `createEcKeyPair(curve, purpose)` | *Create Key Pair* |
| `create_key_pair_of(algorithm)` | `createKeyPairOf(algorithm)` | *Create Key Pair* |
| `register(object)` | `register(object)` | *Register*, the *Object Type* read from the object |
| `register_symmetric_key(algorithm, key, usage)` | `registerSymmetricKey(algorithm, key, usage)` | *Register* |
| `register_private_key(key, usage, passphrase)` | `registerPrivateKey(key, usage, { passphrase })` | *Register* |
| `register_public_key(key, usage)` | `registerPublicKey(key, usage)` | *Register* |
| `register_certificate(certificate, usage)` | `registerCertificate(certificate, usage)` | *Register* |
| `locate()` | `locate()` | *Locate*. A `name` of `null` or `undefined` is none, and finds every object |
| `get(id)`, `get_attributes(id)` | `get(key)`, `getAttributes(key)` | *Get*, *Get Attributes* |
| `activate(id)`, `destroy(id)` | `activate(key)`, `destroy(key)` | *Activate*, *Destroy* |
| `revoke(id, reason)` | `revoke(key, revocationReason(code))` | *Revoke* |
| `add_attribute(id, attribute)` | `addAttribute(key, name('alias'))` | *Add Attribute* |
| `set_attribute`, `modify_attribute` | `setAttribute`, `modifyAttribute` | *Set Attribute*, *Modify Attribute* |
| `delete_attribute(id, tag)` | `deleteAttribute(key, Tag.CONTACT_INFORMATION)`: a tag, the name of a vendor attribute (`[vendor, name]`), or an *Attribute Reference* item | *Delete Attribute* |
| `re_key(id)`, `re_key_key_pair(id)` | `reKey(key)`, `reKeyKeyPair(privateKey)` | *Re-key*, *Re-key Key Pair* |
| `certify(id)` | `certify(publicKey)` | *Certify* |
| `encrypt(id, data)`, `decrypt(id, data)` | `encrypt(key, data)`, `decrypt(key, data)` | *Encrypt*, *Decrypt* |
| `sign(id, data)` | `sign(privateKey, data)` | *Sign* |
| `signature_verify(id, data, signature)` | `signatureVerify(publicKey, data, signature)` | *Signature Verify* |
| `mac(id, data)`, `mac_verify(id, data, mac)` | `mac(key, data)`, `macVerify(key, data, mac)` | *MAC*, *MAC Verify* |

The other operations take only the object with their fields:
`client.check({ uniqueIdentifier: key })` ([every operation](operations.md)).

## What Rust says with a method

| Rust | On | Node.js |
|---|---|---|
| `.name(text)` | `create*`, `register`, `locate`, `reKey`, `certify` | `name: 'backups'` |
| `.name(private, public)` | `createKeyPair` | `name: ['signing', 'verifying']`; one name for both is a `TypeError`: in KMIP a name is of one object only |
| `.usage(mask)` | `create*`, `register` | `usage: CryptographicUsageMask.ENCRYPT`. The keys made for one thing have theirs: another is given in `attributes`, and takes its place |
| `.usage(private, public)` | `createKeyPair` | `usage: [CryptographicUsageMask.SIGN, CryptographicUsageMask.VERIFY]` |
| `.active()` | *Create*, *Create Key Pair*, *Register* | `active: true`: an *Activation Date* that has passed: the object is *Active* at once |
| `.attribute(attribute)` | the same as `.name` | `attributes`; `commonAttributes`, `privateKeyAttributes`, `publicKeyAttributes` for a pair |
| `.vendor_attribute(name, value)` | the same | `attributes: new Attributes().addVendorAttribute(name, value)`: the name of a [vendor attribute](vendors.md#vendor-attributes-by-vendor-and-name) and its value |
| `.attribute(tag)` | `getAttributes` | `attributeReferences: [Tag.STATE, Tag.NAME]` |
| `.maximum_items(n)`, `.offset_items(n)` | `locate` | `maximumItems`, `offsetItems` |
| `.key_format(format)`, `.key_wrap_type(type)`, `.key_compression(type)` | `get` | `keyFormatType`, `keyWrapType`, `keyCompressionType` |
| `.wrapped_with(specification)` | `get` | `keyWrappingSpecification` ([keys](keys.md#importing-and-exporting-keys)) |
| `.compromised_at(seconds)` | `revoke` | `compromiseOccurrenceDate` |
| `.replacing(current)` | `modifyAttribute` | `currentAttribute` |
| `.parameters(parameters)` | the cryptographic ones | `cryptographicParameters: cryptographicParameters({ ... })` |
| `.iv(bytes)`, `.additional_data(bytes)`, `.tag(bytes)` | `encrypt`, `decrypt` | `ivCounterNonce`, `authenticatedEncryptionAdditionalData`, `authenticatedEncryptionTag` |
| `.first_part()`, `.next_part(value)`, `.last_part()` | the cryptographic ones | `initIndicator: true`, `correlationValue`, `finalIndicator: true` |
| `.asynchronous(indicator)`, `.extension_field(item)`, a setting | every call | [`call: { asynchronous, extensions, maskNames }`](requests.md#more-than-the-fields-call) |
| `.send()` | every call | the method itself |
| `.into_request()` | every call | the function: `createAesKeyRequest(256, KeyPurpose.ENCRYPT, { name: 'k' })` |
| `.validate()`, `.preview()` | every call | `client.validateRequest(request)`, `client.previewRequest(request)` |

## What a shortcut fills

The tables are in [shortcuts.md](../shortcuts.md#what-the-shortcuts-fill).
What is particular to Node.js:

- **The attributes given are not changed.** When the shortcut adds something
  (`name`, `usage`, the algorithm), the request gets a new list: its own
  first, then a copy of those given.
- **`createKeyPair`** starts its `commonAttributes` with the algorithm and the
  length. A pair without them is
  `client.send(new CreateKeyPairRequest({ commonAttributes }))`.
- **`register(object)`** reads the *Object Type* from the object;
  `objectType` says it for an object the library does not know.

## The request, without sending it

Each method of the table has a function with the same arguments, named with
`Request`, that gives the request it would send: `encryptRequest(key, data)`.
It can be sent (`client.send`), checked, shown, kept or added to a batch
(`batch.add`). In a batch:

```ts
import { CryptographicUsageMask, Id, KeyPurpose } from 'kmipkit';

const batch = client.batch();
const created = batch.createAesKey(256, KeyPurpose.ENCRYPT, {
  name: 'backups',
  usage: CryptographicUsageMask.ENCRYPT,
});
const activated = batch.activate(Id.placeholder()); // the key the request before made
const results = await batch.send();
const { uniqueIdentifier } = results.get(created);
results.get(activated); // throws if it was refused
console.log(uniqueIdentifier);
```

## What programs use most

From 2.0.0 on. What each sends, and what it does not say, is in
[the shortcuts of every language](../shortcuts.md#what-programs-use-most).

| What | Call |
|---|---|
| Encrypt, AES-GCM | `await client.encryptAesGcm(key, data)` |
| Decrypt it | `await client.decryptAesGcm(encrypted)` |
| Encrypt, ChaCha20-Poly1305 | `await client.encryptChaCha20Poly1305(key, data)` |
| Decrypt it, ChaCha20-Poly1305 | `await client.decryptChaCha20Poly1305(encrypted)` |
| An object by its name | `await client.findByName(name)` |
| An AES key by HKDF | `await client.deriveAesKeyHkdf(key, length, purpose, { info })` |
| An AES key by PBKDF2 | `await client.deriveAesKeyPbkdf2(password, length, purpose, salt)` |
| A key wrapped with another, read | `await client.getWrappedKey(key, wrappingKey, { how })` |
| The same, registered | `await client.registerWrappedKey(algorithm, length, wrapped, wrappingKey, usage)` |
| The same, imported | `await client.importWrappedKey(newIdentifier, algorithm, length, wrapped, wrappingKey, usage)` |
| A certificate for a CSR | `await client.certifyCsr(csr)` |
| Is the server ready for post-quantum | `await client.postQuantumReadiness()` |

`encryptAesGcm` gives an `EncryptedData` (`key`, `iv`, `data`, `tag`), which decrypting takes;
`findByName` a `Found` (`one`, `all`); and `postQuantumReadiness` a `PostQuantumReadiness`
(`ready`, `connection`, `server`, `encapsulation`, `explanation`), where null is *not known*. They
are in `Client` and in `AsyncPool`; `AdditionalData` is what encrypting takes besides.

`how` a key is wrapped is a `WrapMode`: `PADDED` if it is not said, `UNPADDED` or `OF_THE_KEY`.

### What comes before

What is derived from has to be in the server, for *Derive Key* and *Active*. A key that is derived,
registered or imported does nothing until it is activated, which `active: true` does in the same request. A
server that has several authorities, or none of its own, signs a CSR with the one whose certificate a
*Certificate Link* of the new one says.

```ts
import { randomBytes } from 'node:crypto';

import {
  Attributes,
  type Client,
  CryptographicAlgorithm,
  CryptographicUsageMask,
  type Identifier,
  Item,
  KeyFormatType,
  KeyPurpose,
  LinkType,
  secretData,
  SecretDataType,
} from 'kmipkit';

/** The password, stored in the server; and an AES key derived from it, with the salt, which is kept
 * to derive the same key again. */
export async function keyOfAPassword(client: Client, password: string) {
  const stored = secretData(SecretDataType.PASSWORD, {
    keyFormatType: KeyFormatType.OPAQUE,
    keyMaterial: Buffer.from(password),
  });
  const of = { usage: CryptographicUsageMask.DERIVE_KEY, active: true };
  const { uniqueIdentifier } = await client.register(stored, of);
  const salt = randomBytes(16);
  const key = await client.deriveAesKeyPbkdf2(uniqueIdentifier, 256, KeyPurpose.ENCRYPT, salt, {
    active: true,
  });
  return { key: key.uniqueIdentifier, salt };
}

/** A key to derive others from, and one of them. */
export async function keyForInvoices(client: Client) {
  const of = { usage: CryptographicUsageMask.DERIVE_KEY, active: true };
  const parent = await client.createAesKey(256, KeyPurpose.ENCRYPT, of);
  const invoices = { info: Buffer.from('invoices'), active: true };
  return await client.deriveAesKeyHkdf(parent.uniqueIdentifier, 256, KeyPurpose.ENCRYPT, invoices);
}

/** A key to wrap others with; and `key`, read wrapped with it and stored again. */
export async function copied(client: Client, key: Identifier) {
  const made = await client.createAesKey(256, KeyPurpose.WRAP, { active: true });
  const wrapped = await client.getWrappedKey(key, made.uniqueIdentifier);
  const usage = CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT;
  const aes = CryptographicAlgorithm.AES;
  const what = [aes, 256, wrapped, made.uniqueIdentifier, usage] as const;
  return await client.registerWrappedKey(...what, { active: true });
}

/** A certificate for the request, signed by an authority of the server. */
export async function signed(client: Client, csr: Buffer, authority: string) {
  const link = Item.link(LinkType.CERTIFICATE_LINK, authority, client.version);
  return await client.certifyCsr(csr, { attributes: new Attributes().addItem(link) });
}
```

## Retiring an object

`client.retire(uniqueIdentifier, reason, state?)` is not one request but
three, each in a message of its own: *Get Attributes* of the *State*,
*Revoke* only if the object is Active, and *Destroy*. In KMIP 3.0, where
*Revoke* always makes the object Compromised, it sends *Deactivate* instead
unless the reason is a compromise. A `state` that the program knows saves the
first request.

```ts
import { revocationReason, RevocationReasonCode } from 'kmipkit';

await client.retire(key, revocationReason(RevocationReasonCode.CESSATION_OF_OPERATION));
```

`AsyncPool` has it too. `Batch` does not
([where retire is](../shortcuts.md#where-retire-is)).

## Rotating a key or a pair in one call

From 2.0.0 on. `client.rotateKey(key)` replaces a key, or a pair by its private key, with a new one that takes its name
([what it does and what it does not](../shortcuts.md#rotating-a-key-or-a-pair-in-one-call)).

> [!WARNING]
> **Keep with the data the identifier of the key that encrypted it**: after this the name leads to the new key. And
> **look at the problems**: once the new key is made the call does not fail.

```ts
const rotated = await client.rotateKey(key);
console.log(`${String(rotated.uniqueIdentifier)} takes the place of ${String(rotated.replaced)}`);
for (const problem of rotated.problems) console.warn(problem.message);
```

`key` may be a name too: `Id.byName('payments')`. `RotatedKey` has `uniqueIdentifier`, `publicKey`, `state`, `publicState`, `replaced`, `replacedPublicKey`, `replacedState`, `replacedPublicState` (null for what is not of a pair, or could not be read) and `problems`, a `KeyProblem` each: its `message`, and its `kind`, a `KeyProblemKind`. `AsyncPool` has it too.

## Destroying an object and all trace of it

From 2.0.0 on, over KMIP 3.0. `client.planPurge(id)` only reads, and says what would be done; `client.purge(plan)` does it if the server and the object are still those of the plan
([what it compares](../shortcuts.md#destroying-an-object-and-all-trace-of-it)).

> [!WARNING]
> **A purge destroys the object for ever**, and the record that it existed: what only that key opens is lost, and
> every key that was wrapped with it. KMIP has no request that compares and destroys: an object that another program begins to use in the moment between the
> last look and *Destroy* is destroyed all the same. While a purge runs, nobody else should change it. What stays,
> and what else can go wrong, is in [the page of every
> language](../shortcuts.md#destroying-an-object-and-all-trace-of-it).

```ts
const plan = await client.planPurge(key);
console.log(String(plan));
const purged = await client.purge(plan); // only once somebody has looked at the plan
console.log(purged.confirmed);
```

`PurgePlan` has `kmipVersion`, `vendorIdentification`, `serverName`, `serverSerialNumber`, `uniqueIdentifier`, `objectType`, `initialDate`, `state`, `names`, `cryptographicAlgorithm`, `cryptographicLength`, `links`, `reasonCode`, `reasonMessage`, `steps` (the names of KMIP; the date in seconds since 1970), and `String(plan)` is for a person to read. Its links are `PurgeLink`: `linkType` and `object`. `Purged` has `uniqueIdentifier`, `done` and `confirmed`: whether the server says after it that there is no such object. If anything is not as in the plan it is a `PlanChanged`, and nothing was touched; if it stopped half way the error has `values.interrupted`, with what was done. Both take a `Call` at the end, and the plan a `revocationReason(...)` before it. `AsyncPool` has both.
