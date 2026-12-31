# Shortcuts

Part of the [Node.js guide](../node.md).

The operations used most have a method that takes what they need first, in
the order of the Rust library, and everything else by name. What each fills
in is the same in every language ([shortcuts.md](../shortcuts.md)), so a
program in one can be read by who knows another.

<!-- node-example: bindings/node/tests/guide.ts#shortcuts -->
```ts
// Rust: client.create_aes_key(256).name("backups").usage(ENCRYPT | DECRYPT).send()
const { uniqueIdentifier: key } = await client.createAesKey(256, {
  name: 'backups',
  usage: CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT,
});
// Rust: client.get(&key).key_format(KeyFormatType::Raw).send()
const got = await client.get(key, { keyFormatType: KeyFormatType.RAW });
console.log(got.object.keyBytes(client.version).length, 'bytes');

// Rust: client.create_aes_key(256).name("backups").into_request()
const request = createAesKeyRequest(256, { name: 'backups' });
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
| `create_symmetric_key(algorithm, length)` | `createSymmetricKey(algorithm, length)` | *Create* of a *Symmetric Key* |
| `create_aes_key(length)` | `createAesKey(length)` | the same, AES |
| `create_key_pair(algorithm, length)` | `createKeyPair(algorithm, length)` | *Create Key Pair* |
| `create_aes_key_for(length, purpose)` | `createAesKeyFor(length, purpose)` | *Create* |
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
| `.into_request()` | every call | the function: `createAesKeyRequest(256, { name: 'k' })` |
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
import { CryptographicUsageMask, Id } from 'kmipkit';

const batch = client.batch();
const created = batch.createAesKey(256, {
  name: 'backups',
  usage: CryptographicUsageMask.ENCRYPT,
});
const activated = batch.activate(Id.placeholder()); // the key the request before made
const results = await client.sendBatch(batch);
const { uniqueIdentifier } = results.get(created);
results.get(activated); // throws if it was refused
console.log(uniqueIdentifier);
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
