# Requests, responses and attributes

Part of the [Node.js guide](../node.md). What a request and a response are
made of, and how each piece of KMIP is written in TypeScript.

| To | Read |
|---|---|
| Know what type a field takes and gives | [Fields](#fields) |
| Name an object | [Identifiers](#identifiers) |
| Give an object its attributes, or read them | [Attributes](#attributes) |
| Write or read any structure of KMIP | [Items](#items) |
| Find a tag, an enumeration value, a mask bit | [Constants](#constants) |
| Build a request first and send it later | [Requests as objects](#requests-as-objects) |
| Send a request with more than its fields | [More than the fields: `call`](#more-than-the-fields-call) |
| Check and see requests without a server | [Without a server](#without-a-server) |

## Fields

Every operation has a request class and a response class (`CreateRequest`,
`CreateResponse`), generated from the same tables as those of the other
languages. The fields have the names of the specification in camel case. A
method of the client takes them in an object.

| Field of KMIP | In a request | In a response |
|---|---|---|
| *Unique Identifier* | `Identifier`: a `string`, or an [`Id`](#identifiers) | `string` (an `Id` only for the forms that are not text) |
| A number, an enumeration, a mask | `number`. `0` is "not given" where KMIP has no such value. | `number` |
| A 64-bit number | `number` or `bigint` | `bigint` |
| A Boolean | `boolean` | `boolean` |
| Text | `string` | `string` |
| Bytes | `Uint8Array` (a `Buffer` is one). *Data* can also be a `DataSource` in a batch ([batches](batches.md#chaining-requests)). | `Buffer` |
| A date | seconds since 1970-01-01 UTC, `number` or `bigint`: `Math.floor(date.getTime() / 1000)`. A `Date` is a `TypeError`. | seconds, a `bigint` |
| *Attributes* | `Attributes` | `Attributes` |
| A structure, or the object (*Symmetric Key*, *Certificate*...) | `Item` | `Item` |
| Several of one | an array | an array |

A field left out, `null` or `undefined` is not sent. One that did not come
is `null`.

Every response also has `rawTtlv`, `rawJson` and `rawXml` (the whole message
as it arrived, in the encoding of the connection; the others are `null`),
`extensions` (the fields with a vendor's tag) and `unreadAttributes` (what a
lenient client could not read: [settings](settings.md#server-compatibility)).
`console.log` and `JSON.stringify` of a response show none of the five: look at
each by its name.

What a request holds is read when it is sent. A response is a copy: it stays
valid after the client is closed. A zero byte in a text of the server is U+FFFD
there; an `Item` has the text whole.

## Identifiers

Almost every identifier is the text a server returned. `Id` makes the other
forms:

| Form | Made with | Means |
|---|---|---|
| ID Placeholder | `Id.placeholder()` | In a batch, the object of the request before ([batches](batches.md)). `Id.placeholder(value)` gives another value of the enumeration `UniqueIdentifier`. |
| Index | `Id.index(n)` | In a batch, the `n`th identifier of the batch, counting from 0; a negative number counts back |
| Reference | `Id.reference(text)` | KMIP 3.0: a *Reference* |
| Name | `Id.byName(text)` | KMIP 3.0: the object whose *Name* is the text |

A server of KMIP 3.0 may name its objects by a *Reference* in its answers, and take nothing
else back. So give the next call the identifier as the response has it, a `string`
or an `Id` (the type `Identifier`), and not its `String(...)`; if you store the text,
store its `kind` with it.

`null` or `undefined` as the identifier of a [shortcut](shortcuts.md)
(`client.destroy(null)`, `batch.get(null)`) is a `TypeError`: without an identifier, in a
batch, the server takes the object of the request before. Write `Id.placeholder()` when it
is what you mean. An
empty text is sent as it is, and the server says that there is no such object.
`certify` takes `null` with a `certificateRequestValue`, which has the key in
it. A request object is sent as written, and so is an operation whose fields are
all optional (`client.archive()`): without an identifier, the server uses the
placeholder. `null` as the data is a `TypeError` too, and an empty `Uint8Array` is no data. It is right where the
call gives a digest (`digestedData`) or says that it is a part of a longer
operation (`correlationValue`, `initIndicator`, `finalIndicator`).

`id.kind` is a member of `IdKind`. A form the KMIP version of the connection
does not have is refused before it is sent. Inside an item built by hand,
`Item.uniqueIdentifier(tag, text, client.version)` writes an identifier as
that version does.

## Attributes

`Attributes` is a list of items, each an attribute. Its `add...` methods
check that the attribute can have that type, and return the list, so that
they chain. Whether the version of the connection has it is checked when
the request is sent.

<!-- node-example: bindings/node/tests/guide.ts#attributes -->
```ts
const attributes = new Attributes()
  .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
  .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256)
  .addUsage(CryptographicUsageMask.ENCRYPT)
  .addName('backups')
  .addText(Tag.OBJECT_GROUP, 'finance');
console.log(attributes);
console.log(attributes.length, attributes.has(Tag.OBJECT_GROUP), attributes.name);
console.log(attributes.get(Tag.OBJECT_GROUP)?.getText());
```

<!-- node-output: guide#attributes -->
```text
<Attributes CryptographicAlgorithm=AES, CryptographicLength=256, CryptographicUsageMask=Encrypt, Name='backups', ObjectGroup='finance'>
5 true backups
finance
```

| Method | Adds |
|---|---|
| `addName(text, nameType?)` | the attribute *Name* (an *Uninterpreted Text String* unless `NameType` says otherwise) |
| `addUsage(bits)` | *Cryptographic Usage Mask*, what `usage` of a shortcut adds |
| `addInteger`, `addLongInteger`, `addMask`, `addEnumeration`, `addBoolean`, `addText`, `addBytes` | an attribute whose value is of that type: `(tag, value)` |
| `addDateTime(tag, seconds)`, `addInterval(tag, seconds)` | a Date Time, an Interval |
| `addItem(item)` | any item: a structure (*Cryptographic Parameters*, *Link*, a vendor's attribute) or a value built with `Item` |
| `addRaw(item)` | any item, sent as it is and not checked: for what a server accepts that KMIP does not say |

`new Attributes(...items)` makes a list with copies of the items. A list is
read with `length`, `at(index)`, iteration, `has(tag)`, `get(tag)` (the
first with that tag, or `null`), `getAll(tag)` and `name` (the text of the
first *Name*). What is read is a copy. `clone()` copies the list, to change
it apart.

### Every attribute by its name

From 1.4.0 on, each attribute of KMIP also has a method that adds it, with the type of its
value, and a property that reads it, so that no tag is needed:

```js
const limited = new Attributes()
  .addComment('rotated each quarter')
  .addActivationDate(1767225600)
  .addUsageLimits({ total: 1000, unit: UsageLimitsUnit.OBJECT });
console.log(limited.comment, limited.activationDate, limited.usageLimits?.total);
```

The first attribute of that name is read, and `null` if the list has none, or
has it as another type than KMIP says: its item is still there, by tag. One that
is a structure throws what `fromItem` does ([below](#every-structure-of-kmip-by-its-fields)).
The links of KMIP 3.0 (*Private Key Link*, *Next Link*...) are each an
attribute that only 3.0 has; *Link* is the one of 2.0 and 2.1.

## Items

An `Item` is a tag, a type and a value, or a structure of items: anything
the specification defines.

<!-- node-example: bindings/node/tests/guide.ts#items -->
```ts
const parameters = Item.structure(
  Tag.CRYPTOGRAPHIC_PARAMETERS,
  Item.enumeration(Tag.PADDING_METHOD, PaddingMethod.PSS),
  Item.enumeration(Tag.HASHING_ALGORITHM, HashingAlgorithm.SHA_256),
  Item.integer(Tag.SALT_LENGTH, 32),
  Item.enumeration(Tag.MASK_GENERATOR, MaskGenerator.MGF1),
  Item.enumeration(Tag.MASK_GENERATOR_HASHING_ALGORITHM, HashingAlgorithm.SHA_256),
);
console.log(parameters.child(Tag.SALT_LENGTH)?.getInteger());
for (const child of parameters) console.log(child.tag === Tag.PADDING_METHOD, child.value);
console.log(parameters);
const json = parameters.encode(Encoding.JSON); // in any of the three encodings
console.log(json.toString());
console.log(Item.decode(json, Encoding.JSON).equals(parameters));
```

<!-- node-output: guide#items -->
```text
32
true 10
false 6
false 32
false 1
false 6
<Item CryptographicParameters={PaddingMethod=PSS, HashingAlgorithm=SHA_256, SaltLength=32, MaskGenerator=MGF1, MaskGeneratorHashingAlgorithm=SHA_256}>
{"tag":"CryptographicParameters","value":[{"tag":"PaddingMethod","type":"Enumeration","value":"PSS"},{"tag":"HashingAlgorithm","type":"Enumeration","value":"SHA_256"},{"tag":"SaltLength","type":"Integer","value":32},{"tag":"MaskGenerator","type":"Enumeration","value":"MGF1"},{"tag":"MaskGeneratorHashingAlgorithm","type":"Enumeration","value":"SHA_256"}]}
true
```

| To build | Use |
|---|---|
| A structure, with copies of the items given | `Item.structure(tag, ...children)`; `item.add(...children)` adds more |
| Integer, Long Integer, Big Integer | `Item.integer`, `Item.longInteger`, `Item.bigInteger` (a `bigint`, or the bytes of the two's complement) |
| Enumeration, mask, Boolean | `Item.enumeration`, `Item.mask`, `Item.boolean` |
| Text String, Byte String | `Item.text`, `Item.bytes`. The text of an item can have a zero character (`'\0'`), from 1.4.0 on, but it cannot be written in XML; a text field of a request or a structure refuses one |
| Date Time, Date Time Extended, Interval | `Item.dateTime` (seconds), `Item.dateTimeExtended` (microseconds), `Item.interval` (seconds) |
| KMIP 3.0's Identifier, Reference, Name Reference | `Item.identifier`, `Item.reference`, `Item.nameReference` |
| *Link* | `Item.link(linkType, uniqueIdentifier, version)`; `item.asLink()` reads one, in the form of any version |
| *Protocol Version* | `Item.protocolVersion(version)`; read with `getProtocolVersion()` |
| An item from TTLV, JSON or XML | `Item.decode(data, encoding?, naming?)` |
| The same, from data the program does not trust | `Item.decode(data, encoding, naming, { maxMessageSize: 65536, maxDepth: 8, maxMessageItems: 1000 })`, a `DecodeLimits`: the most bytes read, in the three encodings, the deepest nesting (at most 128) and, from 1.6.0 on, the most items, counting each structure and each field; beyond one it fails with `InvalidArgument`. One left out, or 0, is 16 MiB, 64 levels or 262,144 items (or one for each 64 bytes of `maxMessageSize` if that is more). Without the object, TTLV of any size and JSON and XML up to 16 MiB, nested up to 64 levels. From 1.4.0 on |

| To read | Use |
|---|---|
| Its tag and type | `item.tag`, `item.type` (an `ItemType`) |
| A value | `getInteger()`, `getLongInteger()`, `getEnumeration()`, `getBoolean()`, `getDateTime()`, `getInterval()`, `getText()`, `getBytes()`: `null` if it is not of that type. Or `value`, whatever the type. |
| What is inside a structure | `length`, `at(index)`, iteration, `child(tag)` (the first directly inside), `children(tag)`, `find(tag)` (the first at any depth) |
| The key of an object | `item.keyBytes(version)`: the *Key Material* of a key or a secret, in a format whose material is bytes, not wrapped. Anything else is an `InvalidArgument` whose hint says what to read instead (a certificate's bytes are its `child(Tag.CERTIFICATE_VALUE)`). |
| It as text for a person | `item.describe()`, one item on each line; `String(item)`, all on one line. `item.describe({ vendors: [Cosmian.PRODUCT] })` writes what is of those products by its name instead of its number (from 1.4.0 on) |
| It encoded | `item.encode(encoding?, naming?)`: a `Buffer` of TTLV, or of the UTF-8 text of JSON or XML |

- What is read from an item is a copy: changing it does not change its
  parent, and the reverse. `item.clone()` copies the whole.
- `item.equals(other)` compares tag, type and value all the way down; a *Big Integer* is its bytes, so `01` is not `00 01` (from 1.6.0 on; before, they were compared as TTLV writes them, which is what `encode()` gives). `===`
  compares the two objects.
- `describe()`, `String(item)`, `console.log(item)` and `JSON.stringify(item)`
  show the size of a Byte String or a Big Integer, which may be a key, and
  nothing of a password. `encode`, `value` and `getBytes()` give the value.
- An item is memory of the library. It is erased and freed when the object
  is collected, or at once with `item.dispose()`, which `Attributes` has too
  ([what is erased](safety.md#what-is-erased)).
- `naming` (`Naming`) says, for JSON and XML, which vendors' names are
  understood and how enumerations are written ([vendors](../vendors.md#json-and-xml)).

### Structures from named fields

Every structure of KMIP can be written and read [by its
fields](#every-structure-of-kmip-by-its-fields). Those a program builds most
also have a function that gives the item:

| Function | Structure | Where it goes |
|---|---|---|
| `cryptographicParameters({ ... })` | *Cryptographic Parameters*, every field optional (`CryptographicParametersFields`) | `cryptographicParameters` of Encrypt, Sign, MAC...; an attribute |
| `cryptographicDomainParameters({ recommendedCurve, qlength })` | *Cryptographic Domain Parameters* (`CryptographicDomainParametersFields`) | an attribute of Create Key Pair |
| `revocationReason(code, message?)` | *Revocation Reason* | `revoke` |
| `name(text)` | *Name* | Add Attribute, Modify Attribute |
| `Item.attributeReference(tag)`, `Item.attributeReference([vendor, name])` | *Attribute Reference*, to an attribute by its tag or to a vendor attribute by its name. From 1.5.0 on. | Adjust Attribute, Delete Attribute |
| `keyBlock({ keyFormatType, keyMaterial, ... })` | *Key Block* in the clear (`KeyBlockFields`) | inside the objects below |
| `symmetricKey({ ... })`, `privateKey({ ... })`, `publicKey({ ... })`, `secretData(type, { ... })` | the objects, from the same fields | `register` ([keys](keys.md#importing-and-exporting-keys)) |
| `certificate(certificateType, value)` | *Certificate* | `register` |

<!-- node-example: bindings/node/tests/guide.ts#structures -->
```ts
const parameters = cryptographicParameters({
  paddingMethod: PaddingMethod.PSS,
  hashingAlgorithm: HashingAlgorithm.SHA_256,
  saltLength: 32,
  maskGenerator: MaskGenerator.MGF1,
  maskGeneratorHashingAlgorithm: HashingAlgorithm.SHA_256,
});
console.log(parameters.describe());
console.log(revocationReason(RevocationReasonCode.KEY_COMPROMISE, 'laptop lost'));
const key = symmetricKey({
  keyFormatType: KeyFormatType.RAW,
  keyMaterial: randomBytes(32),
  cryptographicAlgorithm: CryptographicAlgorithm.AES,
  cryptographicLength: 256,
});
console.log(key.describe()); // the key shows its size
```

<!-- node-output: guide#structures -->
```text
CryptographicParameters
  PaddingMethod: PSS
  HashingAlgorithm: SHA_256
  SaltLength: 32
  MaskGenerator: MGF1
  MaskGeneratorHashingAlgorithm: SHA_256

<Item RevocationReason={RevocationReasonCode=KeyCompromise, RevocationMessage=laptop lost}>
SymmetricKey
  KeyBlock
    KeyFormatType: Raw
    KeyValue
      KeyMaterial: (32 bytes, hidden)
    CryptographicAlgorithm: AES
    CryptographicLength: 256
```

An enumeration takes any number, a vendor's too. A value of the wrong type is
a `TypeError` that names the field; a field of KMIP 3.0 (`kemAlgorithm`,
`deterministic`...) makes a request of an older version fail before anything
leaves.

### Every structure of KMIP by its fields

`types` (also `kmipkit/types`) has each structure the Rust API has as a type,
as a plain object with the same fields: `types.usageLimits`,
`types.keyWrappingSpecification`, `types.digest`, `types.splitKey`,
`types.opaqueObject`, `types.keyBlock` and the rest. `toItem` makes the `Item`
that a request, a list of attributes or another item takes, and `fromItem`
reads the one of a response. One inside another is given as it is, with no
item in between:

```ts
import { BlockCipherMode, types, UsageLimitsUnit, WrappingMethod } from 'kmipkit';

// Ask for a key wrapped with AES Key Wrap by the key `wrappingKey`.
const how = types.keyWrappingSpecification.toItem({
  wrappingMethod: WrappingMethod.ENCRYPT,
  encryptionKeyInformation: {
    uniqueIdentifier: wrappingKey,
    cryptographicParameters: { blockCipherMode: BlockCipherMode.NISTKEYWRAP },
  },
});
const { object } = await client.get(key, { keyWrappingSpecification: how });
const { keyBlock } = types.symmetricKey.fromItem(object);
console.log(keyBlock.wrappedKeyValue?.length, keyBlock.keyWrappingData?.wrappingMethod);

// An attribute: at most 1000 objects encrypted with a key.
const limits = types.usageLimits.toItem({ total: 1000, unit: UsageLimitsUnit.OBJECT });
```

From 2.0.0 on the fields of a structure can be given where its item is asked for, in a
request or in a shortcut, with no `toItem`. The fields of a managed object, of an
attribute and of a credential do not say which it is, so each is given by its name in
`types`, from 2.0.0 on:

```ts
import { RevocationReasonCode, UsageLimitsUnit } from 'kmipkit';

await client.revoke(key, { code: RevocationReasonCode.SUPERSEDED, message: 'a newer one' });
await client.addAttribute(key, { usageLimits: { total: 1000, unit: UsageLimitsUnit.OBJECT } });
```

What is read from a request is the `Item`.

What to know of them
([decision 0065](../decisions/0065-a-type-for-every-structure.md)):

- **Two types for each**: `types.UsageLimits` is what `fromItem` gives, every
  field there and `null` (or no elements) if absent; `types.Given<types.UsageLimits>`
  is what `toItem` takes, where what may be absent can be left out. What was
  read can be given again.
- **A whole message.** `types.requestMessage` and `types.responseMessage` are written in the version of their header.
  The library writes the *Batch Count* of KMIP 2.x, and a header on its own has none.
  Messages, headers and batch items each have `toItem` and `fromItem`.
  The message that a request hook is given is read with
  `types.requestMessage.fromItem(message)`, and one that arrived with
  `types.responseMessage.fromItem(Item.decode(got.rawTtlv))`.
  A payload is written as it is given: make it with the version of the header.
  A result that says *Operation Failed* and has no *Result Reason* is read, but it is an error to write it.
- **Other structures** are written as KMIP 2.1 writes them,
  or as 3.0 if they have fields only 3.0 has. A request sends each as its
  connection's version does, or fails if that version cannot say it. One of a
  response is read whatever its version.
- **Nothing is lost without a word.** A value of an enumeration the library
  does not know is its number. A field the structure has no place for, a
  required one that is absent or one repeated where it cannot be is an
  `InvalidArgument` that names it, and the item can still be read by tag.
- **The key of a key block is one of three**: `keyMaterial`, the bytes of most
  formats; `keyMaterialStructure`, an item that
  `types.transparentRsaPrivateKey` and the other transparent formats make and
  read (and `types.seedPrivateKey`); or `wrappedKeyValue`, with
  `keyWrappingData`.
- **Two of them have a `tag`**, because their item may have one of two.
  `types.keyInformation` is an *Encryption Key Information* or, with
  `Tag.MAC_SIGNATURE_KEY_INFORMATION`, a *MAC/Signature Key Information*;
  `types.rngParameters` is *RNG Parameters* or, with
  `Tag.RANDOM_NUMBER_GENERATOR`, a *Random Number Generator*. Absent is the
  first. Reading an item fills it, so what is read is written with the same
  tag; inside another structure the field decides it.
- **A credential for a request's header** is `types.credentialDevice`,
  `credentialAttestation`, `credentialOneTimePassword`,
  `credentialHashedPassword`, `credentialTicket`,
  `credentialUsernameAndPassword` or, in KMIP 3.0 only, `credentialPassword`
  and `credentialCertificate`: its item goes in `credentials` of the
  options or `client.addCredential`. The credentials KMIP 3.0 stores as objects
  are `types.passwordCredential`, `deviceCredential`, `otpCredential` and
  `hashedPasswordCredential`.
- **Keys and passwords**: `console.log` and `JSON.stringify` show
  `<redacted>` for those of what `fromItem` gave (not of a copy made with
  `{ ...it }`, nor of an object of the program). A key is a `Buffer`, to erase
  with `fill(0)`; a password is a string, which JavaScript cannot erase.

## Constants

Every number of KMIP 2.0, 2.1 and 3.0, from the tables of the specification
(`spec/` in the repository), named as the specification names them. They are
plain numbers: `Tag.STATE`, `State.ACTIVE`. Each table is an object and a
type, so `State` is also the type of a field.

- `Tag`: every tag.
- An object for each enumeration: `AdjustmentType`, `AlternativeNameType`,
  `AsynchronousIndicator`, `AttestationType`,
  `BatchErrorContinuationOption`, `BlockCipherMode`, `CancellationResult`,
  `CertificateRequestType`, `CertificateType`, `ClientRegistrationMethod`,
  `CredentialType`, `CryptographicAlgorithm`, `Data`,
  `DeactivationReasonCode`, `DerivationMethod`, `DestroyAction`,
  `DigitalSignatureAlgorithm`, `DrbgAlgorithm`, `EncodingOption`,
  `EndpointRole`, `Ephemeral`, `Fips186Variation`, `HashingAlgorithm`,
  `InteropFunction`, `ItemType`, `KemAlgorithm`, `KeyCompressionType`,
  `KeyFormatType`, `KeyRoleType`, `KeyValueLocationType`, `KeyWrapType`,
  `LinkType`, `MaskGenerator`, `NameType`, `NistKeyType`, `ObjectClass`,
  `ObjectGroupMember`, `ObjectType`, `Operation`, `OtpAlgorithm`,
  `PaddingMethod`, `Pkcs11Function`, `Pkcs11ReturnCode`, `ProcessingStage`, `ProfileName`,
  `ProtectionLevel`, `PutFunction`, `QueryFunction`, `RecommendedCurve`,
  `ResultReason`, `ResultStatus`, `RevocationReasonCode`, `RngAlgorithm`, `RngMode`,
  `RotateNameType`, `SecretDataType`, `ShreddingAlgorithm`,
  `SplitKeyMethod`, `SplitKeyPolynomial`, `State`, `TicketType`,
  `UniqueIdentifier`, `UnwrapMode`, `UsageLimitsUnit`,
  `ValidationAuthorityType`, `ValidationType`, `ValidityIndicator`,
  `WrappingMethod`.
- One for each mask, whose bits are joined with `|`:
  `CryptographicUsageMask`, `ObjectClassMask`, `ProtectionStorageMask`,
  `StorageStatusMask`.
- `TAG_EXTENSION_FIRST`, `TAG_EXTENSION_LAST` and
  `ENUMERATION_EXTENSION_FIRST`: where the numbers KMIP leaves to extensions
  start and end.

The compiler does not say that a value belongs to another enumeration: a
vendor's number, or one of a later version, may go in any. The library checks
it when the request is sent.

And the numbers of the library itself:

| Table | Members | Used by |
|---|---|---|
| `Status` | `OK`, `CONFIGURATION`, `CONNECTION`, `TIMEOUT`, `TLS`, `INVALID_REQUEST`, `INVALID_RESPONSE`, `SERVER`, `PENDING`, `NOT_PERFORMED`, `POOL_TIMEOUT`, `NO_COMMON_VERSION`, `HTTP`, `LISTENER_CLOSED`, `REFUSED`, `PLAN_CHANGED`, `INVALID_ARGUMENT`, `INTERNAL`, `INTEGRITY`, `CANCELLED` | `error.kind` ([errors](errors.md)) |
| `Version` | `V2_0`, `V2_1`, `V3_0`: the major in the high byte, the minor in the low (`0x0201`) | `options.versions`, `client.version` |
| `Encoding` | `TTLV`, `JSON`, `XML` | `options.encoding`, `item.encode` |
| `TlsVersion` | `TLS_1_2`, `TLS_1_3` | `options.minimumTlsVersion`, `options.maximumTlsVersion` |
| `Connection` | `PERSISTENT`, `PER_REQUEST` | `options.connection` |
| `EnumerationNames`, `ExtensionNames`, `TagNames` | `BY_NAME`, `HEXADECIMAL` | [settings](settings.md#server-compatibility) |
| `MaskNames` | `BY_NAME`, `NUMBER` | the same |
| `JsonNumbers` | `NUMBER`, `HEXADECIMAL` | the same |
| `JsonDateTimes` | `TEXT`, `HEXADECIMAL` | the same |
| `StructureTypes`, `XmlNamespace` | `OMITTED`, `WRITTEN` | the same |
| `TextReading` | `LENIENT`, `STRICT` | the same |
| `UnreadableAttributes` | `FAIL`, `KEEP` | the same |
| `IdentifierCheck` | `MATCH`, `OFF` | the same |
| `Negotiation` | `UNREADABLE_IS_REFUSAL`, `ONLY_REFUSALS` | `options.negotiation` |
| `EventKind` | `REQUEST`, `RESPONSE`, `RECONNECTING`, `RETRYING`, `FAILED`, `CALL`, `POOL_WAITED` | `event.kind` ([diagnostics](diagnostics.md#tracing-every-exchange)) |
| `ServeEnd` | `CLOSED`, `ROLES_RESTORED` | what `serve` gives ([answering the server](server-requests.md)) |
| `IdKind` | `TEXT`, `REFERENCE`, `NAME`, `PLACEHOLDER`, `INDEX` | `id.kind` |
| `DataKind` | `BYTES`, `OUTPUT_OF`, `INDEX` | `dataSource.kind` |

Names at run time, from the library's tables:

| Function | Gives |
|---|---|
| `tagName(tag)` | The name of a tag in the specification (`'Unique Identifier'`), or `null` |
| `valueName(tag, value)` | The name of a value of the enumeration that the tag holds, or of one bit of its mask; or `null` |
| `maskDescribe(tag, bits)` | The bits of a mask by name, joined with `' \| '` |
| `tagInVersion(tag, version)` | Whether that version has the tag |
| `valueInVersion(tag, value, version)` | The same of a value of the enumeration, or of one bit of the mask. From 1.6.0 on |
| `tagFromName(name)` | The tag with that name, of the specification (`'Unique Identifier'`) or of JSON and XML (`'UniqueIdentifier'`), as it is written there, or `null`: for a name read from a configuration. From 1.6.0 on |
| `valueFromName(tag, name)` | The same of a value: `valueFromName(Tag.HASHING_ALGORITHM, 'SHA-256')`, or `'SHA_256'`. From 1.6.0 on |
| `tagWireName(tag)`, `valueWireName(tag, value)` | The names of `tagName` and `valueName` as JSON and XML have them (`'UniqueIdentifier'`, `'SymmetricKey'`), or `null`. From 1.6.0 on |
| `allTags()` | Every tag of KMIP 2.0, 2.1 and 3.0, in the order of their numbers. From 1.6.0 on |
| `valuesOf(tag)` | Every value of the enumeration that the tag holds, or every bit of its mask; none if it holds neither. From 1.6.0 on |
| `versionName(version)` | `'2.1'` for `Version.V2_1`; of a version the library does not speak too |
| `statusName(status)` | The name of a `Status` (`'TIMEOUT'`) |
| `enumName(table, value)` | The name of a member in any table of this page: `enumName(State, 2)` is `'ACTIVE'` |

A *PKCS#11 Function* and a *PKCS#11 Return Code* have the names of PKCS#11
(`C_Initialize`, `OK`), from 1.6.0 on: a message has their number.

`libraryVersion()`, `abiVersion()`, `opensslVersion()` and `libraryPath()`
say which library is loaded ([installation](install.md#how-the-library-is-found)).
A vendor's tags and values are in [vendors](vendors.md).

## Requests as objects

A method of the client builds the request and sends it. The request can be
built first, to keep it, check it, show it, put it in a batch or send it
later:

```ts
import { GetRequest, getRequest, KeyFormatType } from 'kmipkit';

const request = new GetRequest({ uniqueIdentifier: key, keyFormatType: KeyFormatType.RAW });
const same = getRequest(key, { keyFormatType: KeyFormatType.RAW }); // as the method is written
await client.validateRequest(request); // fails as send would; sends nothing
console.log(await client.previewRequest(same)); // the message, without its secrets; sends nothing
const got = await client.send(request); // a GetResponse
```

| Method of `Client` | Does |
|---|---|
| `send(request, call?)` | Sends any `Request` and gives its `Response`: the type of one follows from the other |
| `sendRaw(request, call?)` | Sends it and gives the payload of the response as an `Item`, without reading it: to see what a server that does not follow KMIP answered |
| `sendOperation(number, fields?, call?)` | Sends an operation with a payload you write ([below](#a-payload-you-write-yourself)) |
| `exchange(message, call?)` | Sends a message you encoded ([below](#a-message-already-encoded)) |
| `validateRequest(request, call?)` | Every check `send` makes before sending ([diagnostics](diagnostics.md#checking-and-previewing-a-request)) |
| `previewRequest(request, call?)` | The whole message as text, without what may be secret |

`AsyncPool` has them all. `REQUESTS` maps the number of each operation
(`Operation.GET`) to its request class.

## More than the fields: `call`

`call` says what a request is sent with besides its own fields. Every method
of an operation takes it, among the fields:

```ts
import { AsynchronousIndicator, Pending } from 'kmipkit';

try {
  await client.destroy(key, {
    call: { asynchronous: AsynchronousIndicator.OPTIONAL, exchangeTimeoutMs: 5_000 },
  });
} catch (error) {
  if (!(error instanceof Pending)) throw error;
  await client.poll({ asynchronousCorrelationValue: error.correlationValue });
}
```

| Field of `Call` | Default | Meaning |
|---|---|---|
| `asynchronous` | nothing is said, which a server takes as Prohibited | Whether the server may answer later; an answer left pending is a `Pending` error ([batches](batches.md#asynchronous-operations)) |
| `extensions` | none | Items with a vendor's tag, sent after the fields of the request ([vendors](vendors.md)) |
| `valuesAsGiven` | `false` | Send enumeration values as given, without checking that the KMIP version in use defines them |
| `exchangeTimeoutMs` | the connection's | The longest the exchange of this request may take, in milliseconds |
| `signal` | none | An `AbortSignal` that [cancels it](concurrency.md#cancelling-a-request). Of an `AsyncPool` only |
| `clientCorrelationValue` | none is sent | The *Client Correlation Value* of the header: a text a server may write in its logs |
| `headerFields` | the connection's | Other fields of the header, such as the *Maximum Response Size* ([settings](settings.md#the-fields-of-the-request-header)) |
| the fields of `Settings` | the connection's | How this request is written and read ([settings](settings.md#call)) |

## A payload you write yourself

`client.sendOperation` takes the number of an operation of KMIP, from 1.5.0 on,
and the fields of its *Request Payload* as you write them: for a field that its
own request does not have. The payload of the answer comes back as an item,
unread:

```ts
import { Item, Operation, Tag } from 'kmipkit';

const answer = await client.sendOperation(Operation.GET, [Item.text(Tag.UNIQUE_IDENTIFIER, key)]);
console.log(answer.child(Tag.SYMMETRIC_KEY)?.describe());
```

The fields are sent as given: the library checks none of them, and the server
says what is wrong with them. The rest is as in the operation's own request: the
credentials, the request hook, whether it is sent again, and that the answer is
about the object the payload names. An operation the KMIP version of the
connection does not have, and a number that is of no operation, are an
`InvalidRequest`, and nothing is sent. `AsyncPool.sendOperation` does it in a
pool, and `Batch.addOperation` in a batch, whose answer `BatchResults.get`
gives.

## A message already encoded

`client.exchange` sends a whole request message that the program encoded, in
TTLV, through the connection of the client, and gives the answer in TTLV: to
send again a message that was kept, or to see what a server does with one that
is not valid. From 1.5.0 on.

```ts
import type { Client } from 'kmipkit';
import { Item } from 'kmipkit';

async function sendKept(client: Client, message: Buffer): Promise<Item> {
  const answer = await client.exchange(message, { exchangeTimeoutMs: 10_000 });
  return Item.decode(answer);
}
```

**The credentials of the client are not added**: the message has to have its
own, or the server has to know the client by its certificate. The message is
sent as it is, and the answer is not judged: a refusal of the server is an
answer as any other, not an exception. What is of the connection holds: its
limits of size, its time limits (`Call.exchangeTimeoutMs` for this message), its
encoding (a connection in JSON or XML translates the two), opening it again when
it was lost, and the trace. A message that may have reached the server is never
sent again. The [request hook](request-hook.md) is shown it, and lets it go or
refuses it. `AsyncPool.exchange` does it in a pool.

### The payload as an item

The payload that goes in such a message is made from the typed request, and the one of an answer
is read as the typed response, both in the version of the message. From 1.6.0 on.

```ts
import type { Client } from 'kmipkit';
import { GetRequest, GetResponse, Operation } from 'kmipkit';

async function get(client: Client, id: string): Promise<GetResponse> {
  const payload = new GetRequest({ uniqueIdentifier: id }).toItem(client.version);
  const answer = await client.sendOperation(Operation.GET, [...payload]);
  return GetResponse.fromItem(answer, client.version);
}
```

It works for every operation, both ways: a request from its item too, as a transport of the program
gets one or a [request hook](request-hook.md) sees one, and the item of a response, for a transport that
answers by itself. The `extensions` of a response go with it, and nothing else of what surrounds it. A request that the version cannot say is an `InvalidRequest`, and an
item that is not the payload of that operation an `InvalidArgument`. The whole message, with its
header and its batch items, [has its types too](#every-structure-of-kmip-by-its-fields): `types.requestMessage` and `types.responseMessage`.

## Without a server

Over a [transport](connecting.md#custom-transports) that sends nothing,
every request can be checked and shown in any version: for tests, and to see
what a request will look like before a server is at hand.

<!-- node-example: bindings/node/tests/guide.ts#offline -->
```ts
const nowhere: Transport = {
  exchange: () => {
    throw new Error('nothing is sent');
  },
};
const client = await Client.over(nowhere, Version.V2_1);
const request = encryptRequest('key-1', Buffer.from('the data'), {
  cryptographicParameters: cryptographicParameters({
    blockCipherMode: BlockCipherMode.GCM,
    ivLength: 96, // in bits
    tagLength: 16, // in bytes: GCM needs both
    randomIv: true, // the server makes the IV
  }),
});
await client.validateRequest(request);
console.log(await client.previewRequest(request));
await client.close();
```

<!-- node-output: guide#offline -->
```text
RequestMessage
  RequestHeader
    ProtocolVersion
      ProtocolVersionMajor: 2
      ProtocolVersionMinor: 1
    BatchCount: 1
  BatchItem
    Operation: Encrypt
    RequestPayload
      UniqueIdentifier: key-1
      CryptographicParameters
        BlockCipherMode: GCM
        RandomIV: true
        IVLength: 96
        TagLength: 16
      Data: (8 bytes, hidden)
```
