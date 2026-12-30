# Vendor extensions

Part of the [Node.js guide](../node.md). KMIP lets a product add tags of its
own and values to the enumerations. Two products may give one number
different meanings, so the library takes a vendor's number for nothing until
the program says whose it is. A program that uses only what KMIP defines
needs nothing of this page. The design, and how a vendor's tables are added:
[vendors.md](../vendors.md).

The package has an object for each product that the library has the tables
of: today one, `Cosmian`, for Eviden KMS (formerly Cosmian KMS), read at version 5.30.0.

Eviden KMS still identifies itself by its old name, `Cosmian KMS`, and its profile and its
vendor names keep it.

| | |
|---|---|
| `Cosmian.PRODUCT` | Its name, `'Cosmian KMS'` |
| `Cosmian.Tag` | The tags it adds: `Cosmian.Tag.CERTIFICATE_ATTRIBUTES` |
| `Cosmian.BlockCipherMode`, `Cosmian.CryptographicAlgorithm`... | The values it adds to that enumeration |
| `Cosmian.certificateAttributes({ ... })` | Its *Certificate Attributes* ([below](#cosmian-kms-the-subject-of-a-certificate)) |

## Sending and reading

<!-- node-example: bindings/node/tests/guide.ts#vendors -->
```ts
const algorithm = Cosmian.CryptographicAlgorithm.COVERCRYPT;
const show = () => new Attributes().addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, algorithm);
console.log(show()); // a number: whose is it?

const subject = Item.structure(
  Cosmian.Tag.CERTIFICATE_ATTRIBUTES,
  Item.text(Tag.CERTIFICATE_SUBJECT_CN, 'payments'),
);
console.log(subject.encode(Encoding.JSON).toString());
const naming = { vendors: [Cosmian.PRODUCT], vendorNames: true };
console.log(subject.encode(Encoding.JSON, naming).toString());

// The number of a name the vendor writes, for a name read at run time.
console.log(vendorValue('Cosmian KMS', Tag.BLOCK_CIPHER_MODE, 'GCMSIV').toString(16));
```

<!-- node-output: guide#vendors -->
```text
<Attributes CryptographicAlgorithm=0x88800004>
{"tag":"0x540001","value":[{"tag":"CertificateSubjectCN","type":"TextString","value":"payments"}]}
{"tag":"CertificateAttributes","value":[{"tag":"CertificateSubjectCN","type":"TextString","value":"payments"}]}
80000002
```

- A vendor's value goes where the standard ones go. A vendor's tag makes an
  `Item`, and goes among attributes with `addItem`.
- A field of the request with a vendor's tag goes in `call: { extensions:
  [item] }`, or, in a batch, to one request with
  `batch.extensions(receipt, [item])`.
- What a response has with a vendor's tag is in `response.extensions`, or
  among its attributes.

## Vendor attributes by vendor and name

A *Vendor Attribute* has no tag of its own: it is named by its *Vendor
Identification* and its *Attribute Name*, both compared exactly
([vendors.md](../vendors.md#vendor-attributes-by-vendor-and-name)). A pair of
texts is its name wherever one is taken:

```ts
import { Item } from 'kmipkit';

const tier = ['example', 'tier'] as const;
await client.addAttribute(key, Item.vendorAttribute(tier, 'gold'));

const read = await client.getAttributes(key, { attributeReferences: [tier] });
console.log('tier:', read.attributes.vendorAttribute(tier)?.value ?? 'not given');

await client.deleteAttribute(key, tier);
```

The pair is the type `VendorAttributeName`, and the value a
`VendorAttributeValue`. A list of attributes takes one with
`addVendorAttribute(name, value)`.
The names of Eviden KMS are constants, each with its vendor
([the list](../vendors.md#the-vendor-attributes-of-cosmian-kms)). A certificate that is valid for a year:

```ts
import { Attributes, Cosmian } from 'kmipkit';

await client.certify(publicKey, {
  attributes: new Attributes().addVendorAttribute(Cosmian.Attribute.REQUESTED_VALIDITY_DAYS, 365),
});
```

The value is one of these; anything else is refused:

| Value | Type of KMIP |
|---|---|
| `string` | Text String |
| `number` | Integer: a whole one of 32 bits |
| `boolean` | Boolean |
| `Date` | Date Time, to the second |
| `Uint8Array` | Byte String |
| `Item` with the tag `Tag.ATTRIBUTE_VALUE` | that of the item |

For a server that was given another vendor, write the pair:
`['other', Cosmian.Attribute.TAG[1]]`.

## Cosmian KMS: the subject of a certificate

Eviden KMS 5.30.0 refuses the attributes that KMIP has for the subject of
*Certify* and reads a structure of its own, with 24 fields.
`Cosmian.certificateAttributes` builds it from those the program gives (their
type is `CertificateAttributesFields`, exported from 1.4.0 on):

```ts
import { Attributes, Cosmian } from 'kmipkit';

const subject = Cosmian.certificateAttributes({
  subjectCn: 'payments.example.com',
  subjectO: 'Example',
  subjectC: 'ES',
});
const certified = await client.certify(publicKey, {
  attributes: new Attributes().addItem(subject),
});
```

[`certificate.ts`](../../bindings/node/examples/certificate.ts) sends it when
`KMIP_PROFILE` names Eviden KMS. It is an adaptation to one server, recorded
in [interop.md](../interop.md), and nothing sends it unless the program does.

## Declaring the server's product

`vendors` in the options, or `client.addVendor(...)`, says which products the
server is: a name, or `{ product, version }`. It never changes what a request
means. It names the vendor's tags, and the values of its enumerations, in traces
and previews (a text or a number under such a tag is
[`(hidden)`](../diagnostics.md#what-a-trace-never-shows) all the same), reads its names
in JSON and XML, writes them with `extensionNames: ExtensionNames.BY_NAME`,
and with a `version` refuses what that version does not have. A
[profile](connecting.md#a-server-that-is-not-strict-its-profile) declares its
product.

`vendorProducts()` lists the products the library has, `vendorProduct('cosmian')`
gives the full name of one, and `vendorTag(product, name)` and
`vendorValue(product, tag, name)` the numbers of the names a vendor writes (0
if not known).

`vendorTags(product)` and `vendorValues(product)` list everything the product
adds, each a `VendorEntry` with its number (`value`), its names (`name` for
people, `wireName` in JSON and XML), the type of a tag (`itemType`) or the
enumeration of a value (`enumeration`, and the `tags` that hold it), and the
versions of the product that have it (`since`, `until`; `introduced`, whether
it appeared in the first or that is only the oldest one checked) (from 1.4.0
on).

## Defining your own vendor

A product the library does not have is described in a file, a `vendor.yaml` in
[the format of the library's own tables](../../vendors/README.md), which `loadVendor`
reads for the rest of the program (`loadVendorText`, its text). From then on the
library takes the name of the product wherever it takes one:

```ts
import { Client, Item, loadVendor, Tag, vendorTag, vendorValue } from 'kmipkit';

const acme = loadVendor('vendor.yaml'); // 'Acme KMS'
const client = await Client.connect({
  ...options,
  vendors: [{ product: acme, version: [2, 1, 0] }],
});
const rack = vendorTag(acme, 'RackPosition');
const tokenize = vendorValue(acme, Tag.OPERATION, 'Tokenize');
await client.sendOperation(tokenize, [Item.integer(rack, 7)]);
```

The names in JSON and XML, the text for a person and the check of the product's
version are then those of any other product. The same file loaded again changes
nothing. One that is not in the format is refused with all that is wrong, each thing with its line
and what it must be, in the text of one error (`kmipkit vendor check` says the same
[before a program does](../cli/vendor.md#kmipkit-vendor-check-file)); one that says something else than the tables the library
has of that product is refused too:
`InvalidArgument`. The vendor attributes of the file are checked and not kept: they need
no table ([by vendor and name](#vendor-attributes-by-vendor-and-name)). From
1.5.0 on; a file of then, without `format`, is still loaded.

Each of the things that are wrong is a value too, with its line, its column, its key and what it is:
`problems` of the error. And `validateVendor(text)` checks the text of a file without loading
it, as `kmipkit vendor check` does: there, a file without `format` is refused. Both from 1.6.0 on.

An enumeration of the product's own has the name of its tag, and its values are asked
for with that tag, as those of KMIP are with the tag of KMIP:
`vendorValue(acme, vendorTag(acme, 'RackColor'), 'DarkRed')`. From 1.6.0 on.

To have the constants of the product in the library, for everybody:
[adding a vendor](../vendors.md#adding-a-vendor).

## Operations of a vendor

An operation KMIP does not define, whose number is `0x80000000` to
`0x8FFFFFFF`, is asked for by its number and the fields of its *Request
Payload*, with `Client.sendOperation` (or `AsyncPool.sendOperation`). What
comes back is the *Response Payload* as the server sent it:

```ts
import { Item, Tag } from 'kmipkit';

// 0x80000001 stands for the number the vendor documents.
const answer = await client.sendOperation(0x80000001, [Item.text(Tag.COMMENT, 'hello')]);
console.log(answer.child(Tag.COMMENT)?.value);
```

It is a call as any other: the version, the credentials and the header of
the connection, its errors and its trace. The library cannot know what the
operation does, so the request is sent again only if nothing of it had been
sent. In a batch it is `Batch.addOperation`, whose answer `BatchResults.get`
gives. From 1.4.0 on. Both take the number of an operation of KMIP too, for a
payload of the program's own
([requests](requests.md#a-payload-you-write-yourself)).

## Message Extensions

A *Message Extension* is what a vendor lets a client say of a request beside its
payload: its *Vendor Identification*, whether it is critical, and its fields. A
server that does not know a critical one refuses the whole message, and may go
on without one that is not critical.

```ts
import { GetRequest, Item } from 'kmipkit';

// 0x540001 stands for a tag the vendor documents.
const tier = {
  vendorIdentification: 'example',
  criticalityIndicator: false,
  vendorExtension: [Item.text(0x540001, 'gold')],
};
const got = await client.send(new GetRequest({ uniqueIdentifier: 'an-id' }), {
  messageExtensions: [tier],
});
for (const extension of got.messageExtensions) console.log(extension.vendorIdentification);
```

The extensions of the answer that are not critical come in `messageExtensions`
of the response, for the program to look at. The library knows none, so an
answer with a critical one is an error, as KMIP says. In a batch,
`Batch.messageExtensions` gives them to one request. `sendRaw` and
`sendOperation` send them and give only the payload of the answer. From 1.5.0
on.

## Limits

A vendor's field is kept in a payload and among attributes, not inside
another structure of KMIP ([vendors.md](../vendors.md#limits)).
