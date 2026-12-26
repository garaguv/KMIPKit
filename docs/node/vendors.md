# Vendor extensions

Part of the [Node.js guide](../node.md). KMIP lets a product add tags of its
own and values to the enumerations. Two products may give one number
different meanings, so the library takes a vendor's number for nothing until
the program says whose it is. A program that uses only what KMIP defines
needs nothing of this page. The design, and how a vendor's tables are added:
[vendors.md](../vendors.md).

The package has an object for each product that the library has the tables
of: today one, `Cosmian`, for Cosmian KMS, read at version 5.30.0.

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

The other way of KMIP for an attribute of a vendor is an *Attribute* that
names itself. Its reference is a structure with the vendor and the name:

```ts
import { Item, Tag } from 'kmipkit';

const names = [
  Item.text(Tag.VENDOR_IDENTIFICATION, 'example'),
  Item.text(Tag.ATTRIBUTE_NAME, 'tier'),
];
await client.addAttribute(
  key,
  Item.structure(Tag.ATTRIBUTE, ...names, Item.text(Tag.ATTRIBUTE_VALUE, 'gold')),
);

const reference = Item.structure(Tag.ATTRIBUTE_REFERENCE, ...names);
const read = await client.getAttributes(key, { attributeReferences: [reference] });
await client.deleteAttribute(key, reference);
```

## Cosmian KMS: the subject of a certificate

Cosmian KMS 5.30.0 refuses the attributes that KMIP has for the subject of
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
`KMIP_PROFILE` names Cosmian KMS. It is an adaptation to one server, recorded
in [interop.md](../interop.md), and nothing sends it unless the program does.

## Declaring the server's product

`vendors` in the options, or `client.addVendor(...)`, says which products the
server is: a name, or `{ product, version }`. It never changes what a request
means. It names the vendor's values in traces and previews, reads its names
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

## Limits

A vendor's field is kept in a payload and among attributes, not inside
another structure of KMIP ([vendors.md](../vendors.md#limits)).
