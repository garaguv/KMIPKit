# Vendor extensions

Part of the [Java guide](../java.md). KMIP lets a vendor add tags and
enumeration values of its own. A program that uses only what KMIP defines
needs nothing of this page. [vendors.md](../vendors.md) has the rules, which
are the same in every language, and
[what is included](../vendors.md#what-is-included): today, the tables of one
product, Eviden KMS (formerly Cosmian KMS). This page is how Java spells it.

Eviden KMS still identifies itself by its old name, `Cosmian KMS`, and its profile and its
vendor names keep it.

| In Java | What it is |
|---|---|
| `io.github.kmipkit.vendors.Cosmian` | The product's tags and values, as `int` constants, and its name (`Cosmian.PRODUCT`). Generated from the same tables as the library's. |
| `Vendor.of(Cosmian.PRODUCT)`, `Vendor.of(Cosmian.PRODUCT, 5, 30, 0)` | "The server is this product", in any version or in that one. |
| `ClientOptions.vendor(vendor)`, `client.addVendor(vendor)` | Tells a client: from the start, or from now on. Either way a request that uses what the product's version does not have fails without being sent, and the product's names in JSON and XML (its tags, enumerations...) are read; they are written only with `ExtensionNames.BY_NAME` ([below](#json-and-xml)). |
| `io.github.kmipkit.vendors.Cosmian.CertificateAttributes` | Eviden KMS's *Certificate Attributes*, the subject of *Certify* as that server reads it ([below](#cosmian-kms-certificate-attributes)). |
| `Attributes.addItem(item)` | A vendor's attribute, sent among the others. |
| `getAttributes(id).attribute(reference)`, `deleteAttribute(id, reference)` | A vendor's attribute asked for or deleted by its *Attribute Reference* ([below](#vendor-attributes-by-vendor-and-name)). |
| `Call.extension(item)` | A vendor's field of a request, sent after the request's own. |
| `Batch.extensions(receipt, items)` | The same, for one request of a batch. |
| `response.extensions()` | The vendor's fields of a response, as items. |
| `Kmip.vendorTag`, `Kmip.vendorValue`, `Kmip.vendorProducts()` | The same numbers found by name, at run time. |
| `Kmip.vendorTags(product)`, `Kmip.vendorValues(product)` | Everything the product adds, each a `VendorEntry` with its number (`value`), its names (`name` for people, `wireName` in JSON and XML), the type of a tag (`itemType`) or the enumeration of a value (`enumeration`, and the `tags` that hold it), and the versions of the product that have it (`since`, `until`; `introduced`, whether it appeared in the first or that is only the oldest one checked) (from 1.4.0 on). |
| `Naming` | Reading and writing an item in JSON or XML with a vendor's names. |

## Sending

Because the constants of the binding are `int`, a vendor's value goes where
the standard one would, with nothing to convert:

```java
// A value the vendor adds to an enumeration of KMIP.
Attributes covercrypt = new Attributes()
    .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, Cosmian.CryptographicAlgorithm.COVERCRYPT);

// An attribute with a tag of the vendor: a structure, as an item.
Item subject = Cosmian.CertificateAttributes.subject("service.example.com").item();
CertifyRequest request = new CertifyRequest()
    .uniqueIdentifier(publicKey)
    .attributes(new Attributes().addItem(subject));
```

The constants are inside the class of the product by their kind: a tag is in
`Cosmian.Tag`, and a value in the class of the standard enumeration it extends
(`Cosmian.CryptographicAlgorithm`, `Cosmian.KeyFormatType`).
[`Certificate.java`](../../bindings/java/examples/Certificate.java) is a
whole program that sends a vendor's attribute (`KMIP_PROFILE="Cosmian KMS 5.30.0"`).

## Vendor attributes by vendor and name

A *Vendor Attribute* has no tag of its own: it is named by its *Vendor
Identification* and its *Attribute Name*, both compared exactly
([vendors.md](../vendors.md#vendor-attributes-by-vendor-and-name)). Its name
is a `VendorAttributeName`:

```java
VendorAttributeName tier = VendorAttributeName.of("example", "tier");
client.addAttribute(key, Item.vendorAttribute(tier, "gold")).send();

Attributes read = client.getAttributes(key).attribute(tier).send().attributes();
Item value = read.vendorAttribute(tier);
System.out.println(value == null ? "no tier" : value.textValue());

client.deleteAttribute(key, tier).send();
```

A request with a list of attributes takes one with
`.vendorAttribute(name, value)`, and `Attributes` with
`addVendorAttribute(name, value)`. The names of Eviden KMS are constants, each with its vendor
([the list](../vendors.md#the-vendor-attributes-of-cosmian-kms)). A certificate that is valid
for a year:

```java
client.certify(publicKey)
    .vendorAttribute(Cosmian.Attribute.REQUESTED_VALIDITY_DAYS, 365)
    .send();
```

The value is one of these; anything else is refused:

| Value | Type of KMIP |
|---|---|
| `String` | Text String |
| `Integer` | Integer |
| `Long` | Long Integer |
| `Boolean` | Boolean |
| `Instant` | Date Time, to the second |
| `byte[]` | Byte String |
| `Item` with the tag `Tag.ATTRIBUTE_VALUE` | that of the item |

For a server that was given another vendor, write the pair:
`VendorAttributeName.of("other", Cosmian.Attribute.TAG.attributeName())`.

## Cosmian KMS: Certificate Attributes

KMIP gives the subject and the issuer of the certificate *Certify* makes as
one attribute per field: *Certificate Subject CN*, *Certificate Subject O*...
(`addText(Tag.CERTIFICATE_SUBJECT_CN, ...)`, [keys](keys.md)). Eviden KMS
5.30.0 refuses them ("Certify from Subject: the subject name is not found in
the attributes") and reads the subject only from a structure of its own,
*Certificate Attributes* (`Cosmian.Tag.CERTIFICATE_ATTRIBUTES`), with all of
its 24 fields, the empty ones too
([interop.md](../interop.md#cosmian-kms-5300)). `Cosmian.CertificateAttributes`
builds it: one setter per field, named as the KMIP attribute
(`subjectCn` is *Certificate Subject CN*, `issuerDnQualifier` is
*Certificate Issuer DN Qualifier*), every field empty until set, and `item()`
for the request:

```java
Item subject = new Cosmian.CertificateAttributes()
    .subjectCn("backup-signer")
    .subjectO("Example")
    .subjectC("ES")
    .item();
Id issued = client.certify(new CertifyRequest()
        .uniqueIdentifier(publicKey)
        .attributes(new Attributes().addItem(subject)))
    .uniqueIdentifier();
```

`Cosmian.CertificateAttributes.subject(commonName)` is the common name alone.
It is the structure of the Rust `vendors::cosmian::CertificateAttributes` and
of C's `kmip_item_cosmian_certificate_attributes`, item for item. Nothing sends it
unless the program does: to a server that follows KMIP, send the standard
attributes. [`Certificate.java`](../../bindings/java/examples/Certificate.java)
sends one or the other (`KMIP_PROFILE="Cosmian KMS 5.30.0"`).

## Declaring the server's product

A client that is told checks what the product's version has before
sending, and reads the product's names in JSON and XML (writing them is
[a setting of its own](#json-and-xml))
([the version of the product](../vendors.md#the-version-of-the-product)):

```java
static Client toCosmian(ClientOptions options) {
    return Client.connect(options.vendor(Vendor.of(Cosmian.PRODUCT, 5, 30, 0)));
}
```

`Vendor.of("cosmian")` works too: a product is found by its full name or by
its first word. A product the library has no tables for is a
`KmipException` of the kind `INVALID_ARGUMENT` when the client is made.

## Receiving

Nothing is interpreted until the program asks. A vendor's attribute arrives
among the others, as the item it is; a vendor's field of a response is in
`response.extensions()`:

```java
Attributes read = client.getAttributes(new GetAttributesRequest().uniqueIdentifier(key)).attributes();
Item fromVendor = read.first(Cosmian.Tag.CERTIFICATE_ATTRIBUTES);
if (fromVendor != null) {
    System.out.println(fromVendor.describe());
}
```

## Names at run time

```java
System.out.println(Kmip.vendorProducts());                                    // [Cosmian KMS]
int tag = Kmip.vendorTag(Cosmian.PRODUCT, "CertificateAttributes");           // Cosmian.Tag.CERTIFICATE_ATTRIBUTES
int value = Kmip.vendorValue(Cosmian.PRODUCT, Tag.RECOMMENDED_CURVE, "CURVEED25519");   // Cosmian.RecommendedCurve.CURVE_ED25519
```

The names are the ones the product writes in JSON and XML
([`wire_name`](../../vendors/README.md#of-a-row) of its file), not the names of the constants.
Both return 0 for a name the product does not have.

## JSON and XML

In JSON and XML a vendor's items are written in hexadecimal unless told
otherwise, since KMIP gives them no names
([JSON and XML](../vendors.md#json-and-xml)). For a connection that is
`ClientOptions.extensionNames(ExtensionNames.BY_NAME)`; for an item encoded
by hand it is a `Naming`:

```java
Item item = Cosmian.CertificateAttributes.subject("a name").item();
Naming cosmian = new Naming().vendor(Cosmian.PRODUCT).vendorNames(true);
byte[] json = item.encode(Encoding.JSON, cosmian);
Item back = Item.decode(Encoding.JSON, json, cosmian);
```

## Defining your own vendor

A product the library does not have is described in a file, a `vendor.yaml` in
[the format of the library's own tables](../../vendors/README.md), which `Kmip.loadVendor`
reads for the rest of the program (`Kmip.loadVendorText`, its text). From then on the
library takes the name of the product wherever it takes one:

```java
static Client toAcme(ClientOptions options) {
    String acme = Kmip.loadVendor(Path.of("vendor.yaml"));    // "Acme KMS"
    int rack = Kmip.vendorTag(acme, "RackPosition");
    int tokenize = Kmip.vendorValue(acme, Tag.OPERATION, "Tokenize");
    System.out.printf("%06X %08X%n", rack, tokenize);
    return Client.connect(options.vendor(Vendor.of(acme, 2, 1, 0)));
}
```

The names in JSON and XML, the text for a person and the check of the product's
version are then those of any other product. The same file loaded again changes
nothing. One that is not in the format is refused with all that is wrong, each thing with its line
and what it must be, in the text of one error (`kmipkit vendor check` says the same
[before a program does](../cli/vendor.md#kmipkit-vendor-check-file)); one that says something else than the tables the library
has of that product is refused too:
a `KmipException` of the kind `INVALID_ARGUMENT`. The vendor attributes of the file are checked and not kept: they need
no table ([by vendor and name](#vendor-attributes-by-vendor-and-name)). From
1.5.0 on; a file of then, without `format`, is still loaded.

Each of the things that are wrong is a value too, with its line, its column, its key and what it is:
`KmipException.problems()`. And `Kmip.validateVendor(text)` checks the text of a file without loading
it, as `kmipkit vendor check` does: there, a file without `format` is refused. Both from 1.6.0 on.

An enumeration of the product's own has the name of its tag, and its values are asked
for with that tag, as those of KMIP are with the tag of KMIP:
`Kmip.vendorValue(acme, Kmip.vendorTag(acme, "RackColor"), "DarkRed")`. From 1.6.0 on.

To have the constants of the product in the library, for everybody:
[adding a vendor](../vendors.md#adding-a-vendor).

## Operations of a vendor

An operation KMIP does not define, whose number is `0x80000000` to
`0x8FFFFFFF`, is asked for by its number and the fields of its *Request
Payload*, with `Client.sendOperation` (or `AsyncPool.sendOperation`). What
comes back is the *Response Payload* as the server sent it:

```java
static Item ask(Client client) {
    // 0x80000001 stands for the number the vendor documents.
    Item answer = client.sendOperation(0x80000001, List.of(Item.text(Tag.COMMENT, "hello")));
    return answer.child(Tag.COMMENT);
}
```

It is a call as any other: the version, the credentials and the header of the
connection, its errors and its trace. The library cannot know what the
operation does, so the request is sent again only if nothing of it had been
sent. In a batch it is `Batch.addOperation`, whose answer `BatchResults.payload`
gives. From 1.4.0 on. The three take the number of an operation of KMIP too, for a
payload of the program's own
([requests](requests.md#a-payload-you-write-yourself)).

## Message Extensions

A *Message Extension* is what a vendor lets a client say of a request beside its
payload: its *Vendor Identification*, whether it is critical, and its fields. A
server that does not know a critical one refuses the whole message, and may go
on without one that is not critical.

```java
static List<MessageExtension> askWithATier(Client client) {
    // 0x540001 stands for a tag the vendor documents.
    MessageExtension tier = new MessageExtension().vendorIdentification("example")
        .criticalityIndicator(false).vendorExtension(List.of(Item.text(0x540001, "gold")));
    GetResponse answer = client.send(new GetRequest().uniqueIdentifier("an-id"),
        new Call().messageExtension(tier));
    return answer.messageExtensions();
}
```

The extensions of the answer that are not critical come in
`messageExtensions()` of the response, for the program to look at. The library
knows none, so an answer with a critical one is an error, as KMIP says. In a
batch, `Batch.messageExtensions` gives them to one request. `sendRaw` and
`sendOperation` send them and give only the payload of the answer. From 1.5.0
on.

## Limits

Those of [vendors.md](../vendors.md#limits). In Java, also: the constants
of a vendor are plain `int`s, so the compiler does not stop a program from
giving one vendor's value to a server of another, as the Rust types do.
