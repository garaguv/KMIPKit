# Vendor extensions

Part of the [Java guide](../java.md). KMIP lets a vendor add tags and
enumeration values of its own. A program that uses only what KMIP defines
needs nothing of this page. [vendors.md](../vendors.md) has the rules, which
are the same in every language, and
[what is included](../vendors.md#what-is-included): today, the tables of one
product, Cosmian KMS. This page is how Java spells it.

| In Java | What it is |
|---|---|
| `io.github.kmipkit.vendors.Cosmian` | The product's tags and values, as `int` constants, and its name (`Cosmian.PRODUCT`). Generated from the same tables as the library's. |
| `Vendor.of(Cosmian.PRODUCT)`, `Vendor.of(Cosmian.PRODUCT, 5, 30, 0)` | "The server is this product", in any version or in that one. |
| `ClientOptions.vendor(vendor)`, `client.addVendor(vendor)` | Tells a client: from the start, or from now on. Either way a request that uses what the product's version does not have fails without being sent, and the product's names in JSON and XML (its tags, enumerations...) are read; they are written only with `ExtensionNames.BY_NAME` ([below](#json-and-xml)). |
| `io.github.kmipkit.vendors.Cosmian.CertificateAttributes` | Cosmian KMS's *Certificate Attributes*, the subject of *Certify* as that server reads it ([below](#cosmian-kms-certificate-attributes)). |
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

The names of the constants say whose they are: a tag is `TAG_...`, and a
value starts with the name of the standard enumeration it extends
(`CRYPTOGRAPHIC_ALGORITHM_...`, `KEY_FORMAT_TYPE_...`).
[`Certificate.java`](../../bindings/java/examples/Certificate.java) is a
whole program that sends a vendor's attribute (`KMIP_PROFILE="Cosmian KMS 5.30.0"`).

## Vendor attributes by vendor and name

KMIP has two ways for a vendor's attribute. One has a tag of the vendor
(`Cosmian.Tag.CERTIFICATE_ATTRIBUTES`): it is asked for and deleted by that
tag, as a standard attribute is, `client.getAttributes(key).attribute(Cosmian.Tag.CERTIFICATE_ATTRIBUTES)`.
The other is a *Vendor Attribute*, an *Attribute* structure that names
itself by its *Vendor Identification* and *Attribute Name*. Its *Attribute
Reference* is a structure with those two, given to the shortcuts as an
`Item` and sent as it is
([shortcuts](shortcuts.md#starting-calls)):

```java
// The attribute: its vendor, its name and its value.
Item tier = Item.structure(Tag.ATTRIBUTE,
    Item.text(Tag.VENDOR_IDENTIFICATION, "example"),
    Item.text(Tag.ATTRIBUTE_NAME, "tier"),
    Item.text(Tag.ATTRIBUTE_VALUE, "gold"));
client.addAttribute(key, tier).send();

// Its Attribute Reference: the vendor and the name.
Item tierReference = Item.structure(Tag.ATTRIBUTE_REFERENCE,
    Item.text(Tag.VENDOR_IDENTIFICATION, "example"),
    Item.text(Tag.ATTRIBUTE_NAME, "tier"));
Attributes read = client.getAttributes(key).attribute(tierReference).send().attributes();
client.deleteAttribute(key, tierReference).send();
```

It is Rust's `AttributeReference::Vendor { vendor_identification, attribute_name }`.
The request form takes the same item (`new GetAttributesRequest().attributeReferences(...)`,
`new DeleteAttributeRequest().attributeReference(...)`).

## Cosmian KMS: Certificate Attributes

KMIP gives the subject and the issuer of the certificate *Certify* makes as
one attribute per field: *Certificate Subject CN*, *Certificate Subject O*...
(`addText(Tag.CERTIFICATE_SUBJECT_CN, ...)`, [keys](keys.md)). Cosmian KMS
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
String issued = client.certify(new CertifyRequest()
        .uniqueIdentifier(publicKey)
        .attributes(new Attributes().addItem(subject)))
    .uniqueIdentifier().text();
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
([the tables](../vendors.md#the-tables)), not the names of the constants.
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

## Limits

Those of [vendors.md](../vendors.md#limits). In Java, also: the constants
of a vendor are plain `int`s, so the compiler does not stop a program from
giving one vendor's value to a server of another, as the Rust types do.
