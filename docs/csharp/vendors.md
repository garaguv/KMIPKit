# Vendor extensions

Part of the [C# guide](../csharp.md). KMIP allows vendors to define custom tags
and enumeration values. Programs using only standard KMIP need nothing on this
page. [vendors.md](../vendors.md) explains the cross-language rules and
[what is included](../vendors.md#what-is-included) (currently Cosmian KMS).

| In C# | What it is |
|---|---|
| `KmipKit.Vendors.Cosmian` | Cosmian KMS tags and enumeration values as `uint` constants, plus `Cosmian.Product` (`"Cosmian KMS"`). Generated from `vendors/`. |
| `Vendor.Of(Cosmian.Product)`, `Vendor.Of(Cosmian.Product, 5, 30, 0)` | Declares that the server is this product (unversioned or at `major.minor.patch`). |
| `ClientOptions.WithVendor(vendor)`, `client.AddVendor(vendor)` | Registers the vendor product on a connection: a request that uses what the product's version does not have fails without being sent, and the product's names in JSON and XML are read; they are written only with `ExtensionNames.ByName` ([below](#json-and-xml)). |
| `KmipKit.Vendors.Cosmian.CertificateAttributes` | Typed builder for Cosmian KMS's *Certificate Attributes* structure ([below](#cosmian-kms-certificate-attributes)). |
| `Attributes.AddItem(item)` | Adds a vendor attribute alongside standard attributes. |
| `GetAttributes(id).WithAttribute(reference)`, `DeleteAttribute(id, reference)` | Queries or deletes a vendor attribute by *Attribute Reference* ([below](#vendor-attributes-by-vendor-and-name)). |
| `Call.WithExtension(item)` | Appends a vendor field to a request payload (or `.WithExtensionField(item)` on a shortcut). |
| `Batch.Extensions(receipt, items)` | The same, for one request of a batch. |
| `response.Extensions` | Vendor extension items returned in a response. |
| `Kmip.VendorProduct`, `Kmip.VendorProducts`, `Kmip.VendorTag`, `Kmip.VendorValue` | Runtime vendor registry lookups. |
| `Kmip.VendorTags(product)`, `Kmip.VendorValues(product)` | Everything the product adds, each a `VendorEntry` with its number (`Value`), its names (`Name` for people, `WireName` in JSON and XML), the type of a tag (`ItemType`) or the enumeration of a value (`Enumeration`, and the `Tags` that hold it), and the versions of the product that have it (`Since`, `Until`; `Introduced`, whether it appeared in the first or that is only the oldest one checked) (from 1.4.0 on). |
| `Naming` | JSON/XML encoding/decoding with vendor names for standalone `Item`s or `ListenerOptions`. |

## Sending

Because KMIP constants are `uint`, vendor constants pass directly into standard
API calls:

```csharp
using KmipKit.Vendors;

// A vendor value in a standard KMIP enumeration.
var covercrypt = new Attributes()
    .AddEnumeration(Tag.CryptographicAlgorithm, Cosmian.CryptographicAlgorithm.Covercrypt);

// A vendor-tagged attribute structure.
Item subject = new Cosmian.CertificateAttributes()
    .WithSubjectCn("service.example.com")
    .ToItem();
var request = new CertifyRequest()
    .WithUniqueIdentifier(publicKey)
    .WithAttributes(new Attributes().AddItem(subject));
```

Inside the class of the product, `Tag` has its tags
(`Cosmian.Tag.CertificateAttributes`), and a class with the name of a standard
enumeration has the values it adds to it (`Cosmian.CryptographicAlgorithm.Covercrypt`,
`Cosmian.RecommendedCurve.CurveEd25519`).
[`Certificate.cs`](../../bindings/csharp/examples/Certificate.cs) shows sending
a vendor attribute when `KMIP_PROFILE="Cosmian KMS 5.30.0"`.

## Vendor attributes by vendor and name

KMIP supports two styles of vendor attribute:

1. **Vendor-tagged attributes** (such as `Cosmian.Tag.CertificateAttributes`),
   referenced by tag just like standard attributes:
   `client.GetAttributes(key).WithAttribute(Cosmian.Tag.CertificateAttributes)`.
2. **Named *Vendor Attributes***, encoded as an *Attribute* structure carrying
   *Vendor Identification*, *Attribute Name*, and *Attribute Value*, and
   referenced via an *Attribute Reference* `Item`:

```csharp
// Add the vendor attribute.
Item tier = Item.Structure(Tag.Attribute,
    Item.Text(Tag.VendorIdentification, "example"),
    Item.Text(Tag.AttributeName, "tier"),
    Item.Text(Tag.AttributeValue, "gold"));
client.AddAttribute(key, tier).Send();

// Read and delete it by its Attribute Reference.
Item tierReference = Item.Structure(Tag.AttributeReference,
    Item.Text(Tag.VendorIdentification, "example"),
    Item.Text(Tag.AttributeName, "tier"));
Attributes read = client.GetAttributes(key).WithAttribute(tierReference).Send().Attributes!;
client.DeleteAttribute(key, tierReference).Send();
```

The request form accepts the same `Item` in
`GetAttributesRequest.WithAttributeReferences(...)` and
`DeleteAttributeRequest.WithAttributeReference(...)`.

## Cosmian KMS: Certificate Attributes

Standard KMIP passes certificate subject and issuer fields as individual
attributes (`Tag.CertificateSubjectCn`, `Tag.CertificateSubjectO`...). Cosmian
KMS 5.30.0 expects its own *Certificate Attributes* structure
(`Cosmian.Tag.CertificateAttributes`, `0x540001`) containing all 24 subject and
issuer fields ([interop.md](../interop.md#cosmian-kms-5300)).
`Cosmian.CertificateAttributes` provides get/set properties and `With...`
methods for all 24 fields (`SubjectCn`..`SubjectDnQualifier`,
`IssuerCn`..`IssuerDnQualifier`) and `.ToItem()`:

```csharp
using KmipKit.Vendors;

Item subject = new Cosmian.CertificateAttributes()
    .WithSubjectCn("backup-signer")
    .WithSubjectO("Example")
    .WithSubjectC("ES")
    .ToItem();

string issued = client.Certify(publicKey)
    .WithAttribute(subject)
    .Send().UniqueIdentifier!.Text!;
```

Against a standard KMIP server, send standard `Tag.CertificateSubject*`
attributes instead ([keys](keys.md#certificates)).

## Declaring the server's product

Tell the connection which vendor product it speaks via `ClientOptions.WithVendor`
(or `WithProfile`, which registers the profile's vendor automatically), or later
with `client.AddVendor`:

```csharp
static Client ToCosmian(ClientOptions options) =>
    Client.Connect(options.WithVendor(Vendor.Of(Cosmian.Product, 5, 30, 0)));
```

`Vendor.Of("cosmian")` is accepted as well (resolved via `Kmip.VendorProduct`).
Unknown product names fail with `KmipLibraryException` (`ErrorKind.InvalidArgument`).

## Receiving

Vendor attributes arrive inside `Attributes` alongside standard attributes, and
vendor payload fields arrive in `response.Extensions`:

```csharp
Attributes read = client.GetAttributes(key).Send().Attributes!;
Item? fromVendor = read.First(Cosmian.Tag.CertificateAttributes);
if (fromVendor is not null)
{
    Console.WriteLine(fromVendor.Describe());
}
```

## Names at run time

```csharp
Console.WriteLine(string.Join(", ", Kmip.VendorProducts()));                       // Cosmian KMS
string? canonical = Kmip.VendorProduct("cosmian");                                 // "Cosmian KMS"
uint tag = Kmip.VendorTag(Cosmian.Product, "CertificateAttributes");               // 0x540001
uint value = Kmip.VendorValue(Cosmian.Product, Tag.RecommendedCurve, "CURVEED25519"); // 0x80000001
```

Wire names match what the vendor writes in JSON and XML
([the tables](../vendors.md#the-tables)). Unknown names return `0` (or `null`
for `VendorProduct`).

## JSON and XML

By default, vendor items are written in hexadecimal in JSON and XML
([vendors.md](../vendors.md#json-and-xml)). Enable vendor wire names on a
connection with `ClientOptions.WithExtensionNames(ExtensionNames.ByName)` (or on
a `Call`/`Batch`), or on standalone `Item.Encode`/`Item.Decode` with `Naming`:

```csharp
Item item = new Cosmian.CertificateAttributes().WithSubjectCn("a name").ToItem();
var naming = new Naming().WithVendor(Cosmian.Product).WithVendorNames();
byte[] json = item.Encode(Encoding.Json, naming);
Item back = Item.Decode(Encoding.Json, json, naming);
```

## Operations of a vendor

An operation KMIP does not define, whose number is `0x80000000` to
`0x8FFFFFFF`, is asked for by its number and the fields of its *Request
Payload*, with `Client.SendOperation` (or `AsyncPool.SendOperationAsync`). What
comes back is the *Response Payload* as the server sent it:

```csharp
// 0x80000001 stands for the number the vendor documents.
Item answer = client.SendOperation(0x80000001, [Item.Text(Tag.Comment, "hello")]);
Console.WriteLine(answer.Child(Tag.Comment)?.TextValue);
```

It is a call as any other: the version, the credentials and the header of the
connection, its errors and its trace. The library cannot know what the
operation does, so the request is sent again only if nothing of it had been
sent. In a batch it is `Batch.AddOperation`, whose answer `BatchResults.Payload`
gives. From 1.4.0 on. The three take the number of an operation of KMIP too, for
a payload of the program's own
([requests](requests.md#a-payload-you-write-yourself)).

## Limits

All limits in [vendors.md](../vendors.md#limits) apply. In C#, vendor constants
are `uint` values, so the compiler does not prevent passing one vendor's
constant to a connection targeting another vendor; the runtime validates active
vendors before sending.
