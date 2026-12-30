# Vendor extensions

Part of the [C# guide](../csharp.md). KMIP allows vendors to define custom tags
and enumeration values. Programs using only standard KMIP need nothing on this
page. [vendors.md](../vendors.md) explains the cross-language rules and
[what is included](../vendors.md#what-is-included) (currently Eviden KMS, formerly Cosmian KMS).

Eviden KMS still identifies itself by its old name, `Cosmian KMS`, and its profile and its
vendor names keep it.

| In C# | What it is |
|---|---|
| `KmipKit.Vendors.Cosmian` | Eviden KMS tags and enumeration values as `uint` constants, plus `Cosmian.Product` (`"Cosmian KMS"`). Generated from `vendors/`. |
| `Vendor.Of(Cosmian.Product)`, `Vendor.Of(Cosmian.Product, 5, 30, 0)` | Declares that the server is this product (unversioned or at `major.minor.patch`). |
| `ClientOptions.WithVendor(vendor)`, `client.AddVendor(vendor)` | Registers the vendor product on a connection: a request that uses what the product's version does not have fails without being sent, and the product's names in JSON and XML are read; they are written only with `ExtensionNames.ByName` ([below](#json-and-xml)). |
| `KmipKit.Vendors.Cosmian.CertificateAttributes` | Typed builder for Eviden KMS's *Certificate Attributes* structure ([below](#cosmian-kms-certificate-attributes)). |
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

A *Vendor Attribute* has no tag of its own: it is named by its *Vendor
Identification* and its *Attribute Name*, both compared exactly
([vendors.md](../vendors.md#vendor-attributes-by-vendor-and-name)). A pair of
texts is its name wherever one is taken:

```csharp
VendorAttributeName tier = ("example", "tier");
client.AddAttribute(key, Item.VendorAttribute(tier, "gold")).Send();

Attributes read = client.GetAttributes(key).WithAttribute(tier).Send().Attributes!;
Console.WriteLine(read.VendorAttribute(tier)?.TextValue ?? "no tier");

client.DeleteAttribute(key, tier).Send();
```

A request with a list of attributes takes one with
`.WithVendorAttribute(name, value)`, and `Attributes` with
`AddVendorAttribute(name, value)`. The names of Eviden KMS are constants, each with its vendor
([the list](../vendors.md#the-vendor-attributes-of-cosmian-kms)). A certificate that is valid
for a year:

```csharp
client.Certify(publicKey)
    .WithVendorAttribute(Cosmian.Attribute.RequestedValidityDays, 365)
    .Send();
```

These convert into the value:

| Value | Type of KMIP |
|---|---|
| `string` | Text String |
| `int` | Integer |
| `long` | Long Integer |
| `bool` | Boolean |
| `DateTimeOffset` | Date Time, to the second |
| `byte[]` | Byte String |
| `Item` with the tag `Tag.AttributeValue` | that of the item |

For a server that was given another vendor, write the pair:
`("other", Cosmian.Attribute.Tag.AttributeName)`.

## Cosmian KMS: Certificate Attributes

Standard KMIP passes certificate subject and issuer fields as individual
attributes (`Tag.CertificateSubjectCn`, `Tag.CertificateSubjectO`...). Eviden KMS
5.30.0 expects its own *Certificate Attributes* structure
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

Id issued = client.Certify(publicKey)
    .WithAttribute(subject)
    .Send().UniqueIdentifier!;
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
([`wire_name`](../../vendors/README.md#of-a-row) of its file). Unknown names return `0` (or `null`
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

## Defining your own vendor

A product the library does not have is described in a file, a `vendor.yaml` in
[the format of the library's own tables](../../vendors/README.md), which `Kmip.LoadVendor`
reads for the rest of the program (`Kmip.LoadVendorText`, its text). From then on the
library takes the name of the product wherever it takes one:

```csharp
static Client ToAcme(ClientOptions options)
{
    string acme = Kmip.LoadVendor("vendor.yaml");    // "Acme KMS"
    uint rack = Kmip.VendorTag(acme, "RackPosition");
    uint tokenize = Kmip.VendorValue(acme, Tag.Operation, "Tokenize");
    Console.WriteLine($"{rack:X6} {tokenize:X8}");
    return Client.Connect(options.WithVendor(Vendor.Of(acme, 2, 1, 0)));
}
```

The names in JSON and XML, the text for a person and the check of the product's
version are then those of any other product. The same file loaded again changes
nothing. One that is not in the format is refused with all that is wrong, each thing with its line
and what it must be, in the text of one error (`kmipkit vendor check` says the same
[before a program does](../cli/vendor.md#kmipkit-vendor-check-file)); one that says something else than the tables the library
has of that product is refused too:
a `KmipException` of the kind `InvalidArgument`. The vendor attributes of the file are checked and not kept: they need
no table ([by vendor and name](#vendor-attributes-by-vendor-and-name)). From
1.5.0 on; a file of then, without `format`, is still loaded.

Each of the things that are wrong is a value too, with its line, its column, its key and what it is:
`KmipException.Problems`. And `Kmip.ValidateVendor(text)` checks the text of a file without loading
it, as `kmipkit vendor check` does: there, a file without `format` is refused. Both from 1.6.0 on.

An enumeration of the product's own has the name of its tag, and its values are asked
for with that tag, as those of KMIP are with the tag of KMIP:
`Kmip.VendorValue(acme, Kmip.VendorTag(acme, "RackColor"), "DarkRed")`. From 1.6.0 on.

To have the constants of the product in the library, for everybody:
[adding a vendor](../vendors.md#adding-a-vendor).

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

## Message Extensions

A *Message Extension* is what a vendor lets a client say of a request beside its
payload: its *Vendor Identification*, whether it is critical, and its fields. A
server that does not know a critical one refuses the whole message, and may go
on without one that is not critical.

```csharp
// 0x540001 stands for a tag the vendor documents.
var tier = new KmipKit.Types.MessageExtension
{
    VendorIdentification = "example",
    CriticalityIndicator = false,
    VendorExtension = [Item.Text(0x540001, "gold")],
};
GetResponse got = client.Send(new GetRequest().WithUniqueIdentifier("an-id"), new Call().WithMessageExtension(tier));
foreach (var extension in got.MessageExtensions)
{
    Console.WriteLine(extension.VendorIdentification);
}
```

The extensions of the answer that are not critical come in `MessageExtensions`
of the response, for the program to look at. The library knows none, so an
answer with a critical one is an error, as KMIP says. In a batch,
`Batch.MessageExtensions` gives them to one request. `SendRaw` and
`SendOperation` send them and give only the payload of the answer. From 1.5.0
on.

## Limits

All limits in [vendors.md](../vendors.md#limits) apply. In C#, vendor constants
are `uint` values, so the compiler does not prevent passing one vendor's
constant to a connection targeting another vendor; the runtime validates active
vendors before sending.
