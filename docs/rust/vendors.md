# Vendor extensions

Part of the [Rust guide](../rust.md). KMIP lets a product add tags of its
own (`540000` to `54FFFF`) and values to the enumerations of the standard
(from `80000000`). A program that uses only what KMIP defines needs
nothing of this page. Why the library never takes a vendor's number for
anything until the program says whose it is, how the tables are made, and
how a vendor is added, is the same in every language and is in
[vendors.md](../vendors.md).

## What the crate has

`kmipkit::vendors` has a module per product the library has the tables of,
generated from them: today one, `vendors::cosmian`, for Eviden KMS (formerly Cosmian KMS)
([what is included](../vendors.md#what-is-included)). Each module has the
product's tables as data (`VENDOR`), the product at a version
(`version(major, minor, patch)`), its tags (`Tag`), one enum per
enumeration it extends, and the trait `Extensions` that reads its items
from a response ([the generated module](../vendors.md#for-the-maintainer)).

Eviden KMS still identifies itself by its old name, `Cosmian KMS`, and its profile and its
vendor names keep it.

## Sending

```rust
use kmipkit::protocol::operations::KeyPurpose;

use kmipkit::vendors::cosmian;

// A value the vendor adds to an enumeration of KMIP:
client
    .create_key_pair(cosmian::CryptographicAlgorithm::Covercrypt, 256, KeyPurpose::Sign)?
    .send()?;

client
    .certify(&public_key)
    // an attribute with a tag of the vendor
    .attribute(cosmian::Tag::CertificateAttributes.structure(fields))
    // a field of the request payload with a tag of the vendor
    .extension_field(item)
    .send()?;
```

- A vendor's enumeration value converts into the `Enumerated<..>` of the
  standard enumeration, so it is accepted wherever that one is (as a number,
  for the enumerations KMIP defines no values for, like *Opaque Data Type*).
- `Tag::item(value)` and `Tag::structure(fields)` build an item with a
  vendor's tag.
- `attribute` takes a vendor's item as it takes a KMIP attribute: an item
  is `Attribute::Other(item)`, sent as it is. `extension_field` adds a
  field of the request payload, not an attribute; it belongs to the call,
  not to the request structure: a request put in a `Batch` with
  `into_request()` does not carry it. There, `Batch::extensions(&receipt,
  fields)` gives it to one request.
- `.values_as_given()` of a call, of `CallOptions` or of a `Batch` (from 1.5.0
  on) sends the values of enumerations as the numbers given, without checking
  that the KMIP version of the connection defines them: a value of KMIP 3.0 on
  a 2.1 connection, to a server that accepts it. Everything else is checked as
  always. A vendor's value never needs it. In a batch, say it before adding the
  requests.

## Vendor attributes by vendor and name

A *Vendor Attribute* has no tag of its own: it is named by its *Vendor
Identification* and its *Attribute Name*, both compared exactly
([vendors.md](../vendors.md#vendor-attributes-by-vendor-and-name)). The pair
is the name wherever one is taken:

```rust
use kmipkit::protocol::attributes::VendorAttribute;

let tier = ("example", "tier");
client.add_attribute(&key, VendorAttribute::new(tier, "gold")).send()?;

let read = client.get_attributes(&key).attribute(tier).send()?;
println!("{:?}", VendorAttribute::find(&read.attributes, tier));

client.delete_attribute(&key, tier).send()?;
```

`VendorAttribute::find` gives the *Attribute Value* of the first attribute
with this name that has one, or `None` if none has. A request with a list of attributes takes one with
`.vendor_attribute(name, value)`. The names of Eviden KMS are constants, each with its vendor
([the list](../vendors.md#the-vendor-attributes-of-cosmian-kms)). A certificate that is
valid for a year:

```rust
use kmipkit::protocol::attributes::WithAttributes;
use kmipkit::vendors::cosmian;

client
    .certify(&public_key)
    .vendor_attribute(cosmian::Attribute::RequestedValidityDays, 365)
    .send()?;
```

The value is a `ttlv::Value`, which these convert into:

| Value | Type of KMIP |
|---|---|
| `&str`, `String` | Text String |
| `i32` | Integer |
| `i64` | Long Integer |
| `bool` | Boolean |
| `SystemTime` | Date Time, to the second |
| `&[u8]`, `Vec<u8>` | Byte String |

A constant is of an enum, `cosmian::Attribute`: `name()` is the *Attribute
Name*, and `cosmian::Attribute::VENDOR_IDENTIFICATION` the vendor. For a
server that was given another vendor, write the pair:
`("other", cosmian::Attribute::Tag.name())`.

## Cosmian KMS: the subject of a certificate

A vendor's structure that programs need often has a type of its own, written
by hand next to the generated module (`crates/kmipkit/src/vendors/structures/`)
and reached through it. Eviden KMS has one:
`cosmian::CertificateAttributes`, the subject and issuer of *Certify*, with
the 24 fields of KMIP 2.1 §4.6 by name. The server refuses the structure
unless every field is in it, the empty ones too; `to_ttlv()` writes them
all ([interop.md](../interop.md#cosmian-kms-5300)).

```rust
use kmipkit::vendors::cosmian;

let subject = cosmian::CertificateAttributes {
    subject_cn: "www.example.com".into(),
    subject_o: "Example".into(),
    subject_c: "ES".into(),
    ..Default::default()
};
// The structure converts into an attribute; `subject.to_ttlv()` is the
// same item.
client.certify(&public_key).attribute(subject).send()?;
```

## Receiving

Every response has an `extensions` field: the fields of its payload whose
tag is in the extension range, as they arrived
([vendors.md](../vendors.md#receiving)). An attribute the library has no
variant for is `Attribute::Other`. A vendor's trait reads them:

```rust
use kmipkit::vendors::cosmian::{self, Extensions};

let response = client.get_attributes(&id).send()?;
// One method per tag of the vendor, on responses and on attribute lists:
let subject = response.attributes.cosmian_certificate_attributes()?;
// A vendor's value of a standard enumeration:
let curve = parameters.recommended_curve.and_then(cosmian::RecommendedCurve::read);
```

A method returns `None` if the item is not there and fails if it is there
with another type (which is what happens when the server is not that
vendor's). `ExtensionItems::extension_item(tag)` gives any item by tag, for
what no table has.

## Declaring the server's product

```rust
let client = Client::builder(host)
    .vendor(cosmian::version(5, 30, 0))   // or `&cosmian::VENDOR`: any version
    .connect()?;
```

`Client::add_vendor` says it after connecting, with the same effect from
then on, JSON and XML names included. A server's profile may say it too:
`profiles::cosmian_kms("5.30.0")` declares `vendors::cosmian` at 5.30.0.
With a version, a request that uses something of that vendor which the
version does not have fails with `Error::NotInProduct`, before anything is
sent ([what "does not have" means](../vendors.md#the-version-of-the-product)).

## JSON and XML

With `.vendor(..)`, the names of that vendor are read, after those of
KMIP. `.extension_names(ExtensionNames::ByName)` writes the items of the
declared vendors by name; the default, `Hexadecimal`, is the standard
form. A call or a batch may say it for its own message
(`client.certify(..).extension_names(ExtensionNames::ByName)`), and the
server's profile may say it for the connection
([why](../vendors.md#json-and-xml)).

For a transport built by hand, `TlsTransport::with_naming` and
`HttpsTransport::with_naming` take a `codec::Naming` (which also says
which of the forms the Profiles allow KMIP's own items are written in:
[profiles.md](../profiles.md#how-json-and-xml-are-written));
`Settings::naming` makes one from the settings of a client. The codec
functions are `json::encode_naming` / `decode_naming` and the same in `xml`;
`codec::describe_naming` writes an item as text for a person with what is
of its vendors by name.

## Defining your own vendor

An application can describe a vendor this library does not include, in its
own code, with the same types the generated modules use:

```rust
use kmipkit::Client;
use kmipkit::spec::ItemType;
use kmipkit::vendors::{Life, ProductVersion, Since, TagEntry, Vendor};

static TAGS: [TagEntry; 1] = [TagEntry {
    value: 0x54_0010,
    name: "Tenant",
    wire_name: "Tenant",
    item_type: ItemType::TextString,
    life: Life { since: ProductVersion::new(2, 0, 0), since_is: Since::Introduced, until: None },
}];
static MINE: Vendor = Vendor { product: "My KMS", tags: &TAGS, values: &[] };

let client = Client::builder(host).vendor(&MINE).connect()?;
```

Or it reads the description from a file, a `vendor.yaml` in
[the format of the library's own tables](../../vendors/README.md), with the
feature `profile-files`: the way the other seven languages have.

```rust
use kmipkit::spec::Tag;
use kmipkit::vendors::{self, Product, ProductVersion};

let acme = vendors::load_file("vendor.yaml")?; // or `load_str`, from its text
let client = Client::builder(host)
    .vendor(Product::at(acme, ProductVersion::new(2, 1, 0)))
    .connect()?;
let rack = acme.tag_named("RackPosition").map(|tag| tag.id());
let tokenize = acme.value_named(Tag::Operation, "Tokenize").map(|value| value.value);
```

The file is loaded for the rest of the program, and `vendors::find` and
`vendors::all` have it too. The same file loaded again changes nothing. One that
is not in the format is refused with all that is wrong, each thing with its line and what it must
be: a `vendors::LoadError`, whose text has them all, and whose `others` are those after the first
(`kmipkit vendor check` says the same [before a program does](../cli/vendor.md#kmipkit-vendor-check-file)).
One that says something else than the tables the library has of that product is refused too.
Its vendor attributes are checked and not kept: they need no table
([by vendor and name](#vendor-attributes-by-vendor-and-name)). From 1.5.0 on; a file of
then, without `format`, is still loaded.

`vendors::check(text)` checks the text of a file without loading it, as `kmipkit vendor check`
does, and gives the same `LoadError`: there, a file without `format` is refused. From 1.6.0 on.

An enumeration of the product's own has the name of its tag, and its values are asked for
with that tag: `acme.value_named(tag.id(), "DarkRed")`, `tag` being the one that
`acme.tag_named("RackColor")` gives. From 1.6.0 on.

To have the types of the product in the library, for everybody:
[adding a vendor](../vendors.md#adding-a-vendor).

## Operations of a vendor

An operation KMIP does not define, whose number is `0x80000000` to
`0x8FFFFFFF`, is asked for by its number and the fields of its *Request
Payload*, with `Client::send_operation` (or the same method of `aio::Client`).
What comes back is the *Response Payload* as the server sent it:

```rust
use kmipkit::client::CallOptions;
use kmipkit::spec::Tag;
use kmipkit::ttlv::{Ttlv, Value};

// 0x80000001 stands for the number the vendor documents.
let asked = Ttlv::new(Tag::Comment, Value::TextString("hello".into()));
let answer = client.send_operation(0x8000_0001, vec![asked], &CallOptions::new())?;
for field in answer.children() {
    println!("{}", field.tag);
}
```

It is a call as any other: the version, the credentials and the header of the
connection, its errors and its trace. The library cannot know what the
operation does, so the request is sent again only if nothing of it had been
sent. In a batch it is `Batch::add_operation`, whose answer
`BatchResults::payload` gives. From 1.4.0 on. The same two take the number of
an operation of KMIP, for a payload of the program's own
([requests](requests.md#a-payload-you-write-yourself)).

## Message Extensions

A *Message Extension* is what a vendor lets a client say of a request beside its
payload: its *Vendor Identification*, whether it is critical, and its fields. A
server that does not know a critical one refuses the whole message, and may go
on without one that is not critical.

```rust
use kmipkit::protocol::message::MessageExtension;
use kmipkit::ttlv::{TagId, Ttlv, Value};

// 0x540001 stands for a tag the vendor documents.
let field = Ttlv::new(TagId::new(0x54_0001)?, Value::TextString("gold".into()));
let answer = client
    .get("an-id")
    .message_extension(MessageExtension {
        vendor_identification: "example".into(),
        criticality_indicator: false,
        vendor_extension: vec![field],
    })
    .send()?;
for extension in &answer.message_extensions {
    println!("{}", extension.vendor_identification);
}
```

The extensions of the answer that are not critical come in `message_extensions`
of the response, for the program to look at. The library knows none, so an
answer with a critical one is an error, as KMIP says. In a batch,
`Batch::message_extensions` gives them to one request. `send_raw` and
`send_operation` send them and give only the payload of the answer. From 1.5.0
on.

## Limits

Those of [vendors.md](../vendors.md#limits).
