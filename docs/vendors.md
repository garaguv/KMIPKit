# Vendor extensions

KMIP lets a vendor add things of its own: tags in the range `540000`-`54FFFF`
and enumeration values from `80000000`. This library treats them as it treats
the standard, with one difference that everything else follows from: **two
vendors may use the same number for different things**, so a vendor's items
are never merged with the specification's or with another vendor's.

A program that uses only what KMIP defines needs nothing of this page: no
setting, no import. The page is for a program that uses what one product
adds. To use it, read [Sending](#sending), [Receiving](#receiving) and
[What is included](#what-is-included), then the vendors page of your
language, which has the code ([Rust](rust/vendors.md), [C](c/vendors.md),
[Java](java/vendors.md), [C#](csharp/vendors.md), [C++](cpp/vendors.md), [Python](python/vendors.md), [Go](go/vendors.md), [Node.js](node/vendors.md));
the rest is how it is built and how to add a vendor.

```
spec/              →  kmipkit::spec               the standard
vendors/cosmian/   →  kmipkit::vendors::cosmian   what Cosmian KMS adds
vendors/<other>/   →  kmipkit::vendors::<other>
```

The decision and its reasons are in
[decision 0012](decisions/0012-vendor-extensions.md).

A vendor's tables are not a **server profile** ([profiles.md](profiles.md)):
the tables say what a product adds to KMIP, a profile says how a connection
talks to that product (the forms it reads, what it sends that is not KMIP).
A profile may name its product's tables, and then a connection with the
profile is told the product as `.vendor(..)` would
(`profiles::cosmian_kms("5.30.0")` declares `vendors::cosmian` at 5.30.0).

## The rules

1. **The code says whose an item is by the type it names.**
   `vendors::cosmian::RecommendedCurve::CurveEd25519` and another vendor's
   value with the same number are different Rust types. Nothing global is
   configured, and the connection stays generic.
2. **Sending: the vendor's item goes where the standard one would.**
3. **Receiving: nothing is interpreted until the caller asks.** A response
   arrives with a tag `540001` and the library cannot know whose it is. It
   keeps the item as it came; the caller reads it with the vendor's trait.
4. **Every row has the version of the product it exists since.**

## Sending

- A vendor's enumeration value goes wherever the standard one would: it is
  accepted wherever the standard enumeration is (as a number, for the
  enumerations KMIP defines no values for, like *Opaque Data Type*).
- An item with a vendor's tag goes as an attribute, with the same method
  as a KMIP attribute (`attribute` in Rust, Java and C++, `WithAttribute` in
  C# and Go, `add_item` and `addItem` of `Attributes` in Python and Node.js,
  `kmip_attributes_add_item` in C), or as a field of the request payload.
  Such a field belongs to the call, not to the request: a request put in a
  batch does not carry it. In a batch it is given to one request, by its
  receipt (`Batch::extensions`, `kmip_batch_set_extensions` in C).

### Vendor attributes by vendor and name

KMIP has two ways for a vendor's attribute. One has a tag of the vendor
(`cosmian::Tag::CertificateAttributes`), and is named by that tag where an
*Attribute Reference* goes, as a standard attribute is. The other is a
*Vendor Attribute*: an *Attribute* structure that names itself by its
*Vendor Identification* and its *Attribute Name*, with a value of any type.
Any program can make up one: many servers store what they do not know.

Every language does the same four things with one, of any vendor, by the
pair of its vendor and its name:

| | In Rust |
|---|---|
| Set it | `VendorAttribute::new(name, value)` where an attribute goes, and `.vendor_attribute(name, value)` of a request with a list of attributes |
| Ask for it | `client.get_attributes(id).attribute(name)` |
| Read its value | `VendorAttribute::find(&attributes, name)`: nothing if it is not there |
| Delete it | `client.delete_attribute(id, name)` |

The code is in the page of each language
([Rust](rust/vendors.md#vendor-attributes-by-vendor-and-name), [C](c/vendors.md#vendor-attributes-by-vendor-and-name), [Java](java/vendors.md#vendor-attributes-by-vendor-and-name), [C#](csharp/vendors.md#vendor-attributes-by-vendor-and-name), [C++](cpp/vendors.md#vendor-attributes-by-vendor-and-name),
[Python](python/vendors.md#vendor-attributes-by-vendor-and-name),
[Go](go/vendors.md#vendor-attributes-by-vendor-and-name),
[Node.js](node/vendors.md#vendor-attributes-by-vendor-and-name)). The
names of a product are constants, each with its vendor
(`cosmian::Attribute::RequestedValidityDays`). None is ever sent unless the
program gives it.

#### The vendor attributes of Cosmian KMS

Their *Vendor Identification* is `cosmian`, the server's default. A server
started with another (`KMS_VENDOR_IDENTIFICATION`) takes that one instead,
and the program then writes the pair itself. Read from the sources of the
version in the table; the names are those of the constants, written as each
language writes them.

| Name | *Attribute Name* | Type | The client | Since | What it is |
|---|---|---|---|---|---|
| Tag | `tag` | Text String | sets it | 5.30.0 | A JSON array of texts; Get Attributes gives it only when it is asked for |
| X509 Extension | `x509-extension` | Byte String | sets it | 5.30.0 | For Certify: a configuration file of OpenSSL with a section v3_ca |
| Requested Validity Days | `requested_validity_days` | Integer | sets it | 5.30.0 | For Certify |
| Wrapping Key ID | `wrapping_key_id` | Text String | sets it | 5.30.0 | The key that wraps the new object |
| PGP User ID | `pgp-user-id` | Text String | sets it | 5.30.0 | For Create Key Pair; not in the FIPS builds of the server |
| Covercrypt Access Structure | `cover_crypt_access_structure` | Byte String | sets it | 5.30.0 | For Create Key Pair: JSON; not in the FIPS builds of the server |
| Covercrypt Access Policy | `cover_crypt_access_policy` | Byte String | sets it | 5.30.0 | For Create: the policy as UTF-8 text; not in the FIPS builds of the server |
| Covercrypt Attributes | `cover_crypt_attributes` | Byte String | sets it | 5.30.0 | For Locate: a JSON array of texts; not in the FIPS builds of the server |
| Covercrypt Rekey Action | `cover_crypt_rekey_action` | Byte String | sets it | 5.30.0 | For Re-key Key Pair: JSON; not in the FIPS builds of the server |
| Crypto Officer Ceremony | `x-cosmian-crypto-officer-ceremony` | Text String | sets it | 5.30.0 | For Create Split Key: the text true; its vendor is always cosmian |
| Split Key Source | `x-cosmian-split-key-source` | Text String | reads it | 5.30.0 | On each share; its vendor is always cosmian |
| Share Wrapping Key | `x-cosmian-share-wrapping-key` | Text String | reads it | 5.30.0 | On each share; its vendor is always cosmian |
| HSM Label | `hsm-label` | Text String | reads it | 5.31.0 (introduced) | On a key of an HSM |

### Vendor structures by name

A vendor's structure that programs need often has a type of its own, written
by hand next to the generated module (`crates/kmipkit/src/vendors/structures/`)
and reached through it. Cosmian KMS has one: *Certificate Attributes*, the
subject and issuer of *Certify*, with the 24 fields of KMIP 2.1 §4.6 by
name. The server refuses the structure unless every field is in it, the
empty ones too, and the type writes them all
([interop.md](interop.md#cosmian-kms-5300)).

Every language has it: Rust `kmipkit::vendors::cosmian::CertificateAttributes`
([vendors](rust/vendors.md#cosmian-kms-the-subject-of-a-certificate)), C
`kmip_item_cosmian_certificate_attributes` ([vendors](c/vendors.md#cosmian-kms-the-subject-of-a-certificate)),
Java `io.github.kmipkit.vendors.Cosmian.CertificateAttributes`
([vendors](java/vendors.md)), C# `KmipKit.Vendors.Cosmian.CertificateAttributes`
([vendors](csharp/vendors.md#cosmian-kms-certificate-attributes)), C++ `kmipkit::vendors::cosmian::CertificateAttributes`
([vendors](cpp/vendors.md)), Python `kmipkit.vendors.Cosmian.CertificateAttributes`
([vendors](python/vendors.md)), Go `cosmian.CertificateAttributes`
([vendors](go/vendors.md)) and Node.js `Cosmian.certificateAttributes`
([vendors](node/vendors.md)).

## Receiving

Every response keeps the fields of its payload whose tag is in the
extension range, as they arrived (in Rust, its `extensions` field), instead
of the error an unexpected field is. A field of KMIP that does not belong in the payload is still an
error. An attribute the library cannot read as a KMIP attribute is kept
whole, as it arrived.

Nothing of it is interpreted until the program asks, with the vendor's
reader: one per tag of the vendor, on responses and on attribute lists,
and one per enumeration the vendor extends. A reader gives nothing if the
item is not there, and fails if it is there with another type (which is
what happens when the server is not that vendor's). Any item can also be
read by its tag, for what no table has.

## The version of the product

A client may be told what it talks to (`.vendor(..)`; each language's page
shows it). It is optional, and never changes what a request means.

With a version, a request that uses something of that vendor which the version
does not have fails with `Error::NotInProduct` (kind `InvalidRequest`),
before anything is sent. "Does
not have" means: older than a row marked `introduced`, or newer than its
`until`. A row marked `verified` says nothing about older versions, so it
never fails for them. Items of other vendors, and numbers no table has, are
not judged.

## JSON and XML

The Profiles give no name to a vendor's item: it is written in hexadecimal
(`{"tag":"0x540001", ...}`, `"value":"0x80000001"`), which is what this
library writes by default. A product may write, and only read, its own
names: Cosmian KMS 5.30.0 reads its *Certificate Attributes* only by name
([interop.md](interop.md#cosmian-kms-5300)).

- **Reading.** The text is converted before anyone can say whose a name is,
  so this is the one thing a connection must know: with `.vendor(..)`, the
  names of that vendor are read, after those of KMIP. Hexadecimal is always
  read.
- **Writing.** `.extension_names(ExtensionNames::ByName)` writes the items of
  the declared vendors by name; the default, `Hexadecimal`, is the standard
  form. A call or a batch may say it for its own message
  (`client.certify(..).extension_names(ExtensionNames::ByName)`), and the
  server's profile may say it for the connection.

A vendor's name that KMIP also uses stays with KMIP (the table leaves its
`wire_name` empty, and generation fails otherwise): Cosmian KMS calls its
`88800006` *X25519MLKEM768*, the name KMIP 3.0 gives to `0000005C`.

A transport built by hand, and an item encoded on its own, take the same
choices as a *naming* (which also says which of the forms the Profiles allow
KMIP's own items are written in:
[profiles.md](profiles.md#how-json-and-xml-are-written)); each language's
vendors page says how.

## The tables

For contributors who add or change a vendor. `vendors/<vendor>/vendor.yaml` has them, in the
format of [`vendors/README.md`](../vendors/README.md). `cargo xtask codegen` generates
`crates/kmipkit/src/vendors/generated/<vendor>.rs` from it, and
`cargo xtask codegen --check` (run by CI) fails if it is out of date. The
generated module has:

| Item | What it is |
|---|---|
| `VENDOR` | The tables as data (`Vendor`). |
| `version(major, minor, patch)` | The product at a version (`Product`). |
| `Tag` | One variant per tag: `id()`, `entry()`, `item(value)`, `structure(fields)`. |
| One enum per extended enumeration | `value()`, `from_value()`, `read()`, `entry()`, and the conversion into the standard `Enumerated`. |
| `Attribute` | One variant per vendor attribute: `name()`, and `Attribute::VENDOR_IDENTIFICATION`. |
| `Extensions` | The trait with one reading method per tag, named `<vendor>_<tag>`. |

Generation fails, instead of guessing, if a row:

- has a key the format does not have, or the same key twice;
- has no `source`;
- has no `since`, or one that is not `major.minor.patch`; has `until` before
  `since`; has a `since_is` that is not `introduced` or `verified`;
- has a tag outside the extension range, or a value outside `80000000` to
  `8FFFFFFF`;
- names something that is not an enumeration of KMIP, or one no tag holds;
- has a `wire_name` that KMIP uses for a tag or for a value of the same
  enumeration (one that differs only in underscores is the same for a
  reader), that is not a plain identifier, or that XML reads as something
  else (`TTLV`, `x540001`);
- has a field with a line break;
- repeats a number, an identifier or a name of the same vendor.

### Adding a vendor

1. Make sure the tables may be published (see `vendors/README.md`).
2. Create `vendors/<vendor>/vendor.yaml`. Say the `source` of every table (or
   of a row), and mark as `verified` what you did not find the first version of.
3. Run `cargo xtask codegen` and `cargo test`.
4. Add what was exchanged with a real server to
   [interop.md](interop.md).

### Defining your own vendor

A Rust program can describe a vendor this library does not include, in its
own code, with the same types the generated modules use
([Rust vendors](rust/vendors.md#defining-your-own-vendor)).

## What is included

| Vendor | Module | Tags | Enumeration values | Vendor attributes | Verified with |
|---|---|---|---|---|---|
| Cosmian KMS | `vendors::cosmian` | 1 | 26, in 7 enumerations | 13 | 5.30.0 (see [interop.md](interop.md)) |

Cosmian's rows are `verified` in 5.30.0: they were read from its sources
at that tag and no older version was checked. One vendor attribute, `hsm-label`,
was `introduced` in 5.31.0.

## Limits

- Vendor items are kept at two places: the fields of a response payload and
  the attributes. A vendor field inside another structure of KMIP (a *Key
  Block*, for example) is still an unexpected field.
- A request payload received by this library (server-to-client operations)
  does not keep vendor fields.
- An operation of a vendor (a value `8XXXXXXX` of *Operation*) has no
  request of its own: it is asked for by its number and the fields of its
  payload, with `Client::send_operation` and `Batch::add_operation`
  (1.4.0). It can be neither checked nor previewed without sending it.
- The standard *Vendor Attribute* structure (`Attribute::Vendor`) and
  *Message Extension* are part of KMIP, not of this: they work without any
  table. The version of the product declared for a connection does not
  refuse a vendor attribute that the version does not have.
