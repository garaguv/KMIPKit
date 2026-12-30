# Vendor extensions

KMIP lets a vendor add things of its own, each in a range of its own:

| What | What KMIP leaves to vendors | How it is written here |
|---|---|---|
| A tag: a field of a payload or of the *Server Information*, or an attribute | `540000` to `54FFFF` | `tags` of the vendor's file: `Cosmian.Tag.CERTIFICATE_ATTRIBUTES`. The fields go in, and come back in, the `extensions` of a call; those of the *Server Information*, in its own list |
| A value of an enumeration: an algorithm, an object type, a result reason, a type of credential | `80000000` to `8FFFFFFF` | `enumerations`: `Cosmian.BlockCipherMode.GCM_SIV`, wherever the standard value goes |
| An enumeration of its own: the values of a tag of the vendor whose type is *Enumeration* | The same | `enumerations`, under the name of the tag: `Acme.RackColor.DARK_RED`. A plain number, which goes in the item with that tag |
| An operation, which is a value of *Operation* | The same | `enumerations`, under `Operation`; sent with `send_operation` and `add_operation` of a batch |
| A bit of a mask | *Cryptographic Usage Mask* `XXX00000`; *Storage Status Mask* and *Protection Storage Mask* `XXXXXXX0`, and `XXXX0000` in 3.0; *Object Class Mask* `XXXX0000` | `masks`: `Acme.CryptographicUsageMask.TOKENIZE`. Only the bits that no version of KMIP uses: `FF000000` of the first, `FFFF0000` of the others |
| A *Vendor Attribute*: an attribute with a name in place of a tag | Any name, beside the *Vendor Identification* | `attributes`: `Cosmian.Attribute.REQUESTED_VALIDITY_DAYS` ([below](#vendor-attributes-by-vendor-and-name)) |
| A *Message Extension*: what goes beside the payload of a request or of its answer | Any fields, beside the *Vendor Identification* | `message_extensions` of a call, of a request of a batch and of a response, in the vendors page of each language |

This library treats them as it treats the standard, with one difference that
everything else follows from: **two vendors may use the same number for
different things**, so a vendor's items are never merged with the
specification's or with another vendor's.

A program that uses only what KMIP defines needs nothing of this page: no
setting, no import. The page is for a program that uses what one product
adds. To use it, read [Sending](#sending), [Receiving](#receiving) and
[What is included](#what-is-included), then the vendors page of your
language, which has the code ([Rust](rust/vendors.md), [C](c/vendors.md),
[Java](java/vendors.md), [C#](csharp/vendors.md), [C++](cpp/vendors.md), [Python](python/vendors.md), [Go](go/vendors.md), [Node.js](node/vendors.md));
the rest is how it is built and how to add a vendor. **If you make a KMS and
want your product here, go to [Adding a vendor](#adding-a-vendor)**: you write
one file.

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
4. **A row may say the versions of the product it exists in**; one that says none
   exists in every version.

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
| Read its value | `VendorAttribute::find(&attributes, name)`: that of the first with this name that has a value; nothing if none has |
| Delete it | `client.delete_attribute(id, name)` |

The code is in the page of each language
([Rust](rust/vendors.md#vendor-attributes-by-vendor-and-name), [C](c/vendors.md#vendor-attributes-by-vendor-and-name), [Java](java/vendors.md#vendor-attributes-by-vendor-and-name), [C#](csharp/vendors.md#vendor-attributes-by-vendor-and-name), [C++](cpp/vendors.md#vendor-attributes-by-vendor-and-name),
[Python](python/vendors.md#vendor-attributes-by-vendor-and-name),
[Go](go/vendors.md#vendor-attributes-by-vendor-and-name),
[Node.js](node/vendors.md#vendor-attributes-by-vendor-and-name)). The
names of a product are constants, each with its vendor
(`cosmian::Attribute::RequestedValidityDays`). None is ever sent unless the
program gives it.

Those of each product are in [What is included](#what-is-included). The ones of
Eviden KMS (formerly Cosmian KMS) have the *Vendor Identification* `cosmian`, the server's default.
A server started with another (`KMS_VENDOR_IDENTIFICATION`) takes that one instead,
and the program then writes the pair itself.

Eviden KMS still identifies itself by its old name, `Cosmian KMS`, and its profile and its
vendor names keep it.

### Vendor structures by name

**What a structure of a vendor has today** is its tag, as a constant of every
language, and in the documentation of that constant the names of its fields
(`fields` of the file). A program puts the fields in and reads them by their tags:
`acme::Tag::RackLocation.structure(fields)` in Rust, `Item.structure(tag, ...)`
in the others.

A type with the fields by name is not made from the file: it is code, written by
hand in the library, for a structure that many programs need. Eviden KMS has one
(`crates/kmipkit/src/vendors/structures/`): *Certificate Attributes*, the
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

In a trace, a preview and the text of an item, a product that is declared gives the names of
its tags and of the values of its enumerations. A text or a number under a tag of a vendor is
`(hidden)` there, declared or not ([what a trace never
shows](diagnostics.md#what-a-trace-never-shows)): read it from the item.

## The version of the product

A client may be told what it talks to (`.vendor(..)`; each language's page
shows it). It is optional, and never changes what a request means.

With a version, a request that uses something of that vendor which the version
does not have fails with `Error::NotInProduct` (kind `InvalidRequest`),
before anything is sent. "Does
not have" means: older than a row marked `introduced`, or newer than its
`until`. A row marked `verified` says nothing about older versions, so it
never fails for them, and so one that says no version. Items of other vendors, and numbers no table has, are
not judged.

## JSON and XML

The Profiles give no name to a vendor's item: it is written in hexadecimal
(`{"tag":"0x540001", ...}`, `"value":"0x80000001"`), which is what this
library writes by default. A product may write, and only read, its own
names: Eviden KMS 5.30.0 reads its *Certificate Attributes* only by name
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
`wire_name` empty, and generation fails otherwise): Eviden KMS calls its
`88800006` *X25519MLKEM768*, the name KMIP 3.0 gives to `0000005C`.

A transport built by hand, and an item encoded on its own, take the same
choices as a *naming* (which also says which of the forms the Profiles allow
KMIP's own items are written in:
[profiles.md](profiles.md#how-json-and-xml-are-written)); each language's
vendors page says how.

## Adding a vendor

For whoever makes a KMS, or knows one well. **You write one file and send it.** You
need not know KMIPKit, nor any of its languages: the code of the eight is made from
your file, by us. The example is a product that does not exist, Acme KMS.

```mermaid
flowchart LR
  copy["Copy the example"] --> fill["Fill it in"] --> check["Check it:<br/>kmipkit vendor check"] --> send["Send that file:<br/>a pull request"]
  send --> ours["We make the code<br/>from it, and test it"] --> out["The next release,<br/>in eight languages"]
```

### See first that it may be published

What is in the file is public for ever, under the licence of this repository. The
numbers and the names of your own product are yours to publish. Those of
documentation under a non-disclosure agreement are not, unless its owner says so in
writing. A file that may not be published, or that you do not want public, is used
all the same, from the program: [Defining your own vendor](#defining-your-own-vendor).

### 1. Copy the example

[`vendors/example.yaml`](../vendors/example.yaml) has everything a vendor can add,
and explains each key where it is used: what it is, what happens without it, and a
common mistake. Save it as `vendor.yaml`, anywhere.

You will need much less. This is a whole file:

<!-- generated: minimal -->

```yaml
format: 1
product: Acme KMS
tags:
  rows:
    - { value: "54A001", name: Rack Position, type: Integer }
```

<!-- /generated -->

### 2. Fill it in

Change what it says for what your product has, and delete the rest.
[The page of the format](../vendors/README.md) has every key in a table. With the
first line of the example, an editor completes the keys and marks the mistakes
while you write ([which editors](../vendors/README.md#help-while-you-write)).

Four things are easy to get wrong:

- **`wire_name`** is the name your server writes in JSON and XML, to the letter. If
  it writes the number, or a name that KMIP gives to something else, leave it out.
- **`since`** is the version where the thing appeared. If all you know is that it is
  in the oldest version you looked at, say so: `since_is: verified`.
- **`client`** of a vendor attribute is `sets` if a client may send it, and `reads`
  if only the server writes it.
- **`evidence`** is where a reader can see that it is so: a page of a manual and its
  date. It is for a file written by somebody who does not make the product; if the
  product is yours, leave it out. It never says where code goes: nothing in the file
  does.

### 3. Check it

[Install the command line](cli.md#install) and run it on your file. It needs no
server, nor a copy of this repository:

```bash
kmipkit vendor check vendor.yaml
```

It says all that is wrong at once, each with its line, what it must be, and an
example of the right thing. When it says `valid`, the file is good for us.

If you can, try it against your server too: [load the file in a
program](#defining-your-own-vendor), and see that the server takes and gives what the
file says. We do not have your server.

### 4. Send it

A pull request with that file and nothing else, in a folder of `vendors/` with the
short name of the product: `vendors/acme/vendor.yaml`.

**From the browser**, with nothing installed:

1. Open <https://github.com/garaguv/KMIPKit/new/main/vendors>. GitHub makes a copy of
   the repository for you.
2. Name the file `acme/vendor.yaml` and paste yours.
3. *Commit changes*. In the description, write as the last line
   `Signed-off-by: Your Name <your address>`, with the address that GitHub shows as
   that of the commit: [what it says](../CONTRIBUTING.md#signing-off-commits-dco).
4. *Propose changes*, and *Create pull request*. Say in it which version of the
   product you tried the file with, if you did.

**With git**: in a branch of your fork, whatever its name,

```bash
mkdir vendors/acme
cp vendor.yaml vendors/acme/vendor.yaml
git add vendors/acme
git commit -s -m "Vendors: Acme KMS"
git push -u origin HEAD
```

### What happens next

1. **A check runs on your pull request, `vendor file`.** It does what you did in step 3,
   makes the code of the eight languages from the file, and compiles it. It says
   what is wrong in its page, as the command does. If it is your first pull request here,
   it waits until the maintainer lets it run.
2. **GitHub also says that other checks are expected.** They are not for you: they are
   those of the code, which is not in your pull request. Yours is not merged as it is.
3. **We review the file**: that it may be published, that each `wire_name` is what the
   server writes and each `since` what is known, and that the names are clear to
   somebody who does not know the product. We ask in the pull request.
4. **We make the code from it**, in another pull request that has your commit, with your
   name, and the code, the changelogs and [the table of this page](#what-is-included).
   When that one is merged, yours is closed.
5. **It comes out in the next release** of the eight packages. Until then your users
   load the same file from their programs, and when the release comes they delete that
   line.

To change something later, send the file again. A row is not taken away when a
version of the product drops it: it gets an `until`.

### What each block becomes

You do not need this to write the file: it is where each thing goes, for the curious.
The names are those of the example.

<!-- generated: names -->

| Block | Rust and C++ | C | C# | Java, Python and Node.js | Go |
|---|---|---|---|---|---|
| `tags` | `acme::Tag::RackPosition` | `KMIP_ACME_TAG_RACK_POSITION` | `Acme.Tag.RackPosition` | `Acme.Tag.RACK_POSITION` | `acme.TagRackPosition` |
| `enumerations`, of KMIP | `acme::ObjectType::TokenVault` | `KMIP_ACME_OBJECT_TYPE_TOKEN_VAULT` | `Acme.ObjectType.TokenVault` | `Acme.ObjectType.TOKEN_VAULT` | `acme.ObjectTypeTokenVault` |
| `enumerations`, an operation | `acme::Operation::Tokenize` | `KMIP_ACME_OPERATION_TOKENIZE` | `Acme.Operation.Tokenize` | `Acme.Operation.TOKENIZE` | `acme.OperationTokenize` |
| `enumerations`, of your own | `acme::RackColor::DarkRed` | `KMIP_ACME_RACK_COLOR_DARK_RED` | `Acme.RackColor.DarkRed` | `Acme.RackColor.DARK_RED` | `acme.RackColorDarkRed` |
| `masks` | `acme::CryptographicUsageMask::Tokenize` | `KMIP_ACME_CRYPTOGRAPHIC_USAGE_MASK_TOKENIZE` | `Acme.CryptographicUsageMask.Tokenize` | `Acme.CryptographicUsageMask.TOKENIZE` | `acme.CryptographicUsageMaskTokenize` |
| `attributes` | `acme::Attribute::RackRoom` | `KMIP_ACME_ATTRIBUTE_RACK_ROOM` | `Acme.Attribute.RackRoom` | `Acme.Attribute.RACK_ROOM` | `acme.AttributeRackRoom` |

<!-- /generated -->

Each goes where the one of KMIP would go. An operation is sent by its number: in
Rust, `acme::Operation::Tokenize.value()`; in C++,
`to_raw(acme::Operation::Tokenize)`; in the others, the constant itself. A vendor
attribute is the pair of its *Vendor Identification* and its *Attribute Name*. The
`description` of a row, its type, its versions and its fields are the documentation of
the constant.

The `type` of a tag, or of a vendor attribute, says how its value is written and read:

| `type` | Rust, `Value::` | C, `kmip_item_` | Java and Node.js, `Item.` | C# and Go (`Item.` and `kmipkit.`) | C++ and Python, `Item::` and `Item.` |
|---|---|---|---|---|---|
| Structure | `Structure` | `structure` | `structure` | `Structure` | `structure` |
| Integer | `Integer` | `integer` | `integer` | `Integer` | `integer` |
| Long Integer | `LongInteger` | `long_integer` | `longInteger` | `LongInteger` | `long_integer` |
| Big Integer | `BigInteger` | `big_integer` | `bigInteger` | `BigInteger` | `big_integer` |
| Enumeration | `Enumeration` | `enumeration` | `enumeration` | `Enumeration` | `enumeration` |
| Boolean | `Boolean` | `boolean` | `bool`; in Node.js, `boolean` | `Bool`; in Go, `Boolean` | `boolean` |
| Text String | `TextString` | `text` | `text` | `Text` | `text` |
| Byte String | `ByteString` | `bytes` | `bytes` | `Bytes` | `bytes` |
| Date Time | `DateTime` | `date_time` | `dateTime` | `DateTime` | `date_time` |
| Interval | `Interval` | `interval` | `interval` | `Interval` | `interval` |
| Date Time Extended | `DateTimeExtended` | `date_time_extended` | `dateTimeExtended` | `DateTimeExtended` | `date_time_extended` |

### For the maintainer

A pull request with a vendor's file is never merged as it is: `main` would have a file
without its code. Everything else ignores it (the workflows have
`paths-ignore: vendors/*/vendor.yaml`), so the checks that `main` requires stay pending
and GitHub does not let it in. From an up-to-date `main`, with nothing changed:

```bash
cargo xtask vendor take 123
```

`123` is the number of the pull request. It takes the file **as data**: nothing of the
fork runs, and the generator is that of `main`. It refuses a pull request that touches
anything but one `vendor.yaml`, a file that is not valid, and a commit without the
sign-off of its author, and says what to answer to the vendor. Then, in a branch
`feature/vendor-<short name>`:

1. it puts the vendor's commits, with their author and their sign-off;
2. it makes the code of the eight languages, and the table of
   [what is included](#what-is-included);
3. it writes the change for the changelogs in `docs/changes`, and commits all that, signed off by you.

It pushes nothing. What it prints at the end is what is left: to push the branch and to
open the pull request, which closes the vendor's.

In a clone, `cargo xtask vendor check` checks every file of `vendors/`, `cargo xtask
generate` makes the code after a change, and CI fails if one is not as the other says
([code generation](codegen.md)). The generated module of Rust,
`crates/kmipkit/src/vendors/generated/<short name>.rs`, has:

| Item | What it is |
|---|---|
| `VENDOR` | The tables as data (`Vendor`). |
| `version(major, minor, patch)` | The product at a version (`Product`). |
| `Tag` | One variant per tag: `id()`, `entry()`, `item(value)`, `structure(fields)`. |
| One enum per extended enumeration or mask, and per enumeration of the vendor's own | `value()`, `from_value()`, `read()`, `entry()`, and the conversion into the standard `Enumerated`. |
| `Attribute` | One variant per vendor attribute: `name()`, and `Attribute::VENDOR_IDENTIFICATION`. |
| `Extensions` | The trait with one reading method per tag, named `<short name>_<tag>`. |

## Defining your own vendor

A program can use a product that KMIPKit does not have, or that may not be
published, without waiting for anybody: it reads the same `vendor.yaml`, with the
same checks, when it runs. A file that is refused says all that is wrong, each
with its line, in the text of one error and as values. The file goes with the program, or the program has its
text inside.

| | From a file | From its text | Checked without loading it |
|---|---|---|---|
| [Rust](rust/vendors.md#defining-your-own-vendor) (feature `profile-files`) | `vendors::load_file` | `vendors::load_str` | `vendors::check` |
| [C](c/vendors.md#defining-your-own-vendor) | `kmip_vendor_load_file` | `kmip_vendor_load_text` | `kmip_vendor_validate` |
| [Java](java/vendors.md#defining-your-own-vendor) | `Kmip.loadVendor` | `Kmip.loadVendorText` | `Kmip.validateVendor` |
| [C#](csharp/vendors.md#defining-your-own-vendor) | `Kmip.LoadVendor` | `Kmip.LoadVendorText` | `Kmip.ValidateVendor` |
| [C++](cpp/vendors.md#defining-your-own-vendor) | `load_vendor` | `load_vendor_text` | `validate_vendor` |
| [Python](python/vendors.md#defining-your-own-vendor) | `load_vendor` | `load_vendor_text` | `validate_vendor` |
| [Go](go/vendors.md#defining-your-own-vendor) | `LoadVendor` | `ParseVendor` | `ValidateVendor` |
| [Node.js](node/vendors.md#defining-your-own-vendor) | `loadVendor` | `loadVendorText` | `validateVendor` |

It gives the name of the product, and from then on the library knows the product
by that name as it knows Eviden KMS: its names in JSON and XML, the text of a
message for a person, the check of the version. What the program does not get is
constants: it asks for a number by its name (`vendor_tag`, `vendor_value`), or
writes its own. A Rust program can also describe the product with the types of
the library, in its own code. A file written for KMIPKit 1.5.0 is still loaded
([the versions of the format](../vendors/README.md#the-versions-of-the-format)).
Loaded once, it also serves [crypto-agility](agility.md), from 1.6.0 on, whichever of the two libraries is used first
(in C, after one call of `kmip_loaded_also(kmip_agility_loaded)`).

## What is included

<!-- generated: included -->

| Product | In code | Tags | Values of enumerations | Bits of masks | Vendor attributes |
|---|---|---|---|---|---|
| [Cosmian KMS](https://github.com/Cosmian/kms) | `cosmian` | 1 | 26, in 7 enumerations | 0 | 13 |

### The vendor attributes of Cosmian KMS

Their *Vendor Identification* is `cosmian`.

| Name | *Attribute Name* | Type | The client | Versions | What it is |
|---|---|---|---|---|---|
| Tag | `tag` | Text String | sets it | verified in 5.30.0 (earlier versions not checked) | A JSON array of texts; Get Attributes gives it only when it is asked for |
| X509 Extension | `x509-extension` | Byte String | sets it | verified in 5.30.0 (earlier versions not checked) | For Certify: a configuration file of OpenSSL with a section v3_ca |
| Requested Validity Days | `requested_validity_days` | Integer | sets it | verified in 5.30.0 (earlier versions not checked) | For Certify |
| Wrapping Key ID | `wrapping_key_id` | Text String | sets it | verified in 5.30.0 (earlier versions not checked) | The key that wraps the new object |
| PGP User ID | `pgp-user-id` | Text String | sets it | verified in 5.30.0 (earlier versions not checked) | For Create Key Pair; not in the FIPS builds of the server |
| Covercrypt Access Structure | `cover_crypt_access_structure` | Byte String | sets it | verified in 5.30.0 (earlier versions not checked) | For Create Key Pair: JSON; not in the FIPS builds of the server |
| Covercrypt Access Policy | `cover_crypt_access_policy` | Byte String | sets it | verified in 5.30.0 (earlier versions not checked) | For Create: the policy as UTF-8 text; not in the FIPS builds of the server |
| Covercrypt Attributes | `cover_crypt_attributes` | Byte String | sets it | verified in 5.30.0 (earlier versions not checked) | For Locate: a JSON array of texts; not in the FIPS builds of the server |
| Covercrypt Rekey Action | `cover_crypt_rekey_action` | Byte String | sets it | verified in 5.30.0 (earlier versions not checked) | For Re-key Key Pair: JSON; not in the FIPS builds of the server |
| Crypto Officer Ceremony | `x-cosmian-crypto-officer-ceremony` | Text String | sets it | verified in 5.30.0 (earlier versions not checked) | For Create Split Key: the text true; its vendor is always cosmian |
| Split Key Source | `x-cosmian-split-key-source` | Text String | reads it | verified in 5.30.0 (earlier versions not checked) | On each share; its vendor is always cosmian |
| Share Wrapping Key | `x-cosmian-share-wrapping-key` | Text String | reads it | verified in 5.30.0 (earlier versions not checked) | On each share; its vendor is always cosmian |
| HSM Label | `hsm-label` | Text String | reads it | introduced in 5.31.0 | On a key of an HSM |

<!-- /generated -->

Eviden KMS's rows are `verified` in 5.30.0: they were read from its sources
at that tag and no older version was checked ([interop.md](interop.md)). One vendor
attribute, `hsm-label`, was `introduced` in 5.31.0. The product documents its vendor attributes in
[a page of its own](https://github.com/Cosmian/kms/blob/develop/documentation/docs/kmip_support/vendor_attributes.md),
which is of its version in development: it also has some that 5.31.0 does not have, or that no request of a
client uses, and those are not here.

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
- `send_raw` and `send_operation` send the *Message Extensions* of their call, and
  give the payload of the answer, without those of the answer. A critical one is
  an error there too.
- A `vendor.yaml` loaded by a program is known to the library that loaded it.
  The library of [crypto-agility](agility.md) is another, with the tables built
  into it only. The key `vendor` of a profile file takes only those too: the
  program names a product it loaded in the vendors of the connection.
