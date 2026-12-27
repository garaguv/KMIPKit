# Vendor extensions

KMIP lets a vendor add things of its own, each in a range of its own:

| What | What KMIP leaves to vendors | How it is written here |
|---|---|---|
| A tag: a field of a payload or of the *Server Information*, or an attribute | `540000` to `54FFFF` | `tags` of the vendor's table: `Cosmian.Tag.CERTIFICATE_ATTRIBUTES`. The fields go in, and come back in, the `extensions` of a call; those of the *Server Information*, in its own list |
| A value of an enumeration: an algorithm, an object type, a result reason, a type of credential | `80000000` to `8FFFFFFF` | `enumerations`: `Cosmian.BlockCipherMode.GCM_SIV`, wherever the standard value goes |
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

For contributors who add or change a vendor. `vendors/<vendor>/vendor.yaml` has
them, in the format of [`vendors/README.md`](../vendors/README.md).
`cargo xtask generate` makes the constants of every language from it, and CI fails
if one is out of date. In Rust they are
`crates/kmipkit/src/vendors/generated/<vendor>.rs`. The
generated module has:

| Item | What it is |
|---|---|
| `VENDOR` | The tables as data (`Vendor`). |
| `version(major, minor, patch)` | The product at a version (`Product`). |
| `Tag` | One variant per tag: `id()`, `entry()`, `item(value)`, `structure(fields)`. |
| One enum per extended enumeration or mask | `value()`, `from_value()`, `read()`, `entry()`, and the conversion into the standard `Enumerated`. |
| `Attribute` | One variant per vendor attribute: `name()`, and `Attribute::VENDOR_IDENTIFICATION`. |
| `Extensions` | The trait with one reading method per tag, named `<vendor>_<tag>`. |

Generation fails, instead of guessing, if a row:

- has a key the format does not have, or the same key twice;
- has no `source`;
- has no `since`, or one that is not `major.minor.patch`; has `until` before
  `since`; has a `since_is` that is not `introduced` or `verified`;
- has a tag outside the extension range, or a value outside `80000000` to
  `8FFFFFFF`;
- has a bit of a mask that is not one single bit, or one that some version of
  KMIP uses;
- names something that is not an enumeration or a mask of KMIP, or one no tag
  holds;
- has a `wire_name` that KMIP uses for a tag or for a value of the same
  enumeration (one that differs only in underscores is the same for a
  reader), that is not a plain identifier, or that XML reads as something
  else (`TTLV`, `x540001`);
- has a field with a line break;
- repeats a number, an identifier or a name of the same vendor.

### Adding a vendor

For whoever makes a KMS, or knows one well. Nothing of KMIPKit has to be known
first, and no code is written: a file is, and a command makes the constants of
the eight languages from it. The example is a product that does not exist, Acme
KMS.

**0. See that it may be published.** What is in the file is public for ever,
under the licence of this repository. The numbers and the names of your own
product are yours to publish. Those of documentation under a non-disclosure
agreement are not, unless its owner says so in writing. A table that may not, or
that you do not want public, is used all the same, from the program:
[Defining your own vendor](#defining-your-own-vendor).

**1. Install** git, [Rust](https://rustup.rs) 1.94 or later, a C compiler and
OpenSSL with its headers ([each system](platforms.md)). On Debian and Ubuntu:

```bash
sudo apt-get install git build-essential pkg-config libssl-dev
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
```

None of the other languages is needed: CI has them.

**2. Take a copy.** Make a fork of <https://github.com/garaguv/KMIPKit> with
GitHub's button *Fork*, and in it a branch, whose name starts with `feature/`:

```bash
git clone https://github.com/<your account>/KMIPKit
cd KMIPKit
git remote add upstream https://github.com/garaguv/KMIPKit
git fetch upstream
git switch -c feature/acme-kms upstream/main
```

**3. Write the file.** The directory has the short name of the product, in lower
case, with digits and `_` if it needs them. It becomes the name in the code.
[`vendors/example.yaml`](../vendors/example.yaml) is the whole file of Acme KMS,
with one of each thing a vendor can add:

```bash
mkdir vendors/acme
cp vendors/example.yaml vendors/acme/vendor.yaml
```

Change what it says for what your product has, and delete the tables it does not
need. [`vendors/README.md`](../vendors/README.md) says what each key is. Four
things are easy to get wrong:

- `wire_name` is the name your server writes in JSON and XML, to the letter. If
  it writes the number, or a name KMIP gives to something else, leave it out.
- `since` with `verified` is the oldest version you looked at. Say `introduced`
  only where you know that the version before did not have it.
- `source` is where a reader can see it: a page of the manual and its date.
- `client` of a vendor attribute is `sets` if a client may send it, and `reads`
  if only the server writes it.

**4. Generate.**

```bash
cargo xtask generate
```

It checks the file and writes the constants of every language. What is wrong is
said with its line and its key, and nothing is guessed. What it writes for Acme
KMS:

| | A tag | An operation | A bit of a mask | A vendor attribute |
|---|---|---|---|---|
| Rust | `acme::Tag::RackPosition` | `acme::Operation::Tokenize` | `acme::CryptographicUsageMask::Tokenize` | `acme::Attribute::RackRoom` |
| C | `KMIP_ACME_TAG_RACK_POSITION` | `KMIP_ACME_OPERATION_TOKENIZE` | `KMIP_ACME_CRYPTOGRAPHIC_USAGE_MASK_TOKENIZE` | `KMIP_ACME_ATTRIBUTE_RACK_ROOM` |
| Java | `Acme.Tag.RACK_POSITION` | `Acme.Operation.TOKENIZE` | `Acme.CryptographicUsageMask.TOKENIZE` | `Acme.Attribute.RACK_ROOM` |
| C# | `Acme.Tag.RackPosition` | `Acme.Operation.Tokenize` | `Acme.CryptographicUsageMask.Tokenize` | `Acme.Attribute.RackRoom` |
| C++ | `acme::Tag::RackPosition` | `acme::Operation::Tokenize` | `acme::CryptographicUsageMask::Tokenize` | `acme::Attribute::RackRoom` |
| Python | `Acme.Tag.RACK_POSITION` | `Acme.Operation.TOKENIZE` | `Acme.CryptographicUsageMask.TOKENIZE` | `Acme.Attribute.RACK_ROOM` |
| Go | `acme.TagRackPosition` | `acme.OperationTokenize` | `acme.CryptographicUsageMaskTokenize` | `acme.AttributeRackRoom` |
| Node.js | `Acme.Tag.RACK_POSITION` | `Acme.Operation.TOKENIZE` | `Acme.CryptographicUsageMask.TOKENIZE` | `Acme.Attribute.RACK_ROOM` |

Each goes where the one of KMIP would go. An operation is sent by its number: in
Rust, `acme::Operation::Tokenize.value()`; in C++,
`to_raw(acme::Operation::Tokenize)`; in the others, the constant itself.

**5. Test.** The first two need no server and no other language. The third is of
your product: load the file in any program
([Defining your own vendor](#defining-your-own-vendor)), or use the new
constants, and see that your server takes and gives what the file says.

```bash
cargo test -p xtask vendor
cargo test -p kmipkit --lib vendors
```

**6. Write it down.**

- A row in [What is included](#what-is-included), on this page.
- A line in the changelog of each language, under `[Unreleased]`, `### Added`:
  `crates/kmipkit`, `crates/kmipkit-ffi` and `bindings/` `java`, `csharp`, `cpp`,
  `python`, `go` and `node`, each `CHANGELOG.md`. The same line will do:
  `- The tags, values and vendor attributes of Acme KMS.`
- One in those of the two editor extensions, `ides/vscode` and `ides/jetbrains`,
  whose help for a profile file knows the product now:
  `- A profile file can name Acme KMS as its vendor.`

**7. Commit and send.** With `-s`, which signs the commit off with your name and
your address: [what that says](../CONTRIBUTING.md#signing-off-commits-dco).

```bash
git add vendors docs crates bindings ides
git commit -s -m "Vendors: Acme KMS"
cargo xtask check
cargo xtask generate --check
cargo xtask changelog --since upstream/main
git push -u origin feature/acme-kms
```

`git push` prints the address where the pull request is opened, to `main`. CI
then builds the eight languages on Linux, macOS and Windows, runs their tests,
and checks that the generated files are those of your file, that every changed
package has a line in its changelog, the name of the branch and the sign-off. If
it is your first pull request here, it waits until the maintainer lets it run.

**What we look at in the review:** that the tables may be published and say
where they come from; that each `wire_name` is what the server writes, and each
`since` what is known; and that names are clear to someone who does not know the
product. We do not have your server, so say in the pull request what was tried
against it, and with which version.

**When it comes out:** in the next release of the eight packages. Until then,
your users load the same file from their programs, and when the release comes
they delete that line.

A row is not taken away when a version of the product drops it: it gets an
`until`. A structure that programs need often may also get a type of its own, by
hand ([Vendor structures by name](#vendor-structures-by-name)): that is code, and
another pull request.

### Defining your own vendor

A program can use a product that KMIPKit does not have, or that may not be
published, without waiting for anybody: it reads the same `vendor.yaml`, with the
same checks, when it runs. The file goes with the program, or the program has its
text inside.

| | From a file | From its text |
|---|---|---|
| [Rust](rust/vendors.md#defining-your-own-vendor) (feature `profile-files`) | `vendors::load_file` | `vendors::load_str` |
| [C](c/vendors.md#defining-your-own-vendor) | `kmip_vendor_load_file` | `kmip_vendor_load_text` |
| [Java](java/vendors.md#defining-your-own-vendor) | `Kmip.loadVendor` | `Kmip.loadVendorText` |
| [C#](csharp/vendors.md#defining-your-own-vendor) | `Kmip.LoadVendor` | `Kmip.LoadVendorText` |
| [C++](cpp/vendors.md#defining-your-own-vendor) | `load_vendor` | `load_vendor_text` |
| [Python](python/vendors.md#defining-your-own-vendor) | `load_vendor` | `load_vendor_text` |
| [Go](go/vendors.md#defining-your-own-vendor) | `LoadVendor` | `ParseVendor` |
| [Node.js](node/vendors.md#defining-your-own-vendor) | `loadVendor` | `loadVendorText` |

It gives the name of the product, and from then on the library knows the product
by that name as it knows Cosmian KMS: its names in JSON and XML, the text of a
message for a person, the check of the version. What the program does not get is
constants: it asks for a number by its name (`vendor_tag`, `vendor_value`), or
writes its own. A Rust program can also describe the product with the types of
the library, in its own code.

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
- `send_raw` and `send_operation` send the *Message Extensions* of their call, and
  give the payload of the answer, without those of the answer. A critical one is
  an error there too.
- A `vendor.yaml` loaded by a program is known to the library that loaded it.
  The library of [crypto-agility](agility.md) is another, with the tables built
  into it only. The key `vendor` of a profile file takes only those too: the
  program names a product it loaded in the vendors of the connection.
