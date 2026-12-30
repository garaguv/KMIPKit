# Vendor extensions

Part of the [C++ guide](../cpp.md). See also [vendor extensions](../vendors.md).

Some KMS servers define custom tags and enumeration values in the KMIP vendor
extension tag range (`0x54xxxx`). Generated vendor constants and helpers live
under `kmipkit::vendors::<product>` (for example `kmipkit::vendors::cosmian`): its
name (`cosmian::Product`), its tags (`cosmian::Tag::CertificateAttributes`) and the
values it adds to an enumeration, under the name of that enumeration
(`cosmian::CryptographicAlgorithm::Covercrypt`).

## Using generated vendor constants and helpers

```cpp
#include <kmipkit/kmipkit.hpp>
#include <kmipkit/vendors/cosmian.hpp>

const kmipkit::vendors::cosmian::CertificateAttributes subject{
    .subject_cn = "app.example.com",
    .subject_o = "Example Corp",
};
auto certified = client.certify(public_key).attribute(subject.to_item()).send();
```

Eviden KMS (formerly Cosmian KMS) reads this structure among the attributes of *Certify*, and
nowhere else. An item a vendor reads next to the fields of a request goes in
`CallOptions::extensions` ([requests](requests.md#more-than-the-fields-a-call)).
In a batch, `batch.extensions(receipt, {item})` gives them to one request.

Eviden KMS still identifies itself by its old name, `Cosmian KMS`, and its profile and its
vendor names keep it.

Register a vendor extension table on an open connection with
`client.add_vendor(Vendor::of("cosmian"))` (or on `ClientOptions::vendors`).
Vendor extensions returned by a server are available in
`response.info.extensions` on every typed response struct, or inside the `Item`
returned by `send_raw`.

### Vendor attributes by vendor and name

A *Vendor Attribute* has no tag of its own: it is named by its *Vendor
Identification* and its *Attribute Name*, both compared exactly
([vendors.md](../vendors.md#vendor-attributes-by-vendor-and-name)). Its name
is a `VendorAttributeName`, which the two texts in braces make:

```cpp
const kmipkit::VendorAttributeName tier{"example", "tier"};
client.add_attribute(key, kmipkit::Structures::vendor_attribute(tier, "gold")).send();

const auto read = client.get_attributes(key).attribute(tier).send();
if (const kmipkit::Item* value = read.attributes.vendor_attribute(tier)) {
    std::cout << value->as_text().value_or("not a text") << '\n';
}

client.delete_attribute(key, tier).send();
```

A request with a list of attributes takes one with
`.vendor_attribute(name, value)`, and so does `Attributes`. The names of Eviden KMS are constants,
each with its vendor ([the list](../vendors.md#the-vendor-attributes-of-cosmian-kms)). A
certificate that is valid for a year:

```cpp
client.certify(public_key)
    .vendor_attribute(kmipkit::vendors::cosmian::Attribute::RequestedValidityDays, 365)
    .send();
```

These convert into the value:

| Value | Type of KMIP |
|---|---|
| a text (`const char*`, `std::string`, `std::string_view`) | Text String |
| a signed integer of up to 32 bits | Integer |
| one of 64 bits | Long Integer |
| `bool` | Boolean |
| `std::chrono::system_clock::time_point` | Date Time, to the second |
| bytes (`std::span`, `std::vector`) | Byte String |
| `Item` with the tag `Tag::AttributeValue` | that of the item |

A `VendorAttributeName` views its texts: they have to live as long as it
does. For a server that was given another vendor, write the pair:
`{"other", cosmian::Attribute::Tag.attribute_name}`.

## Defining your own vendor

A product the library does not have is described in a file, a `vendor.yaml` in
[the format of the library's own tables](../../vendors/README.md), which `kmipkit::load_vendor`
reads for the rest of the program (`load_vendor_text`, its text). From then on the
library takes the name of the product wherever it takes one:

```cpp
const std::string acme = kmipkit::load_vendor("vendor.yaml"); // "Acme KMS"
opts.vendors.push_back(kmipkit::Vendor::of(acme, 2, 1, 0));

const auto rack = static_cast<kmipkit::Tag>(kmipkit::vendor_tag(acme, "RackPosition"));
const std::uint32_t tokenize =
    kmipkit::vendor_value(acme, kmipkit::Tag::Operation, "Tokenize");
```

The names in JSON and XML, the text for a person and the check of the product's
version are then those of any other product. The same file loaded again changes
nothing. One that is not in the format is refused with all that is wrong, each thing with its line
and what it must be, in the text of one error (`kmipkit vendor check` says the same
[before a program does](../cli/vendor.md#kmipkit-vendor-check-file)); one that says something else than the tables the library
has of that product is refused too:
an `InvalidArgumentError`. The vendor attributes of the file are checked and not kept: they need
no table ([by vendor and name](#vendor-attributes-by-vendor-and-name)). From
1.5.0 on; a file of then, without `format`, is still loaded.

Each of the things that are wrong is a value too, with its line, its column, its key and what it is:
`problems()` of the error. And `validate_vendor(text)` checks the text of a file without loading
it, as `kmipkit vendor check` does: there, a file without `format` is refused. Both from 1.6.0 on.

An enumeration of the product's own has the name of its tag, and its values are asked
for with that tag, as those of KMIP are with the tag of KMIP. From 1.6.0 on.

To have the constants of the product in the library, for everybody:
[adding a vendor](../vendors.md#adding-a-vendor).

## Operations of a vendor

An operation KMIP does not define, whose number is `0x80000000` to
`0x8FFFFFFF`, is asked for by its number and the fields of its *Request
Payload*, with `Client::send_operation` (or `AsyncPool::send_operation` and
`send_operation_then`). What comes back is the *Response Payload* as the server
sent it:

```cpp
// 0x80000001 stands for the number the vendor documents.
const kmipkit::Item answer = client.send_operation(
    0x80000001u, {kmipkit::Item::text(kmipkit::Tag::Comment, "hello")});
if (const kmipkit::Item* comment = answer.child(kmipkit::Tag::Comment)) {
    std::cout << comment->as_text().value_or("") << '\n';
}
```

It is a call as any other: the version, the credentials and the header of the
connection, its errors and its trace. The library cannot know what the
operation does, so the request is sent again only if nothing of it had been
sent. In a batch it is `Batch::add_operation`, whose answer `BatchResults::get`
gives. From 1.4.0 on. All of them take the number of an operation of KMIP too,
for a payload of the program's own
([requests](requests.md#a-payload-you-write-yourself)).

## Message Extensions

A *Message Extension* is what a vendor lets a client say of a request beside its
payload: its *Vendor Identification*, whether it is critical, and its fields. A
server that does not know a critical one refuses the whole message, and may go
on without one that is not critical.

```cpp
// 0x540001 stands for a tag the vendor documents.
kmipkit::types::MessageExtension tier{};
tier.vendor_identification = "example";
tier.vendor_extension = {kmipkit::Item::text(static_cast<kmipkit::Tag>(0x540001), "gold")};
const kmipkit::GetResponse got = client.get("an-id").message_extension(tier).send();
for (const auto& extension : got.info.message_extensions) {
    std::cout << extension.vendor_identification << '\n';
}
```

The extensions of the answer that are not critical come in
`info.message_extensions` of the response, for the program to look at. The
library knows none, so an answer with a critical one is an error, as KMIP says.
In a batch, `Batch::message_extensions` gives them to one request. `send_raw`
and `send_operation` send them and give only the payload of the answer. From
1.5.0 on.

## Runtime vendor lookup

You can also query vendor tables dynamically through the metadata helpers in
`kmipkit/version.hpp`:

- `kmipkit::vendor_products()`: the names of the products the library has tables of, those that `load_vendor` read too.
- `kmipkit::vendor_product(key)`: returns the display name of a vendor table.
- `kmipkit::vendor_tag(vendor, name)`: looks up a vendor tag number by name.
- `kmipkit::vendor_value(vendor, tag, name)`: looks up a vendor enumeration value.
- `kmipkit::vendor_tags(vendor)`, `kmipkit::vendor_values(vendor)`: list everything the
  product adds, each a `kmipkit::VendorEntry` with its number (`value`), its names
  (`name` for people, `wire_name` in JSON and XML), the type of a tag (`item_type`) or
  the enumeration of a value (`enumeration`, and the `tags` that hold it), and the
  versions of the product that have it (`since`, `until`; `introduced`, whether it
  appeared in the first or that is only the oldest one checked) (from 1.4.0 on).
