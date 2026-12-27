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

Cosmian KMS reads this structure among the attributes of *Certify*, and nowhere
else. An item a vendor reads next to the fields of a request goes in
`CallOptions::extensions` ([requests](requests.md#more-than-the-fields-a-call)).
In a batch, `batch.extensions(receipt, {item})` gives them to one request.

Register a vendor extension table on an open connection with
`client.add_vendor(Vendor::of("cosmian"))` (or on `ClientOptions::vendors`).
Vendor extensions returned by a server are available in
`response.info.extensions` on every typed response struct, or inside the `Item`
returned by `send_raw`.

### Vendor attributes by vendor and name

The other form of a vendor's attribute is the standard *Vendor Attribute*,
which names itself by its *Vendor Identification* and *Attribute Name*.
`Attributes::custom` builds one, and `Structures::custom_attribute_reference`
the reference that *Get Attributes* and *Delete Attribute* take:

```cpp
const auto tier = kmipkit::Attributes{}.custom("example", "tier", "gold");
client.add_attribute(key, tier.at(0)).send();

auto read = client.get_attributes(key).custom_attribute("example", "tier").send();
client.delete_attribute(
    key, kmipkit::Structures::custom_attribute_reference("example", "tier")).send();
```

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

## Runtime vendor lookup

You can also query vendor tables dynamically through the metadata helpers in
`kmipkit/version.hpp`:

- `kmipkit::vendor_products()`: lists all built-in vendor table keys.
- `kmipkit::vendor_product(key)`: returns the display name of a vendor table.
- `kmipkit::vendor_tag(vendor, name)`: looks up a vendor tag number by name.
- `kmipkit::vendor_value(vendor, tag, name)`: looks up a vendor enumeration value.
- `kmipkit::vendor_tags(vendor)`, `kmipkit::vendor_values(vendor)`: list everything the
  product adds, each a `kmipkit::VendorEntry` with its number (`value`), its names
  (`name` for people, `wire_name` in JSON and XML), the type of a tag (`item_type`) or
  the enumeration of a value (`enumeration`, and the `tags` that hold it), and the
  versions of the product that have it (`since`, `until`; `introduced`, whether it
  appeared in the first or that is only the oldest one checked) (from 1.4.0 on).
