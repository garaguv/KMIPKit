# Vendor extensions

KMIP lets a product add tags of its own (`0x540000` to `0x54FFFF`) and
values to the enumerations of the standard (from `0x80000000`). Two products
may give one number different meanings, so the library never takes a
vendor's number for anything until the program says whose it is. A program
that uses only what KMIP defines needs nothing of this page. How it is
designed, and how a vendor's tables are added, is the same in every
language: [vendors.md](../vendors.md).

## What the package has

`kmipkit.vendors` has a class per product the library has the tables of,
generated from them (`vendors/` in the repository): today one,
`Cosmian`, for Cosmian KMS (1 tag and 26 values in 7 enumerations, read
from its sources at version 5.30.0).

| | |
|---|---|
| `Cosmian.PRODUCT` | Its name, `"Cosmian KMS"`, as `Options.vendors` takes it. |
| `Cosmian.Tag` | The tags it adds: `Cosmian.Tag.CERTIFICATE_ATTRIBUTES`. |
| `Cosmian.BlockCipherMode`, `Cosmian.CryptographicAlgorithm`, ... | The values it adds to that enumeration of KMIP: `Cosmian.BlockCipherMode.GCM_SIV`. |
| `Cosmian.CertificateAttributes` | Its *Certificate Attributes* structure, from named fields: [below](#cosmian-kms-the-subject-of-a-certificate). |

## Sending and reading

`Recorder` is [the transport that sends nothing](requests.md#without-a-server).

<!-- python-example: bindings/python/tests/guide.py#vendors -->
```python
from kmipkit import Naming, vendor_tag, vendor_value
from kmipkit.vendors import Cosmian

# A value Cosmian KMS adds to an enumeration of KMIP goes where the
# standard values go; a tag of its own makes an item like any other.
pair = operations.CreateKeyPairRequest(
    common_attributes=Attributes().add_enumeration(
        Tag.CRYPTOGRAPHIC_ALGORITHM, Cosmian.CryptographicAlgorithm.COVERCRYPT
    )
)
subject = Item.structure(
    Cosmian.Tag.CERTIFICATE_ATTRIBUTES,
    Item.text(Tag.CERTIFICATE_SUBJECT_CN, "payments"),
)
with Client.over(Recorder(), Version.V2_1) as client:
    client.validate_request(pair)
    print(client.preview_request(pair).splitlines()[-1])  # a number: whose is it?
    client.add_vendor(Cosmian.PRODUCT)  # now the client knows
    print(client.preview_request(pair).splitlines()[-1])

# In JSON, a vendor's tag is hexadecimal unless its names are asked for.
print(subject.encode(Encoding.JSON).decode())
by_name = Naming(vendors=[Cosmian.PRODUCT], vendor_names=True)
print(subject.encode(Encoding.JSON, by_name).decode())
# The numbers from the names the vendor writes, for a name read at run time.
print(hex(vendor_tag("cosmian", "CertificateAttributes")))
print(hex(vendor_value("Cosmian KMS", Tag.BLOCK_CIPHER_MODE, "GCMSIV")))
```

<!-- python-output: guide#vendors -->
```text
        CryptographicAlgorithm: 0x88800004
        CryptographicAlgorithm: CoverCrypt
{"tag":"0x540001","value":[{"tag":"CertificateSubjectCN","type":"TextString","value":"payments"}]}
{"tag":"CertificateAttributes","value":[{"tag":"CertificateSubjectCN","type":"TextString","value":"payments"}]}
0x540001
0x80000002
```

- A vendor's value goes where the standard values go: it is an `int` like
  them. A vendor's tag makes an `Item` like any other, and goes in an
  `Attributes` list with `add_item`.
- A field of the request payload with a vendor's tag goes in
  `Call(extensions=[...])` ([requests](requests.md#more-than-the-fields-call)),
  or, in a batch, to one request with `batch.extensions(receipt, [...])`.
- What a response has with a vendor's tag is kept, as items: the fields of
  its payload in `response.extensions`, the attributes in its `Attributes`
  like any other. Read them with `child`, `find` and the getters of
  [`Item`](requests.md#items).
- `tag_name` and `value_name` name what the specification defines, so
  they give `None` for a vendor's numbers.

## Vendor attributes by vendor and name

KMIP has two ways for a vendor's attribute. One has a tag of the vendor
(`Cosmian.Tag.CERTIFICATE_ATTRIBUTES`): it is asked for and deleted by that
tag, as a standard attribute is,
`client.get_attributes(key, attribute_references=[Cosmian.Tag.CERTIFICATE_ATTRIBUTES])`.
The other is a *Vendor Attribute*, an *Attribute* structure that names
itself by its *Vendor Identification* and *Attribute Name*. Its *Attribute
Reference* is a structure with those two, which `get_attributes` and
`delete_attribute` take as an `Item` and send as it is
([shortcuts](shortcuts.md#what-a-shortcut-fills)):

```python
from kmipkit import Item
from kmipkit.constants import Tag

# The attribute: its vendor, its name and its value.
tier = Item.structure(
    Tag.ATTRIBUTE,
    Item.text(Tag.VENDOR_IDENTIFICATION, "example"),
    Item.text(Tag.ATTRIBUTE_NAME, "tier"),
    Item.text(Tag.ATTRIBUTE_VALUE, "gold"),
)
client.add_attribute(key, tier)

# Its Attribute Reference: the vendor and the name.
reference = Item.structure(
    Tag.ATTRIBUTE_REFERENCE,
    Item.text(Tag.VENDOR_IDENTIFICATION, "example"),
    Item.text(Tag.ATTRIBUTE_NAME, "tier"),
)
read = client.get_attributes(key, attribute_references=[reference])
client.delete_attribute(key, reference)
```

It is Rust's `AttributeReference::Vendor { vendor_identification, attribute_name }`.

## Cosmian KMS: the subject of a certificate

*Certify* takes the subject and issuer of the certificate as attributes of
KMIP, one per field (*Certificate Subject CN* and the others, KMIP 2.1
§4.6): what other servers read, and what
`Attributes().add_text(Tag.CERTIFICATE_SUBJECT_CN, ...)` sends. Cosmian KMS
5.30.0 refuses them ("the subject name is not found in the attributes") and
reads a structure of its own instead, its *Certificate Attributes* (tag
`0x540001`) with all 24 fields. `Cosmian.CertificateAttributes` builds it:
a field is a keyword argument named as the attribute of KMIP
(`subject_cn`, `subject_o`, ..., `issuer_dn_qualifier`), each empty
unless given, and `to_item()` gives the structure for `add_item`.

<!-- python-example: bindings/python/tests/guide.py#cosmian-certificate -->
```python
from kmipkit.vendors import Cosmian

# The subject of the certificate Certify makes, as Cosmian KMS 5.30.0
# reads it: its own structure, every field written, the empty ones too.
subject = Cosmian.CertificateAttributes(
    subject_cn="payments.example.com", subject_o="Example", subject_c="ES"
)
item = subject.to_item()
print(len(item), "fields:")
print("\n".join(line.rstrip() for line in item.describe().splitlines()[:4]))
attributes = Attributes().add_item(item)  # what client.certify(attributes=...) takes
print(len(attributes))
```

<!-- python-output: guide#cosmian-certificate -->
```text
24 fields:
0x540001
  CertificateSubjectCN: payments.example.com
  CertificateSubjectO: Example
  CertificateSubjectOU:
1
```

[`certificate.py`](../../bindings/python/examples/certificate.py) sends it
when `KMIP_PROFILE` names Cosmian KMS (`"Cosmian KMS 5.30.0"`). It is the library's adaptation to one server,
recorded with the others in [interop.md](../interop.md); nothing sends it
unless the program does.

## Declaring the server's product

`Options(vendors=[...])`, or `client.add_vendor(...)` on a client already
made, says which products the server is: a name (`"Cosmian KMS"`, or
`"cosmian"`, its first word) or a `Vendor(product, version)`. It never
changes what a request means. It is what:

- names the vendor's values in the client's traces and previews;
- reads the vendor's names in JSON and XML responses, which are converted
  before anyone can say whose a name is;
- with `extension_names=ExtensionNames.BY_NAME`, writes its items by name
  in JSON and XML (the default, `ExtensionNames.HEXADECIMAL`, is the
  standard form);
- with a `version`, refuses before sending what that version of the product
  does not have (`InvalidRequest`). Cosmian's rows are all marked verified
  at 5.30.0, which says nothing of older versions, so none is refused for
  being older.

`client.add_vendor(...)` does all of this from the call on, for every
exchange: the product's names in JSON and XML are written and read as a
vendor of `Options(vendors=[...])` has them from the start.

`vendor_products()` lists the products the library has tables of, and
`vendor_product("cosmian")` gives the full name. `vendor_tag(product,
name)` and `vendor_value(product, tag, name)` turn the names a vendor
writes into numbers (0 if not known), and `Naming` does for `Item.decode`
and `Item.encode` what `Options` does for a connection.

`vendor_tags(product)` and `vendor_values(product)` list everything the
product adds, each a `VendorEntry` with its number (`value`), its names
(`name` for people, `wire_name` in JSON and XML), the type of a tag
(`item_type`) or the enumeration of a value (`enumeration`, and the `tags`
that hold it), and the versions of the product that have it (`since`, `until`;
`introduced`, whether it appeared in the first or that is only the oldest one
checked) (from 1.4.0 on).

## Operations of a vendor

An operation KMIP does not define, whose number is `0x80000000` to
`0x8FFFFFFF`, is asked for by its number and the fields of its *Request
Payload*, with `Client.send_operation` (or `AsyncPool.send_operation`). What
comes back is the *Response Payload* as the server sent it:

```python
from kmipkit import Item
from kmipkit.constants import Tag

# 0x80000001 stands for the number the vendor documents.
answer = client.send_operation(0x80000001, [Item.text(Tag.COMMENT, "hello")])
for field in answer:
    print(hex(field.tag), field.value)
```

It is a call as any other: the version, the credentials and the header of the
connection, its errors and its trace. The library cannot know what the
operation does, so the request is sent again only if nothing of it had been
sent. In a batch it is `Batch.add_operation`, whose answer `BatchResults.get`
gives. From 1.4.0 on. The three take the number of an operation of KMIP too, for
a payload of the program's own
([requests](requests.md#a-payload-you-write-yourself)).

## Limits

These are the library's, the same in every language
([vendors.md](../vendors.md#limits)): a vendor's field is kept in a response
payload and among attributes, not inside another structure of KMIP; a
request the server sends to the client ([answering the server](server-requests.md))
does not keep a vendor's fields.
