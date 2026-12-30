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
`Cosmian`, for Eviden KMS (formerly Cosmian KMS) (1 tag and 26 values in 7 enumerations, read
from its sources at version 5.30.0).

Eviden KMS still identifies itself by its old name, `Cosmian KMS`, and its profile and its
vendor names keep it.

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

A *Vendor Attribute* has no tag of its own: it is named by its *Vendor
Identification* and its *Attribute Name*, both compared exactly
([vendors.md](../vendors.md#vendor-attributes-by-vendor-and-name)). A pair of
texts is its name wherever one is taken:

```python
from kmipkit import Item

tier = ("example", "tier")
client.add_attribute(key, Item.vendor_attribute(tier, "gold"))

read = client.get_attributes(key, attribute_references=[tier]).attributes
value = read.vendor_attribute(tier)
print("tier:", value.value if value is not None else "not given")

client.delete_attribute(key, tier)
```

A list of attributes takes one with `add_vendor_attribute(name, value)`.
The names of Eviden KMS are constants, each a `VendorAttributeName`, a pair with its vendor
([the list](../vendors.md#the-vendor-attributes-of-cosmian-kms)). A certificate that is valid for a year:

```python
from kmipkit import Attributes
from kmipkit.vendors import Cosmian

days = Attributes().add_vendor_attribute(Cosmian.Attribute.REQUESTED_VALIDITY_DAYS, 365)
client.certify(public_key, attributes=days)
```

The value is one of these; anything else is refused:

| Value | Type of KMIP |
|---|---|
| `str` | Text String |
| `int` | Integer: 32 bits |
| `bool` | Boolean |
| `datetime` with its time zone | Date Time, to the second |
| `bytes`, `bytearray`, `memoryview` | Byte String |
| `Item` with the tag `Tag.ATTRIBUTE_VALUE` | that of the item |

For a server that was given another vendor, write the pair:
`("other", Cosmian.Attribute.TAG.attribute_name)`.

## Cosmian KMS: the subject of a certificate

*Certify* takes the subject and issuer of the certificate as attributes of
KMIP, one per field (*Certificate Subject CN* and the others, KMIP 2.1
§4.6): what other servers read, and what
`Attributes().add_text(Tag.CERTIFICATE_SUBJECT_CN, ...)` sends. Eviden KMS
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
when `KMIP_PROFILE` names Eviden KMS (`"Cosmian KMS 5.30.0"`). It is the library's adaptation to
one server, recorded with the others in [interop.md](../interop.md); nothing sends it
unless the program does.

## Declaring the server's product

`Options(vendors=[...])`, or `client.add_vendor(...)` on a client already
made, says which products the server is: a name (`"Cosmian KMS"`, or
`"cosmian"`, its first word) or a `Vendor(product, version)`. It never
changes what a request means. It is what:

- names the vendor's tags, and the values of its enumerations, in the client's
  traces and previews (a text or a number under such a tag is
  [`(hidden)`](../diagnostics.md#what-a-trace-never-shows) all the same);
- reads the vendor's names in JSON and XML responses, which are converted
  before anyone can say whose a name is;
- with `extension_names=ExtensionNames.BY_NAME`, writes its items by name
  in JSON and XML (the default, `ExtensionNames.HEXADECIMAL`, is the
  standard form);
- with a `version`, refuses before sending what that version of the product
  does not have (`InvalidRequest`). Eviden KMS's rows are all marked verified
  at 5.30.0, which says nothing of older versions, so none is refused for
  being older.

`client.add_vendor(...)` does all of this from the call on, for every
exchange: the product's names in JSON and XML are read, and written with
`ExtensionNames.BY_NAME`, as with a vendor of `Options(vendors=[...])` from the start.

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

## Defining your own vendor

A product the library does not have is described in a file, a `vendor.yaml` in
[the format of the library's own tables](../../vendors/README.md), which `load_vendor`
reads for the rest of the program (`load_vendor_text`, its text). From then on the
library takes the name of the product wherever it takes one:

```python
import kmipkit
from kmipkit import Client, Vendor
from kmipkit.constants import Tag

acme = kmipkit.load_vendor("vendor.yaml")  # "Acme KMS"
options.vendors = [Vendor(acme, (2, 1, 0))]

rack = kmipkit.vendor_tag(acme, "RackPosition")
tokenize = kmipkit.vendor_value(acme, Tag.OPERATION, "Tokenize")
with Client(options) as client:
    client.send_operation(tokenize, [kmipkit.Item.integer(rack, 7)])
```

The names in JSON and XML, the text for a person and the check of the product's
version are then those of any other product. The same file loaded again changes
nothing. One that is not in the format is refused with all that is wrong, each thing with its line
and what it must be, in the text of one error (`kmipkit vendor check` says the same
[before a program does](../cli/vendor.md#kmipkit-vendor-check-file)); one that says something else than the tables the library
has of that product is refused too:
`InvalidArgument`. The vendor attributes of the file are checked and not kept: they need
no table ([by vendor and name](#vendor-attributes-by-vendor-and-name)). From
1.5.0 on; a file of then, without `format`, is still loaded.

Each of the things that are wrong is a value too, with its line, its column, its key and what it is:
`problems` of the error. And `validate_vendor(text)` checks the text of a file without loading
it, as `kmipkit vendor check` does: there, a file without `format` is refused. Both from 1.6.0 on.

An enumeration of the product's own has the name of its tag, and its values are asked
for with that tag, as those of KMIP are with the tag of KMIP:
`vendor_value(acme, vendor_tag(acme, "RackColor"), "DarkRed")`. From 1.6.0 on.

To have the constants of the product in the library, for everybody:
[adding a vendor](../vendors.md#adding-a-vendor).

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

## Message Extensions

A *Message Extension* is what a vendor lets a client say of a request beside its
payload: its *Vendor Identification*, whether it is critical, and its fields. A
server that does not know a critical one refuses the whole message, and may go
on without one that is not critical.

```python
from kmipkit import Call, Item
from kmipkit.operations import GetRequest
from kmipkit.structures import MessageExtension

# 0x540001 stands for a tag the vendor documents.
tier = MessageExtension(
    vendor_identification="example",
    criticality_indicator=False,
    vendor_extension=[Item.text(0x540001, "gold")],
)
got = client.send(GetRequest(unique_identifier="an-id"), Call(message_extensions=[tier]))
for extension in got.message_extensions:
    print(extension.vendor_identification)
```

The extensions of the answer that are not critical come in `message_extensions`
of the response, for the program to look at. The library knows none, so an
answer with a critical one is an error, as KMIP says. In a batch,
`Batch.message_extensions` gives them to one request. `send_raw` and
`send_operation` send them and give only the payload of the answer. From 1.5.0
on.

## Limits

These are the library's, the same in every language
([vendors.md](../vendors.md#limits)): a vendor's field is kept in a response
payload and among attributes, not inside another structure of KMIP; a
request the server sends to the client ([answering the server](server-requests.md))
does not keep a vendor's fields.
