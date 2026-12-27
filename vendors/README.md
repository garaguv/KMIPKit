# Vendor tables

What each vendor's product adds to KMIP: tags in the range the specification
reserves for extensions (`540000`-`54FFFF`), values it adds to KMIP's
enumerations (`8XXXXXXX`), and the names of its vendor attributes. One directory per vendor; `cargo xtask codegen`
turns each into the module `kmipkit::vendors::<directory>`. See
[`docs/vendors.md`](../docs/vendors.md) for how they are used and how to add
a vendor.

Each directory has one file, `vendor.yaml`, read with the YAML reader of the
[server profiles](../docs/profiles/format.md) (every value is a text, and there are
no anchors, aliases or tags of YAML):

```yaml
product: Acme KMS
source: https://example.com/acme
since: "2.1.0"                    # of every row that says no other
since_is: verified
tags:
  source: Administration guide, 2026-03, page 12    # of the rows of this table
  rows:
    - value: "54A001"
      name: Rack Position
      wire_name: RackPosition
      type: Integer
enumerations:
  Recommended Curve:              # the name of KMIP's table
    source: Administration guide, 2026-03, page 14
    rows:
      - value: "8000A001"
        name: Acme Curve
        wire_name: AcmeCurve
        until: "3.0.0"
        note: received from a 2.1.0 server
attributes:
  vendor_identification: acme
  source: Administration guide, 2026-03, page 20
  rows:
    - attribute_name: rack-room
      name: Rack Room
      type: Text String
      client: sets
```

| Key | Where | What it is |
|---|---|---|
| `product` | The file | The name of the product, as people say it. Required. |
| `source` | The file | Where the product and its tables come from. Required. |
| `value` | A row | The number: six hexadecimal digits of a tag, eight of a value. Required. |
| `name` | A row | For people; the name of the constant is made from it. When the vendor only gives an identifier, the name here is ours. Required. |
| `wire_name` | A row | How **the product** writes the item in JSON and XML, exactly. Left out when that name is one KMIP gives to something else: the item is then always written in hexadecimal. |
| `type` | A tag or a vendor attribute | An item type: `Structure`, `Text String`... Required. |
| `vendor_identification` | `attributes` | The *Vendor Identification* of the vendor attributes: the default of the product, if it can be changed. Required. |
| `attribute_name` | A vendor attribute | Its *Attribute Name*, exactly. Required. |
| `client` | A vendor attribute | `sets`: a client may send it. `reads`: only the server writes it. Required. |
| `since` | The file, a table or a row | A version of the product (`5.30.0`). Every row has one. |
| `since_is` | The file, a table or a row | What `since` means. `introduced`: the item first appeared in that version. `verified`: the item was seen in that version, the oldest one checked, and nothing is claimed about earlier ones. |
| `until` | A row | The last version that has the item; left out while it is still there. |
| `source` | A table or a row | Where the row comes from: a document and its date, a file of the product's sources at a tag. Every row has one; that of the file is not it. |
| `note` | A row | What to say after its source: whether it was exchanged with a real server, a limit. |

What is said for the file or for a table holds for its rows, and what a row says is
instead of it. A key that is not here is an error.

Only publish here what may be published: a table copied from documentation
under a non-disclosure agreement needs the vendor's written permission. An
application can describe such a vendor in its own code instead
([Defining your own vendor](../docs/vendors.md#defining-your-own-vendor)).
