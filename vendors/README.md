# Vendor tables

What each vendor's product adds to KMIP: tags in the range the specification
reserves for extensions, values it adds to KMIP's enumerations, bits it adds to
its masks, and the names of its vendor attributes. One directory per vendor;
`cargo xtask generate` turns each into the constants of the eight languages. See
[`docs/vendors.md`](../docs/vendors.md) for how they are used and how to add
a vendor.

Each directory has one file, `vendor.yaml`. [`example.yaml`](example.yaml) is a
whole one, of a product that does not exist, to copy. It is read with the YAML
reader of the [server profiles](../docs/profiles/format.md): every value is a
text, and there are no anchors, aliases or tags of YAML. A program can read one
too, for a product that is not here
([Defining your own vendor](../docs/vendors.md#defining-your-own-vendor)).

| Table | What it has |
|---|---|
| `tags` | The tags of the product, `540000` to `54FFFF`. |
| `enumerations` | What it adds to the enumerations of KMIP, `80000000` to `8FFFFFFF`: one table for each, under the name of the enumeration in KMIP (`Operation`, `Object Type`). |
| `masks` | The bits it adds to the masks of KMIP, one table for each. Only a bit that no version of KMIP uses. |
| `attributes` | Its *Vendor Attributes*. |

| Key | Where | What it is |
|---|---|---|
| `product` | The file | The name of the product, as people say it. Required. |
| `source` | The file | Where the product and its tables come from. Required. |
| `value` | A row | The number: six hexadecimal digits of a tag, eight of a value or a bit. Required. |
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
application can load the table of such a vendor from a file of its own instead
([Defining your own vendor](../docs/vendors.md#defining-your-own-vendor)).
