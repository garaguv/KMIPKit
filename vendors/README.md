# Vendor tables

What each vendor's product adds to KMIP: tags in the range the specification
reserves for extensions (`540000`-`54FFFF`) and values it adds to KMIP's
enumerations (`8XXXXXXX`). One directory per vendor; `cargo xtask codegen`
turns each into the module `kmipkit::vendors::<directory>`. See
[`docs/vendors.md`](../docs/vendors.md) for how they are used and how to add
a vendor.

| File | Columns |
|---|---|
| `vendor.csv` | `product` (its name, as people say it), `source` (where the tables come from). One row. |
| `tags.csv` | `value` (six hexadecimal digits), `name`, `wire_name`, `type` (an item type: `Structure`, `Text String`...), `since`, `until`, `since_is`, `source`. |
| `enumerations.csv` | `enumeration` (the name of KMIP's table: `Recommended Curve`), `value` (eight hexadecimal digits), `name`, `wire_name`, `since`, `until`, `since_is`, `source`. |

- `name` is for people; the Rust identifier is made from it. When the vendor
  only gives an identifier, the name here is ours.
- `wire_name` is how **the product** writes the item in JSON and XML, exactly.
  Leave it empty when that name is one KMIP gives to something else: the item
  is then always written in hexadecimal.
- `since` is a version of the product (`5.30.0`) and is **required**.
  `since_is` says what it means:
  - `introduced`: the item first appeared in that version;
  - `verified`: the item was seen in that version, the oldest one checked.
    Nothing is claimed about earlier versions.
- `until` is the last version that has the item; empty while it is still
  there.
- `source` says where the row comes from (a document and its date, a file of
  the product's sources at a tag) and whether it was exchanged with a real
  server.

Only publish here what may be published: a table copied from documentation
under a non-disclosure agreement needs the vendor's written permission. An
application can describe such a vendor in its own code instead
([Defining your own vendor](../docs/vendors.md#defining-your-own-vendor)).
