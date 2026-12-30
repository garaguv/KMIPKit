# Re-key (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

The server makes a new key with the attributes of the old one, its
*Name* included, and links each to the other. What looks the key up by
name finds the new one from then on.

The old key is not destroyed: it is what decrypts the data it encrypted.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.re_key` |
| Request | `ReKeyRequest` |
| Response | `ReKeyResponse` |

<!-- /generated -->

## Basic example

This makes a new key to replace an old one, with the same attributes.

```rust
let renewed = client.re_key(&key).send()?;
println!("old key: {key}");
println!("new key: {}", renewed.unique_identifier);
```

Encrypt with the new key from now on, and keep the old one to decrypt what it
encrypted.

## Advanced example

With an *Offset*, the new key becomes active some time after it is made, so
that every program can get it before the change. Another program then finds the
new key by its name, or by the link that the old key has to it.

```rust
use kmipkit::protocol::attributes::{Attribute, Link};
use kmipkit::spec::LinkType;

const ONE_WEEK: u32 = 7 * 24 * 60 * 60;
client.re_key(&key).with(|request| request.offset = Some(ONE_WEEK)).send()?;

// The name is now that of the new key.
let by_name = client.locate().name("backups").send()?.unique_identifiers;

// A Link in KMIP 2.x, a Replacement Object Link in 3.0: Link says which.
let replaced = LinkType::ReplacementObjectLink;
let tag = Link::tag(replaced, client.version()).ok_or("no such link")?;
let attributes = client.get_attributes(&key).attribute(tag).send()?.attributes;
let replacement = attributes
    .iter()
    .filter_map(Attribute::as_link)
    .find(|link| link.link_type == replaced);
match replacement {
    Some(link) => println!("{key} was replaced by {}", link.linked_object),
    None => println!("{key} was not replaced"),
}
println!("by name: {by_name:?}");
```

The *Offset* counts from the *Initial Date* of the new key.

Some servers leave the old key Deactivated after the Re-key, also with an
*Offset* (Eviden KMS 5.30.0, formerly Cosmian KMS, does): with them no key is Active until the
*Offset* passes.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Option<Identifier>` | *Unique Identifier* of the key to replace. `None`, only in KMIP 2.x, means the ID Placeholder. |
| `offset` | `Option<u32>` | *Offset*: seconds between the *Initial Date* and the *Activation Date* of the new key. |
| `attributes` | `Option<Vec<Attribute>>` | *Attributes* for the new key that differ from the old one. |
| `protection_storage_masks` | `Option<Vec<ProtectionStorageMask>>` | *Protection Storage Masks*: the acceptable ways of protecting the new object in storage, any of which the server may use. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Identifier` | *Unique Identifier* of the new key. |

## What can go wrong

- **Old data is still under the old key**: keep it until that data is encrypted again. *Re-key* does not do it.
- **The new key may not be Active**: its dates are those of the old key moved by the *Offset*. Look at its *State* before using it.
- **Only once for each key**: the next time, the one to replace is the new key.

## Related

[Re-key Key Pair](re-key-key-pair.md), [Activate](activate.md), [Revoke](revoke.md), [Locate](locate.md).

<!-- /generated -->
