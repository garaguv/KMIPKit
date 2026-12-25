# Locate (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

The server answers with the identifiers of the objects that have every
attribute given, the newest first. With no attributes, it answers with
every object this client may see.

Two values of the same date attribute are a range. A *Cryptographic
Usage Mask* matches the objects that have at least those uses.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.locate` |
| Request | `LocateRequest` |
| Response | `LocateResponse` |

<!-- /generated -->

## Basic example

This finds the objects that have a name.

```rust
let found = client.locate().name("backups").send()?;
for id in &found.unique_identifiers {
    println!("{id}");
}
```

Finding nothing is not an error: the list is empty.

## Advanced example

This lists the AES keys that are *Active* and were made in the last 90 days, in
pages of 100. Use it when the answer may be long: servers limit how many
identifiers they return at once.

```rust
use std::time::{SystemTime, UNIX_EPOCH};

use kmipkit::client::WithAttributes;
use kmipkit::spec::{CryptographicAlgorithm, ObjectType, State};

const PAGE: i32 = 100;
let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64;
let mut keys = Vec::new();
loop {
    let page = client
        .locate()
        .object_type(ObjectType::SymmetricKey)
        .cryptographic_algorithm(CryptographicAlgorithm::Aes)
        .state(State::Active)
        .initial_date(now - 90 * 24 * 60 * 60)    // two dates are a range
        .initial_date(now)
        .maximum_items(PAGE)
        .offset_items(keys.len() as i32)
        .send()?
        .unique_identifiers;
    if page.iter().all(|id| keys.contains(id)) {
        break;    // nothing new: that was the last page
    }
    keys.extend(page);
}
println!("{} keys", keys.len());
```

The newest objects come first. The range ends at a fixed moment, so keys made
while the loop runs do not move the pages.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `maximum_items` | `Option<i32>` | *Maximum Items*: return at most this many identifiers. |
| `offset_items` | `Option<i32>` | *Offset Items*: skip this many matches first. |
| `storage_status_mask` | `Option<StorageStatusMask>` | *Storage Status Mask*: search online objects, archived ones, destroyed ones or any combination (online only, if absent). |
| `object_group_member` | `Option<Enumerated<ObjectGroupMember>>` | *Object Group Member*: which members of an object group to return. KMIP 2.x. |
| `object_class_mask` | `Option<ObjectClassMask>` | *Object Class Mask*: which classes of object to search (user objects only, if absent). KMIP 3.0. |
| `attributes` | `Vec<Attribute>` | *Attributes* an object must have to match; all objects match if empty. |

## The response

| Field | Type | What it is |
|---|---|---|
| `located_items` | `Option<i32>` | *Located Items*: how many objects match in total, which may be more than those returned. |
| `unique_identifiers` | `Vec<Identifier>` | *Unique Identifier* of each object found. |

## What can go wrong

- **Nothing found is not an error**: the answer is an empty list.
- **Not all of them**: the server may limit how many it returns. Ask for pages, with *Maximum Items* and *Offset Items*.
- **Destroyed and archived objects do not appear** unless the *Storage Status Mask* asks for them.
- **An attribute the server ignores** finds more objects than it should: check what is found before destroying it.

## Related

[Get Attributes](get-attributes.md), [Get](get.md), [Destroy](destroy.md).

<!-- /generated -->
