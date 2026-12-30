# Archive (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

The client says that, for its part, the object need not be at hand. When
it is moved, and where, is the server's decision. An archived object
is brought back with *Recover* before it is used.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.archive` |
| Request | `ArchiveRequest` |
| Response | `ArchiveResponse` |

<!-- /generated -->

## Basic example

This moves a key to the archive of the server. It cannot be used until it is
recovered.

```rust
client.archive(&key).send()?;
```

## Advanced example

*Locate* does not find archived objects unless the request asks for them. This
archives a key and then lists the symmetric keys of the archive.

```rust
use kmipkit::client::WithAttributes;
use kmipkit::spec::{ObjectType, StorageStatusMask};

client.archive(&key).send()?;

let archived = client
    .locate()
    .object_type(ObjectType::SymmetricKey)
    .with(|request| {
        request.storage_status_mask = Some(StorageStatusMask::ARCHIVAL_STORAGE);
    })
    .send()?
    .unique_identifiers;
println!("{} keys in the archive", archived.len());
if !archived.contains(&key) {
    println!("{key} is not there yet");
}
```

To look in both places, join the two bits: `StorageStatusMask::ON_LINE_STORAGE
| StorageStatusMask::ARCHIVAL_STORAGE`.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Option<Identifier>` | *Unique Identifier* of the object to archive. `None`, only in KMIP 2.x, means the ID Placeholder. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Identifier` | *Unique Identifier* of the object. |

## What can go wrong

- **Nothing seems to change**: the server may archive it later, or never.
- **Later operations fail**: an archived object is not found by *Locate*, unless asked for, nor returned by *Get*.
- **Not every server has it**: Eviden KMS (formerly Cosmian KMS) 5.30.0 does not. *Query* lists the operations of a server.

## Related

[Recover](recover.md), [Locate](locate.md), [Destroy](destroy.md).

<!-- /generated -->
