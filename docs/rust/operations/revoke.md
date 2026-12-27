# Revoke (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

In KMIP 2.0 and 2.1, the *Revocation Reason* decides what happens:
*Key Compromise* or *CA Compromise* makes the object Compromised; any
other reason makes it Deactivated. In KMIP 3.0 it always makes it
Compromised, and *Deactivate* is the operation for a key that is
no longer needed.

A key that is Deactivated or Compromised protects nothing new. Whether
it still decrypts or verifies what it protected is the server's policy.

> [!WARNING]
> **There is no way back**: a revoked object is not activated again, and what it
> encrypted may stop being readable. Check the server's policy, and encrypt
> again with the new key before revoking the old one.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.revoke` |
| Request | `RevokeRequest` |
| Response | `RevokeResponse` |

<!-- /generated -->

## Basic example

This takes out of use a key that is no longer needed, with a reason and a
message for whoever reads the attributes of the key later.

```rust
use kmipkit::protocol::attributes::RevocationReason;
use kmipkit::spec::RevocationReasonCode;

let reason = RevocationReason::new(RevocationReasonCode::CessationOfOperation)
    .message("the old backup system was turned off");
client.revoke(&key, reason).send()?;
```

This leaves the key *Deactivated*. In KMIP 3.0 *Revoke* is only for
compromised objects: use [Deactivate](deactivate.md) there.

## Advanced example

When someone may have copied a key, revoke it with the reason *Key Compromise*
and the date when it may have happened. The key becomes *Compromised*, and what
it protected since that date is in doubt.

```rust
use std::time::{SystemTime, UNIX_EPOCH};

use kmipkit::protocol::attributes::{Attribute, RevocationReason};
use kmipkit::spec::{RevocationReasonCode, Tag};

let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64;
let stolen_at = now - 3 * 24 * 60 * 60;    // three days ago
let reason = RevocationReason::new(RevocationReasonCode::KeyCompromise)
    .message("the backup server was accessed by a stranger");
client.revoke(&key, reason).compromised_at(stolen_at).send()?;

let attributes = client.get_attributes(&key).attribute(Tag::State).send()?.attributes;
if let Some(Attribute::State(state)) = attributes.first() {
    println!("{key} is {state}");
}
```

The server still has the key, to read the data that it encrypted. Encrypt that
data again with a new key, and then destroy this one.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Option<Identifier>` | *Unique Identifier* of the object to revoke. `None`, only in KMIP 2.x, means the ID Placeholder. |
| `revocation_reason` | `Option<RevocationReason>` | *Revocation Reason*. Required in KMIP 2.x. |
| `compromise_occurrence_date` | `Option<i64>` | *Compromise Occurrence Date*: when the key was compromised, if that is the reason and it is known; in seconds since the Unix epoch. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Identifier` | *Unique Identifier* of the object. |

## What can go wrong

- **The reason is required in 2.x** and optional in 3.0.

## Related

[Deactivate](deactivate.md), [Destroy](destroy.md), [Re-key](re-key.md), [Activate](activate.md).

<!-- /generated -->
