# Get Usage Allocation (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

A key with *Usage Limits* may protect only so many bytes or operations.
A program that uses its own copy of the key asks here for a part of what
is left, and the server takes it off the total.

It is not needed when the server does the work: *Encrypt* and *Sign*
take from the limit themselves.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.get_usage_allocation` |
| Request | `GetUsageAllocationRequest` |
| Response | `GetUsageAllocationResponse` |

<!-- /generated -->

## Basic example

This reserves 1000 units of the *Usage Limits* of a key, for work that the
program does with its own copy of the key.

```rust
client.get_usage_allocation(&key, 1000).send()?;
println!("1000 units reserved");
```

## Advanced example

This makes a key that can protect 10 MB, and reserves them in blocks of 1 MB
while it has data to encrypt. When the key has no units left the server
refuses, and the program changes to a new key.

```rust
use kmipkit::Error;
use kmipkit::client::WithAttributes;
use kmipkit::protocol::Enumerated;
use kmipkit::protocol::attributes::UsageLimits;
use kmipkit::protocol::operations::KeyPurpose;
use kmipkit::spec::{CryptographicUsageMask, ResultReason, UsageLimitsUnit};

const BLOCK: i64 = 1_000_000;
let key = client
    .create_aes_key(256, KeyPurpose::Encrypt)?
    .usage_limits(UsageLimits {
        total: 10 * BLOCK,
        count: None,    // the server keeps it
        unit: UsageLimitsUnit::Byte.into(),
    })
    .send()?
    .unique_identifier;
client.activate(&key).send()?;

loop {
    match client.get_usage_allocation(&key, BLOCK).send() {
        Ok(_) => { /* encrypt up to BLOCK bytes with the program's copy */ }
        Err(Error::Server {
            reason: Some(Enumerated::Known(
                ResultReason::UsageLimitExceeded | ResultReason::PermissionDenied,
            )),
            ..
        }) => break,
        Err(error) => return Err(error.into()),
    }
}
let renewed = client.re_key(&key).send()?.unique_identifier;
println!("the key is spent; go on with {renewed}");
```

What is reserved cannot be given back. When the server does the encryption, it
counts the units itself and no reservation is needed.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Option<Identifier>` | *Unique Identifier* of the object whose usage is reserved. `None`, only in KMIP 2.x, means the ID Placeholder. |
| `usage_limits_count` | `i64` | **Required.** *Usage Limits Count*: the amount to reserve, in the units of the object's *Usage Limits*. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Identifier` | *Unique Identifier* of the object. |

## What can go wrong

- **The key has no *Usage Limits***: there is nothing to reserve.
- **Not enough is left**: the server refuses, and gives nothing.
- **What is not used is lost**: the server counts all of it as used.

## Related

[Check](check.md), [Encrypt](encrypt.md), [Obtain Lease](obtain-lease.md).

<!-- /generated -->
