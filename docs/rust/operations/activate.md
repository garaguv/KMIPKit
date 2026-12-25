# Activate (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

Moves an object from the state Pre-Active to Active, with its
*Activation Date* now. Only an Active key encrypts, signs or derives.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.activate` |
| Request | `ActivateRequest` |
| Response | `ActivateResponse` |

<!-- /generated -->

## Basic example

A key with no *Activation Date* is *Pre-Active* after it is made, and cannot
protect data. This activates it now.

```rust
client.activate(&key).send()?;
```

An error is the only other result: it means that the key was not activated, for
example because it already was.

## Advanced example

This creates and activates a key in one message. The key is ready when the
answer arrives, and a program that stops between two messages cannot leave a
key that nobody activated.

```rust
use kmipkit::protocol::Identifier;
use kmipkit::spec::CryptographicUsageMask;

let create = client
    .create_aes_key(256)
    .name("backups")
    .usage(CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT)
    .into_request();
// The placeholder is the object of the request before it in the batch.
let activate = client.activate(Identifier::placeholder()).into_request();

let mut batch = client.batch();
let created = batch.add(&create)?;
let activated = batch.add(&activate)?;
let results = batch.send()?;

let key = results.get(&created)?.unique_identifier;
results.get(&activated)?;
println!("{key} is ready to use");
```

Each request of the batch has its own result: read both.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Option<Identifier>` | *Unique Identifier* of the object to activate. `None`, only in KMIP 2.x, means the ID Placeholder. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Identifier` | *Unique Identifier* of the object. |

## What can go wrong

- **It is not Pre-Active**: an object is activated once, and KMIP allows it only in that state.
- **A pair is two objects**: the private and the public key are activated each on its own.

## Related

[Create](create.md), [Encrypt](encrypt.md), [Revoke](revoke.md), [Destroy](destroy.md).

<!-- /generated -->
