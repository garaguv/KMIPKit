# RNG Retrieve (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

Random data from the server's generator. To make a key, use *Create*:
it does not leave the server.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.rng_retrieve` |
| Request | `RngRetrieveRequest` |
| Response | `RngRetrieveResponse` |

<!-- /generated -->

## Basic example

This asks the server for 32 random bytes.

```rust
let random = client.rng_retrieve(32).send()?.data;
println!("{} bytes", random.len());
```

The bytes are erased from memory when `random` is dropped.

## Advanced example

A server may limit how many bytes it gives in one answer. This asks for 1 MB in
blocks, and goes on with what is missing if an answer is shorter.

```rust
use kmipkit::Secret;

const WANTED: usize = 1024 * 1024;
const BLOCK: usize = 4096;

let mut random = Vec::with_capacity(WANTED);
while random.len() < WANTED {
    let missing = WANTED - random.len();
    let block = client.rng_retrieve(missing.min(BLOCK) as i32).send()?.data;
    if block.is_empty() {
        return Err("the server returned no random bytes".into());
    }
    random.extend_from_slice(&block);
}
let random = Secret::new(random);    // erased when it is dropped
println!("{} bytes", random.len());
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `data_length` | `i32` | **Required.** *Data Length*: how many bytes. |

## The response

| Field | Type | What it is |
|---|---|---|
| `data` | `Secret<Vec<u8>>` | *Data*: the random bytes. |

## What can go wrong

- **The length is in bytes**, not in bits.

## Related

[RNG Seed](rng-seed.md), [Create](create.md).

<!-- /generated -->
