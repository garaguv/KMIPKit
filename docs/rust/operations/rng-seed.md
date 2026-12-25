# RNG Seed (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

The answer says how many bytes were used. A server may ignore the seed
and answer zero, which is not an error.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.rng_seed` |
| Request | `RngSeedRequest` |
| Response | `RngSeedResponse` |

<!-- /generated -->

## Basic example

This gives random bytes to the generator of the server. The answer says how
many the server used, which may be none.

```rust
let mut seed = [0; 32];
openssl::rand::rand_bytes(&mut seed)?;
let answer = client.rng_seed(seed).send()?;
println!("{} of {} bytes used", answer.data_length, seed.len());
```

The seed comes here from the `openssl` crate.

## Advanced example

This adds the bytes of a hardware generator before asking for random bytes. A
server that uses none of them, or that does not accept seeds, still has a
generator of its own, so the program goes on.

```rust
use std::fs::File;
use std::io::Read;

use kmipkit::ErrorKind;

let mut seed = vec![0; 64];
File::open("/dev/hwrng")?.read_exact(&mut seed)?;

match client.rng_seed(seed).send() {
    Ok(answer) if answer.data_length == 0 => println!("the server did not use the seed"),
    Ok(answer) => println!("the server used {} bytes", answer.data_length),
    Err(error) if error.kind() == ErrorKind::Server => println!("seed refused: {error}"),
    Err(error) => return Err(error.into()),
}

let random = client.rng_retrieve(32).send()?.data;
println!("{} random bytes", random.len());
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `data` | `Secret<Vec<u8>>` | **Required.** *Data*: the seed material. |

## The response

| Field | Type | What it is |
|---|---|---|
| `data_length` | `i32` | *Data Length*: how many bytes of it the server used. |

## What can go wrong

- **Zero bytes used**: the server does not take seeds from clients.

## Related

[RNG Retrieve](rng-retrieve.md).

<!-- /generated -->
