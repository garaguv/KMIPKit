# Hash (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

It needs no key: the request has the data and the *Hashing Algorithm*,
in the *Cryptographic Parameters*. The same digest can be computed in
the program; this is for when it has to be made by the server's
cryptographic module.

For data that is not whole in memory: [in several parts](../cryptography.md#data-in-several-parts).

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.hash` |
| Request | `HashRequest` |
| Response | `HashResponse` |

<!-- /generated -->

## Basic example

This computes the SHA-256 of some data. It uses no key.

```rust
use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::spec::HashingAlgorithm;

let sha256 = CryptographicParameters::new().hashing_algorithm(HashingAlgorithm::Sha256);
let digest = client.hash(sha256, b"a message").send()?.data.ok_or("no digest")?;
for byte in digest.iter() {
    print!("{byte:02x}");
}
println!();
```

## Advanced example

This computes the digest of a file in parts, for a file that does not fit in
one message. Use it when a rule asks that the server, and not the program,
does the cryptography.

```rust
use std::fs::File;
use std::io::Read;

use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::spec::HashingAlgorithm;

let sha256 = CryptographicParameters::new().hashing_algorithm(HashingAlgorithm::Sha256);
let mut file = File::open("backup.tar")?;
let mut chunk = vec![0; 1024 * 1024];
let mut correlation = None;
let digest = loop {
    let size = file.read(&mut chunk)?;
    let part = client.hash(sha256.clone(), &chunk[..size]);
    let mut part = match correlation.take() {
        None => part.first_part(),
        Some(value) => part.next_part(value),
    };
    if size == 0 {
        part = part.last_part();
    }
    let answer = part.send()?;
    if size == 0 {
        break answer.data.ok_or("no digest")?;
    }
    correlation = Some(answer.correlation_value.ok_or("the server takes no parts")?);
};
println!("{} bytes", digest.len());
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `cryptographic_parameters` | `CryptographicParameters` | **Required.** *Cryptographic Parameters*: the hashing algorithm. |
| `data` | `Option<Data>` | *Data* to hash. |
| `correlation_value` | `Option<Vec<u8>>` | *Correlation Value*: continues the multi-part operation that returned this value. |
| `init_indicator` | `Option<bool>` | *Init Indicator*: this is the first request of a multi-part operation. |
| `final_indicator` | `Option<bool>` | *Final Indicator*: this is the last request of a multi-part operation. |

## The response

| Field | Type | What it is |
|---|---|---|
| `data` | `Option<Secret<Vec<u8>>>` | *Data*: the digest. |
| `correlation_value` | `Option<Vec<u8>>` | *Correlation Value*: to give in the next request of a multi-part operation. |

## What can go wrong

- **The algorithm is missing**: here it is required.
- **The data crosses the network** to be hashed: for much data, hash it in the program.

## Related

[Sign](sign.md), [MAC](mac.md).

<!-- /generated -->
