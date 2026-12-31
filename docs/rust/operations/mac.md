# MAC (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

It proves that who made the code had the key, and that the data has not
changed. The algorithm (HMAC-SHA256...) is in the *Cryptographic
Parameters* or is that of the key.

For data that is not whole in memory: [in several parts](../cryptography.md#data-in-several-parts).

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.mac` |
| Request | `MacRequest` |
| Response | `MacResponse` |

<!-- /generated -->

## Basic example

This makes a code that shows whether a message was changed, with HMAC-SHA256.
Only someone with the key can make it.

```rust
use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::spec::CryptographicAlgorithm;

let hmac = CryptographicParameters::new()
    .cryptographic_algorithm(CryptographicAlgorithm::HmacSha256);
let answer = client.mac(&key, b"order 1042, 3 boxes").parameters(hmac).send()?;
let mac = answer.mac_data.ok_or("no MAC")?;
println!("{} bytes", mac.len());
```

## Advanced example

For data that arrives little by little, each part goes in a request of its own.
Only the last answer has the code.

```rust
use std::io::Read;

use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::spec::CryptographicAlgorithm;

let hmac = CryptographicParameters::new()
    .cryptographic_algorithm(CryptographicAlgorithm::HmacSha256);
let mut input = std::io::stdin().lock();
let mut chunk = vec![0; 1024 * 1024];
let mut correlation = None;
let mac = loop {
    let size = input.read(&mut chunk)?;
    let part = client.mac(&key, &chunk[..size]);
    let mut part = match correlation.take() {
        None => part.parameters(hmac.clone()).first_part(),
        Some(value) => part.next_part(value),
    };
    if size == 0 {
        part = part.last_part();
    }
    let answer = part.send()?;
    if size == 0 {
        break answer.mac_data.ok_or("no MAC")?;
    }
    correlation = Some(answer.correlation_value.ok_or("the server takes no parts")?);
};
println!("{} bytes", mac.len());
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Option<Identifier>` | *Unique Identifier* of the key. `None`, only in KMIP 2.x, means the ID Placeholder. |
| `cryptographic_parameters` | `Option<CryptographicParameters>` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. |
| `data` | `Option<Data>` | *Data* to authenticate. |
| `correlation_value` | `Option<Vec<u8>>` | *Correlation Value*: continues the multi-part operation that returned this value. |
| `init_indicator` | `Option<bool>` | *Init Indicator*: this is the first request of a multi-part operation. |
| `final_indicator` | `Option<bool>` | *Final Indicator*: this is the last request of a multi-part operation. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Option<Identifier>` | *Unique Identifier* of the key used. Absent if the request asked for an ephemeral result. |
| `mac_data` | `Option<Vec<u8>>` | *MAC Data*: the code. |
| `correlation_value` | `Option<Vec<u8>>` | *Correlation Value*: to give in the next request of a multi-part operation. |

## What can go wrong

- **The key is not Active**, or its *Cryptographic Usage Mask* does not have *MAC Generate*.
- **No algorithm**: neither the request nor the key says which one.

## Related

[MAC Verify](mac-verify.md), [Hash](hash.md), [Sign](sign.md).

<!-- /generated -->
