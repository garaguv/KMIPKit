# MAC Verify (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

As *Signature Verify*, the answer has a *Validity Indicator* that says
whether the code is valid, and the operation succeeds in both cases.

For data that is not whole in memory: [in several parts](../cryptography.md#data-in-several-parts).

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.mac_verify` |
| Request | `MacVerifyRequest` |
| Response | `MacVerifyResponse` |

<!-- /generated -->

## Basic example

This checks the code of a message. A code that does not match is not an error:
read the *Validity Indicator*.

```rust
use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::spec::{CryptographicAlgorithm, ValidityIndicator};

let mac = std::fs::read("order.mac")?;    // what MAC returned
let hmac = CryptographicParameters::new()
    .cryptographic_algorithm(CryptographicAlgorithm::HmacSha256);
let answer = client
    .mac_verify(&key, b"order 1042, 3 boxes", mac)
    .parameters(hmac)
    .send()?;
let valid = answer.validity_indicator == Some(ValidityIndicator::Valid.into());
println!("valid: {valid}");
```

## Advanced example

A service receives tokens made of some data and a code of 32 bytes. This
function accepts a token only when the server says that it is valid. Anything
else, also an error, refuses it.

```rust
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::spec::{CryptographicAlgorithm, ValidityIndicator};

/// The data of the token, if its code is right.
fn open_token<'a>(client: &mut Client, key: &Identifier, token: &'a [u8]) -> Option<&'a [u8]> {
    const MAC_LENGTH: usize = 32;
    let (data, mac) = token.split_at_checked(token.len().checked_sub(MAC_LENGTH)?)?;
    let hmac = CryptographicParameters::new()
        .cryptographic_algorithm(CryptographicAlgorithm::HmacSha256);
    match client.mac_verify(key, data, mac).parameters(hmac).send() {
        Ok(answer) if answer.validity_indicator == Some(ValidityIndicator::Valid.into()) => {
            Some(data)
        }
        Ok(_) => None,
        Err(error) => {
            eprintln!("token not verified: {error}");
            None
        }
    }
}

let token = std::fs::read("token.bin")?;
match open_token(&mut client, &key, &token) {
    Some(data) => println!("accepted, {} bytes", data.len()),
    None => println!("refused"),
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Option<Identifier>` | *Unique Identifier* of the key. `None`, only in KMIP 2.x, means the ID Placeholder. |
| `cryptographic_parameters` | `Option<CryptographicParameters>` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. |
| `data` | `Option<Data>` | *Data* that was authenticated. |
| `mac_data` | `Option<Vec<u8>>` | *MAC Data*: the code to verify. |
| `correlation_value` | `Option<Vec<u8>>` | *Correlation Value*: continues the multi-part operation that returned this value. |
| `init_indicator` | `Option<bool>` | *Init Indicator*: this is the first request of a multi-part operation. |
| `final_indicator` | `Option<bool>` | *Final Indicator*: this is the last request of a multi-part operation. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Option<Identifier>` | *Unique Identifier* of the key used. Absent if the request asked for an ephemeral result. |
| `validity_indicator` | `Option<Enumerated<ValidityIndicator>>` | *Validity Indicator*: valid, invalid or unknown. |
| `correlation_value` | `Option<Vec<u8>>` | *Correlation Value*: to give in the next request of a multi-part operation. |

## What can go wrong

- **Looking only at whether the call failed**: an invalid code is a successful answer that says *Invalid*.
- **The key's *Cryptographic Usage Mask* does not have *MAC Verify***.

## Related

[MAC](mac.md), [Signature Verify](signature-verify.md).

<!-- /generated -->
