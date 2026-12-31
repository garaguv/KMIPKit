# Decrypt (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

It takes the ciphertext and what *Encrypt* gave with it: the same
*Cryptographic Parameters*, the IV and, with an authenticated mode, the
tag and the additional data.

> [!WARNING]
> **Plaintext that comes before the end is not verified.** With the data in
> several requests, a server may give plaintext before it looks at the tag.
> Keep it apart: do not show it, run it or act on it until the last answer
> ends well, and delete all of it if that one is refused. Without a tag (CBC,
> CTR) nothing ever says that the plaintext is right: have the data
> authenticated in another way.

For data that is not whole in memory: [in several parts](../cryptography.md#data-in-several-parts).

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.decrypt` |
| Request | `DecryptRequest` |
| Response | `DecryptResponse` |

<!-- /generated -->

## Basic example

This decrypts what the basic example of [Encrypt](encrypt.md) produced.

```rust
use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::spec::{BlockCipherMode, CryptographicAlgorithm};

let gcm = CryptographicParameters::new()
    .cryptographic_algorithm(CryptographicAlgorithm::Aes)
    .block_cipher_mode(BlockCipherMode::Gcm)
    .iv_length(96)
    .tag_length(16);
let decrypted = client
    .decrypt(&key, ciphertext)
    .parameters(gcm)
    .iv(iv)
    .tag(tag)
    .send()?;
let plaintext = decrypted.data.ok_or("no data")?;
println!("{} bytes", plaintext.len());
```

`plaintext` is erased from memory when it is dropped.

## Advanced example

The additional data is not encrypted, but the tag protects it: here, the
customer that the data belongs to. If the data, the tag or the customer is not
the one used to encrypt, the server returns an error and no data.

```rust
use kmipkit::ErrorKind;
use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::spec::{BlockCipherMode, CryptographicAlgorithm};

let gcm = CryptographicParameters::new()
    .cryptographic_algorithm(CryptographicAlgorithm::Aes)
    .block_cipher_mode(BlockCipherMode::Gcm)
    .iv_length(96)
    .tag_length(16);
let answer = client
    .decrypt(&key, ciphertext)
    .parameters(gcm)
    .iv(iv)
    .tag(tag)
    .additional_data(b"customer 42")    // the same as in Encrypt
    .send();
match answer {
    Ok(decrypted) => {
        let plaintext = decrypted.data.ok_or("no data")?;
        println!("{} bytes", plaintext.len());
    }
    // The server answered: a wrong tag is one reason, the message says which.
    Err(error) if error.kind() == ErrorKind::Server => {
        println!("do not trust this data: {error}");
    }
    Err(error) => return Err(error.into()),    // no answer: try again later
}
```

A wrong tag is often *Cryptographic Failure*, but servers differ in the *Result
Reason*. Treat every refusal as data that you cannot use.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Option<Identifier>` | *Unique Identifier* of the key. `None`, only in KMIP 2.x, means the ID Placeholder. |
| `cryptographic_parameters` | `Option<CryptographicParameters>` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. |
| `data` | `Option<Data>` | *Data* to decrypt. |
| `iv_counter_nonce` | `Option<Vec<u8>>` | *IV/Counter/Nonce* used to encrypt. |
| `correlation_value` | `Option<Vec<u8>>` | *Correlation Value*: continues the multi-part operation that returned this value. |
| `init_indicator` | `Option<bool>` | *Init Indicator*: this is the first request of a multi-part operation. |
| `final_indicator` | `Option<bool>` | *Final Indicator*: this is the last request of a multi-part operation. |
| `authenticated_encryption_additional_data` | `Option<Vec<u8>>` | *Authenticated Encryption Additional Data* given when encrypting (AEAD modes). |
| `authenticated_encryption_tag` | `Option<Vec<u8>>` | *Authenticated Encryption Tag* returned when encrypting (AEAD modes). |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Option<Identifier>` | *Unique Identifier* of the key used. Absent if the request asked for an ephemeral result. |
| `data` | `Option<Secret<Vec<u8>>>` | *Data*: the plaintext. |
| `correlation_value` | `Option<Vec<u8>>` | *Correlation Value*: to give in the next request of a multi-part operation. |

## What can go wrong

- **The parameters are not those it was encrypted with**: with an authenticated mode the server refuses; with another, the result may be nonsense without an error.
- **The *Cryptographic Usage Mask* does not have *Decrypt***.
- **The key was replaced by *Re-key***: the data is still under the old one.

## Related

[Encrypt](encrypt.md), [Get](get.md), [Re-key](re-key.md).

<!-- /generated -->
