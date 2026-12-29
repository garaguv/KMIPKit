# Encrypt (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

The program sends the data and gets the ciphertext. How it is encrypted
(the mode, the padding, whether the server makes the IV) is in the
*Cryptographic Parameters* of the request or, if it has none, in those
of the key.

What has to be kept with the ciphertext is what *Decrypt* will need: the
IV and, with GCM or another authenticated mode, the tag.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.encrypt` |
| Request | `EncryptRequest` |
| Response | `EncryptResponse` |

<!-- /generated -->

## Basic example

This encrypts with AES in GCM mode. The server chooses the IV.

```rust
use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::spec::{BlockCipherMode, CryptographicAlgorithm};

let gcm = CryptographicParameters::new()
    .cryptographic_algorithm(CryptographicAlgorithm::Aes)
    .block_cipher_mode(BlockCipherMode::Gcm)
    .random_iv(true)
    .iv_length(96)
    .tag_length(16);
let encrypted = client.encrypt(&key, b"the invoice of March").parameters(gcm).send()?;

// All three are needed to decrypt. None of them is secret.
let ciphertext = encrypted.data.ok_or("no data")?;
let iv = encrypted.iv_counter_nonce.ok_or("no IV")?;
let tag = encrypted.authenticated_encryption_tag.ok_or("no tag")?;
```

## Advanced example

A large file is sent in parts. The first request starts the operation, each
answer has a *Correlation Value* for the next request, and the last request
ends it.

```rust
use std::fs::File;
use std::io::{Read, Write};

use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::spec::{BlockCipherMode, CryptographicAlgorithm};

let gcm = CryptographicParameters::new()
    .cryptographic_algorithm(CryptographicAlgorithm::Aes)
    .block_cipher_mode(BlockCipherMode::Gcm)
    .random_iv(true)
    .iv_length(96)
    .tag_length(16);
let mut input = File::open("backup.tar")?;
let mut output = File::create("backup.tar.encrypted")?;
let mut chunk = vec![0; 1024 * 1024];
let (mut correlation, mut iv, mut tag) = (None, None, None);
loop {
    let size = input.read(&mut chunk)?;
    let part = client.encrypt(&key, &chunk[..size]);
    let mut part = match correlation.take() {
        None => part.parameters(gcm.clone()).first_part(),
        Some(value) => part.next_part(value),
    };
    if size == 0 {
        part = part.last_part();
    }
    let answer = part.send()?;
    if let Some(encrypted) = &answer.data {
        output.write_all(encrypted)?;
    }
    iv = answer.iv_counter_nonce.or(iv);
    tag = answer.authenticated_encryption_tag.or(tag);
    if size == 0 {
        break;
    }
    correlation = Some(answer.correlation_value.ok_or("the server takes no parts")?);
}
let (iv, tag) = iv.zip(tag).ok_or("the server did not return the IV and the tag")?;
println!("store the IV and the tag too: {iv:?} {tag:?}");
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Option<Identifier>` | *Unique Identifier* of the key. `None`, only in KMIP 2.x, means the ID Placeholder. |
| `cryptographic_parameters` | `Option<CryptographicParameters>` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. |
| `data` | `Option<Data>` | *Data* to encrypt. |
| `iv_counter_nonce` | `Option<Vec<u8>>` | *IV/Counter/Nonce*, if the mode needs one and the server is not asked to generate it. |
| `correlation_value` | `Option<Vec<u8>>` | *Correlation Value*: continues the multi-part operation that returned this value. |
| `init_indicator` | `Option<bool>` | *Init Indicator*: this is the first request of a multi-part operation. |
| `final_indicator` | `Option<bool>` | *Final Indicator*: this is the last request of a multi-part operation. |
| `authenticated_encryption_additional_data` | `Option<Vec<u8>>` | *Authenticated Encryption Additional Data*: authenticated but not encrypted (AEAD modes). |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Option<Identifier>` | *Unique Identifier* of the key used. Absent if the request asked for an ephemeral result. |
| `data` | `Option<Secret<Vec<u8>>>` | *Data*: the ciphertext. |
| `iv_counter_nonce` | `Option<Vec<u8>>` | *IV/Counter/Nonce* the server generated, if it was asked to. |
| `correlation_value` | `Option<Vec<u8>>` | *Correlation Value*: to give in the next request of a multi-part operation. |
| `authenticated_encryption_tag` | `Option<Vec<u8>>` | *Authenticated Encryption Tag*, needed to decrypt (AEAD modes). |

## What can go wrong

- **The key is not Active**, or its *Cryptographic Usage Mask* does not have *Encrypt*.
- **The IV or the tag was not kept**: without them the data cannot be decrypted.
- **An IV used twice** with the same key breaks GCM and CTR. Let the server make it (*Random IV*).
- **The data is too large for one message**: send it in parts, or encrypt it with a key of its own and only that key here.
- **The *Usage Limits* of the key are spent**: the server refuses.

## Related

[Decrypt](decrypt.md), [Create](create.md), [Activate](activate.md), [MAC](mac.md).

<!-- /generated -->
