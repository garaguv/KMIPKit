# Taking a key of the KMS to a cloud, in Rust

From 1.3.0 on. What each cloud takes, its commands before and after, what a KMS has to
support and what does not work are on the [page for every language](../byok.md).

`byok::wrap` takes the identifier of the key in the KMS and the public key the cloud gave
(PEM or DER), and gives the bytes of the file the cloud imports:

```rust
use kmipkit::byok::{self, Cloud};

let wrapping_key = std::fs::read("WrappingPublicKey.bin")?;
let wrapped = byok::wrap(&mut client, "the-key-id", Cloud::Aws, &wrapping_key)?;
std::fs::write("EncryptedKeyMaterial.bin", wrapped)?;
```

| Cloud | What it gives |
|---|---|
| `Cloud::Aws` | The encrypted key material, for `aws kms import-key-material` |
| `Cloud::Azure { kek_id }` | The key transfer blob, for `az keyvault key import --byok-file`. `kek_id` is the `kid` of the key exchange key, with its version |
| `Cloud::Google` | The wrapped key, for `gcloud kms keys versions import` |

A wrapping key, or a `kek_id`, that is not one of the cloud is `Error::KeyArgument`, and nothing was sent. What
the cloud does not import is `Error::Key`, and nothing was made in the KMS. What fails later is `Error::Byok`, with the step in its message and what the KMS lacks in
its `hint()`; `cause()` is the error itself, for the *Result Reason* of the server.

```rust
use kmipkit::byok::{self, Cloud};
use kmipkit::spec::ResultReason;
use kmipkit::{Client, Error};

fn may_leave(client: &mut Client, key: &str, wrapping_key: &[u8]) -> Result<bool, Error> {
    match byok::wrap(client, key, Cloud::Google, wrapping_key) {
        Ok(_) => Ok(true),
        Err(error) => match error.cause() {
            Error::Server { reason: Some(reason), .. } if *reason == ResultReason::NotExtractable => {
                Ok(false)
            }
            _ => Err(error),
        },
    }
}
```

It is synchronous. With `kmipkit::aio`, call it in `spawn_blocking` with a `Client` of its own.

[The example](../../crates/kmipkit/examples/byok.rs) makes a key in the KMS and writes the file for AWS:

```sh
WRAPPING_KEY=WrappingPublicKey.bin cargo run -p kmipkit --example byok
```
