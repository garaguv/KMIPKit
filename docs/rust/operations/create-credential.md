# Create Credential (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

A password, a certificate or another credential, as an object a user is
linked to. It is new in KMIP 3.0.

| | |
|---|---|
| KMIP | 3.0 |
| Call | `client.create_credential` |
| Request | `CreateCredentialRequest` |
| Response | `CreateCredentialResponse` |

<!-- /generated -->

## Basic example

This stores a password as a credential. The password comes from the
environment, not from the code.

```rust
use kmipkit::Secret;
use kmipkit::protocol::objects::{ManagedObject, PasswordCredential};
use kmipkit::spec::CredentialType;

let credential = {
    let mut made = PasswordCredential::default();
    made.password = Some(Secret::new(std::env::var("NEW_USER_PASSWORD")?));
    made
};
let created = client
    .create_credential(CredentialType::Password, ManagedObject::PasswordCredential(credential))
    .send()?;
println!("created {}", created.unique_identifier);
```

Link it to a user with [Create User](create-user.md).

## Advanced example

This makes a credential for one time passwords of six digits that change every
30 seconds (TOTP). The seed comes from the generator of the server, and the
user puts the same seed in an authenticator program.

```rust
use kmipkit::protocol::objects::{ManagedObject, OtpCredential};
use kmipkit::spec::{CredentialType, CryptographicAlgorithm, OtpAlgorithm};

/// Yours: shows it to her once, as a QR code for example. It is a secret: not
/// in a file, a message or a log.
fn show_to_anna(seed: &[u8]) {
    todo!("{} bytes", seed.len())
}

let seed = client.rng_retrieve(20).send()?.data;
let credential = OtpCredential::new(OtpAlgorithm::Totp).with(|made| {
    made.otp_digest = Some(CryptographicAlgorithm::HmacSha1.into());
    made.otp_serial = Some("anna-phone".into());
    made.otp_seed = Some(seed.clone());
    made.otp_interval = Some(30);
    made.otp_digits = Some(6);
});
let created = client
    .create_credential(CredentialType::OneTimePassword, ManagedObject::OtpCredential(credential))
    .send()?;
println!("created {}", created.unique_identifier);
show_to_anna(&seed);
```

HMAC-SHA1 is what most authenticator programs expect.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `credential_type` | `Enumerated<CredentialType>` | **Required.** *Credential Type* of the credential. |
| `attributes` | `Vec<Attribute>` | *Attributes* to give the new object. |
| `credential` | `ManagedObject` | **Required.** The credential: a *Password Credential*, *Device Credential*, *Hashed Password Credential*, *OTP Credential* or *Certificate*. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Identifier` | *Unique Identifier* of the new object. |

## What can go wrong

- **The connection is in 2.0 or 2.1**: the library refuses it before sending anything.
- **The server refuses**: making credentials is for administrators.
- **The type and the credential have to agree**: the *Credential Type* says which structure follows.

## Related

[Create User](create-user.md), [Create Group](create-group.md), [Login](login.md).

<!-- /generated -->
