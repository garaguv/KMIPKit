# kmipkit-agility

Crypto-agility for [KMIPKit](https://github.com/garaguv/KMIPKit): a
policy kept outside the program says how each kind of key is made and what
cryptography is refused, so that a program can change algorithms without
changing its code.

```sh
cargo add kmipkit kmipkit-agility
```

```yaml
format: 1
name: payments
recipes:
  payments-dek:
    object_type: Symmetric Key
    attributes:
      Cryptographic Algorithm: AES
      Cryptographic Length: 256
      Cryptographic Usage Mask: [Encrypt, Decrypt]
rules:
  - rule: no-des
    operations: [Create, Register]
    field: Cryptographic Algorithm
    deny: [DES, 3DES]
```

```rust
use kmipkit::Client;
use kmipkit::transport::tls::TlsConfig;
use kmipkit_agility::{Guard, Mode, Policy};

let policy = Policy::from_file("policies/payments.yaml")?;
let guard = Guard::new(policy, Mode::Enforce);
let tls = TlsConfig::new()
    .ca_file("ca.pem")
    .identity_files("client.pem", "client.key");
let mut client = Client::builder("kms.example.com")
    .tls(tls)
    .request_hook(guard.hook())
    .connect()?;

// Made as the recipe `payments-dek` of the policy says.
let key = guard.create_key(&mut client, "payments-dek", "payments-2026")?;
```

The same code is the crate's documentation, where it is compiled.

The policy can be kept up to date by a store instead, from a folder or a
KMIP server, refreshed in the background, and optionally only if signed
(by any key OpenSSL verifies with):

```rust
use std::time::Duration;
use kmipkit_agility::{Mode, Source, Store};

let store = Store::builder(Source::folder("policies"))
    .every(Duration::from_secs(60))
    .build();
let guard = store.guard(Mode::Enforce)?;
```

A central server of policies, `kmipkit-agility-server` (or `CentralServer`
in a program), pushes each new version to every program that listens to
it (`Source::central`) over standard KMIP, and keeps what each answered. Its
command `check` (`Policy::check` in a program) says, before a policy is
published, whether each KMS can make the keys it asks for.

`Guard::key` finds the key in use by its name, `Guard::rotate` and
`rotate_if_due` (`rotate_every: 90 days` in the recipe) give it new material,
and `Guard::inventory` says which keys are no longer as the policy says.

`certificates` says which certificates of a KMIP server end soon, and
`renew_certificate` renews one
([certificates](https://github.com/garaguv/KMIPKit/blob/main/docs/certificates.md)).
They need no policy. Nor does the function `inventory`, which says what keys are in it;
with both, `Inventory::cbom_with` writes a CycloneDX CBOM.

The package is optional: without it, KMIPKit sends exactly what it sends
today. It is a guard rail for the program, not a security boundary.

- [Crypto-agility](https://github.com/garaguv/KMIPKit/blob/main/docs/agility.md):
  what a policy says and how it is applied, in every language.
- [The format of a policy](https://github.com/garaguv/KMIPKit/blob/main/docs/agility/policy-format.md),
  with an example of every kind of rule, and
  [sample policies](https://github.com/garaguv/KMIPKit/blob/main/docs/agility/samples.md),
  from one of five lines to a company's baseline.
- [Policies for standards](https://github.com/garaguv/KMIPKit/blob/main/docs/agility/packs.md):
  PCI DSS, NIST SP 800-57, CNSA 2.0 and Spain's ENS, to start from.
- [The central server of policies](https://github.com/garaguv/KMIPKit/blob/main/docs/agility/central-server.md):
  how to run it, and what it does.
- [Crypto-agility in Rust](https://github.com/garaguv/KMIPKit/blob/main/docs/rust/agility.md):
  the API, and the examples `policy`, `policy_rollout`, `policy_tag`,
  `policy_async`, `policy_store`, `policy_from_kmip`, `policy_signed`,
  `policy_central`, `policy_targeting`, `policy_deprecate`, `policy_check`,
  `policy_rotate`, `policy_migrate`, `certificate_expiry` and `kms_cbom`.
- [Decision 0036](https://github.com/garaguv/KMIPKit/blob/main/docs/decisions/0036-crypto-agility-a-package-of-its-own.md):
  why it is a package of its own, and what comes next.

Licensed under Apache-2.0.
