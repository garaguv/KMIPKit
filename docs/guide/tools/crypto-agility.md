# Crypto-Agility Policies

**Crypto-agility** means changing algorithms, key lengths, or post-quantum parameters **without modifying application code**. KMIPKit provides this as an optional companion package (`kmipkit-agility`) in all eight languages plus the `kmipkit policy` CLI commands.

A policy is an external YAML file with two sections:
- **Recipes**: Named key templates (`payments-dek`). Your app asks for `"payments-dek"` without hardcoding `AES-256` or `ML-DSA-65`.
- **Rules**: Declarative guardrails that `allow`, `deny`, `require`, or `default` (auto-fill) KMIP attributes on every request before it leaves the client.

```yaml
# yaml-language-server: $schema=https://garaguv.github.io/KMIPKit/docs/schemas/kmip-policy.schema.json
format: 1
name: payments
serial: 1

recipes:
  payments-dek:
    object_type: Symmetric Key
    rotate_every: 365d
    attributes:
      Cryptographic Algorithm: AES
      Cryptographic Length: 256
      Cryptographic Usage Mask: [Encrypt, Decrypt]
      Sensitive: true
      Extractable: false

rules:
  - rule: no-weak-ciphers
    operations: [Create, Register]
    field: Cryptographic Algorithm
    deny: [DES, 3DES, RC4]
    reason: broken algorithms are forbidden for new keys
```

> [!NOTE]
> Attribute and operation names in policies use the exact OASIS KMIP specification spelling (e.g. `Cryptographic Algorithm`, `Create Key Pair`, `ML-DSA-65`). Validate any policy offline with `kmipkit policy validate policy.yaml`.

## Using a policy in code

Install `kmipkit-agility` (`cargo add kmipkit-agility`, `pip install kmipkit-agility`, `npm install kmipkit-agility`, `KmipKit.Agility`, `io.github.kmipkit:kmipkit-agility`, `bindings/go-agility`, `kmipkit-agility-cpp`, or `kmipkit_agility_c`):

```rust,ignore
use kmipkit::Client;
use kmipkit_agility::{Guard, Mode, Policy};

let policy = Policy::from_file("payments.yaml")?;
let guard = Guard::new(policy, Mode::Enforce); // Enforce, Warn, or Off

let mut client = Client::builder("kms.example.com")
    .tls(tls)
    .request_hook(guard.hook())
    .connect()?;

// Creates a key strictly following the recipe — no algorithm hardcoded in app code
let created = guard.create_key(&mut client, "payments-dek", "payments-active")?;

// Look up the current Active key by logical name
let active_id = guard.key(&mut client, "payments-active")?;

// Rotate if older than the recipe's rotate_every period
let rotated = guard.rotate_if_due(&mut client, "payments-dek", "payments-active", Default::default())?;
```

When a rule rejects a request in `Mode::Enforce`, nothing is sent over the network and the call fails with `ErrorKind::Refused` naming the policy, rule, and reason. Use `Mode::Warn` during rollout to log findings without blocking traffic.

## Compliance policy packs & samples

Ready-to-copy baseline policies live in the repository (and inside the CLI release archive under `policies/`):

| Standard | File |
|---|---|
| **PCI DSS** | [`docs/agility/packs/pci-dss.yaml`](../../agility/packs/pci-dss.yaml) |
| **NIST SP 800-57** | [`docs/agility/packs/nist-sp-800-57.yaml`](../../agility/packs/nist-sp-800-57.yaml) |
| **CNSA 2.0 (Post-Quantum)** | [`docs/agility/packs/cnsa-2.0.yaml`](../../agility/packs/cnsa-2.0.yaml) |
| **ENS (Spain)** | [`docs/agility/packs/ens.yaml`](../../agility/packs/ens.yaml) |
| **10 progressive samples** | [`docs/agility/samples/`](../../agility/samples/01-first-policy.yaml) |

## Auditing, CBOM & algorithm migration

From either the library or the CLI (`kmipkit policy`):

- **KMS capability check**: `kmipkit policy check policy.yaml` verifies whether your target KMIP server supports every algorithm and length declared in your recipes.
- **Compliance inventory & CBOM**: `kmipkit policy inventory policy.yaml` scans keys on the server (read-only), flags non-compliant keys, and can export a Cryptographic Bill of Materials (CBOM).
- **Zero-downtime migration**: `migrate`, `reencrypt`, and dual-signature helpers (`sign_dual` / `verify_dual`) assist moving from legacy algorithms (e.g. RSA/ECDSA) to newer or post-quantum ones.

## Distributing policies: files, KMS, or Central Server

A `Store` can reload policies dynamically without restarting your service from:

1. **Local directory** (with optional Ed25519 signature verification and monotonic `serial` checks to prevent rollback).
2. **The KMIP server itself** (stored as KMIP *Secret Data* objects).
3. **Central policy server** (`kmipkit central serve`): Serves signed policies over mTLS mapped per client via `clients.yaml`, supports canary rollouts, deprecation (`deprecate`/`restore`), and aggregates KMS capability reports from connected services.

> [!NOTE]
> `kmipkit-agility` never runs background cron jobs or deletes keys on its own — rotation, migration, and expiry checks run only when your application or scheduler invokes them.
