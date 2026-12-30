# Zero-KMIP Builders and Level-1 / Level-2 API Guide

KMIPKit exposes two complementary high-level layers across **KMIP 2.0 OS**, **KMIP 2.1 OS**, **KMIP 3.0 CSD02**, and the **Quantum Safe Profile** (KMIP 1.x is intentionally out of scope):

- **Level 1 — Zero-KMIP (`shortcuts` / `ZeroKmip` / `CryptoPresets`):** One-call workflows for cryptographic parameter presets, key creation & activation, PEM/DER registration & export, AEAD encryption/decryption, KEM encapsulation/decapsulation, versioned PQC sealing (`seal_pqc` / `open_pqc`), FIPS 203/204/205 selectors & seed validation, migration, streaming, async polling, and lifecycle management.
- **Level 2 — Complete Fluent API:** Full typed coverage of all **66 KMIP operations** (187 edition x direction contracts), **122 standard attributes** + vendor attributes across all **19 attribute containers**, **76 compound types** + 5 auxiliary groups, multi-credential authentication, batches, and all **5 Server-to-Client (S->C) handlers**, without ever constructing raw TTLV `Item`s or calling `.to_item()` manually in standard flows.

## Architecture & Single Source of Truth

All protocol rules, version boundaries, minimum-privilege policies, and FIPS 203/204/205 checks live once in Rust:

- `crates/kmipkit/src/protocol/contract.rs`: Authoritative 66-operation / 187-combination contract, NIST security category selectors, FIPS 203 (64-byte) / FIPS 204 (32-byte) seed length validation, AES-CCM parameter validation, and explicit KEM usage-mask policy enforcement (KMIP 3.0 CSD02 defines no `ENCAPSULATE` / `DECAPSULATE` usage mask bits).
- `crates/kmipkit/src/protocol/attributes/policy.rs`: Authoritative 122-attribute x 3-edition x 5-rule policy matrix (`initializable`, `modifiable`, `deletable`, `multi_instance`, `always_present`).
- `crates/kmipkit/src/shortcuts/`: All 83 Level-1 Zero-KMIP shortcut groups (`params.rs`, `create.rs`, `register.rs`, `specialized.rs`, `pqc.rs`).
- `crates/kmipkit-ffi/src/shortcuts.rs` & `crates/kmipkit-ffi/src/serve.rs`: Panic-guarded, backwards-compatible C ABI (`KMIP_ABI_VERSION 2`) exporting Level-1 shortcuts and all 5 S->C handlers (`on_put`, `on_notify`, `on_query`, `on_discover_versions`, `on_set_endpoint_role`) + `on_message_extensions`.

## OASIS Discrepancies Resolved

1. **`QueryRequest.object_groups` restricted strictly to KMIP 2.1 C->S** (OASIS 2.0 T259 / 2.1 T282 / 3.0 T391): encoding `object_groups` in KMIP 2.0 or 3.0 now returns `Error::NotInVersion`.
2. **S->C `QueryResponse` restricted to the 11 client fields** (OASIS 2.0 T315 / 2.1 T347 / 3.0 T456): server-only fields (`application_namespaces`, `defaults_information`, `protection_storage_masks`, `credential_information`) are rejected in S->C responses.
3. **`CreateCredentialRequest` discriminant validation** (OASIS 3.0 §6.1.12): `credential_type` must match the `ManagedObject` credential variant.
4. **`AdjustmentValue` supports all 6 OASIS §6.1.3 types**: `Integer`, `LongInteger`, `BigInteger`, `Interval`, `DateTime`, and `DateTimeExtended`.
5. **`SeedPrivateKey` non-empty invariant** (OASIS 3.0 §2.2.3.10): at least one of `seed` or `key` is required on encode and decode.
6. **`PutRequest` Replace invariant** (OASIS §6.2.4): `PutFunction::Replace` requires `replaced_unique_identifier` on encode and decode.
7. **OASIS 3.0 CND01 test cases (`TC-MD-4-30`, `TC-MD-5-30`) vs KMIP 3.0 CSD02 Table 391**: those two CND01 test-case files still send `ObjectGroups` in KMIP 3.0 `QueryRequest` (carried over from 2.1 T282), whereas CSD02 Table 391 removed `ObjectGroups`. KMIPKit enforces the normative CSD02 Table 391 contract and tracks the two CND01 test-case payloads in `crates/kmipkit/tests/oasis_operations.rs` (`KNOWN_DEVIATIONS`).

## Client Profiles Manifest

The complete 288-case OASIS client-profile inventory (2.0: 86 mandatory + 7 optional = 93; 2.1: 86 mandatory + 7 optional = 93; 3.0: 95 mandatory + 7 optional = 102) is published in [oasis-client-profiles-manifest.json](oasis-client-profiles-manifest.json). All 267 mandatory profile cases execute and pass end-to-end over TLS 1.2 / TLS 1.3 (including Quantum Safe hybrid groups on OpenSSL 3.5+), HTTPS, TTLV, JSON, and XML via `cargo test -p kmipkit-oasis-player --test client_profiles`.

## Examples Across All 8 Languages

### 1. Rust

```rust
use kmipkit::client::{AsyncPollOptions, WithAttributes};
use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::shortcuts::{
    KemUsagePolicy, MlDsaLevel, MlKemLevel, SlhDsaFamily, SlhDsaMode, SlhDsaSelector, SlhDsaSpeed,
    WithQuantumSafePolicy,
};
use kmipkit::spec::{CryptographicUsageMask, ProtectionLevel};
use kmipkit::{Client, Error};

fn zero_kmip_rust(client: &mut Client) -> Result<(), Error> {
    // Level 1: Create & activate an AES-256 key, then encrypt/decrypt with AES-GCM.
    let key = client.get_or_create_aes_key(
        "payments-kek",
        256,
        CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT,
    )?;
    let sealed = client.encrypt_aes_gcm(key.unique_identifier.clone(), b"invoice-42".to_vec(), Some(b"v1".to_vec()))?;
    let _plain = client.decrypt_aes_gcm(key.unique_identifier, &sealed, Some(b"v1".to_vec()))?;

    // Level 1 PQC (KMIP 3.0): Explicit KEM usage policy + ML-KEM-768 + seal_pqc/open_pqc.
    let kem_policy = KemUsagePolicy::new(
        CryptographicUsageMask::DECRYPT,
        CryptographicUsageMask::ENCRYPT,
    )
    .map_err(Error::InvalidRequest)?;
    let kem = client
        .create_ml_kem_key_pair(MlKemLevel::L768, Some(kem_policy))?
        .quantum_safe_policy(86_400 * 365, ProtectionLevel::High)
        .send()?;
    let bundle = client.seal_pqc(kem.public_key_unique_identifier, b"pqc-secret", b"aad")?;
    let _opened = client.open_pqc(kem.private_key_unique_identifier, &bundle, b"aad")?;

    // Level 1 FIPS 205 SLH-DSA (all 24 pure + pre-hash variants).
    let slh = SlhDsaSelector::new(SlhDsaFamily::Shake, 5, SlhDsaSpeed::Fast, SlhDsaMode::Pure);
    let _slh_pair = client.create_slh_dsa_key_pair(slh)?.send()?;

    // Level 2: Multi-part streaming & async wait without manual TTLV.
    let mut stream = client.encrypt_stream("k1", Some(CryptographicParameters::aes_gcm()));
    let _ = stream.update(b"chunk-1".to_vec())?;
    let _ = stream.finish(Some(b"chunk-2".to_vec()))?;

    let _ = client
        .create_ml_dsa_key_pair(MlDsaLevel::L65)
        .send_and_wait(AsyncPollOptions::new())?;
    Ok(())
}
```

### 2. Python

```python
import kmipkit
from kmipkit.constants import CryptographicUsageMask, ObjectType
from kmipkit.operations import ModifyAttributeRequest
from kmipkit.structures import Name

# Level 1 presets & PQC selectors (backed by shared Rust core):
gcm = kmipkit.CryptoPresets.aes_gcm()
kem_alg = kmipkit.ml_kem_for_nist_category(3)  # CryptographicAlgorithm.ML_KEM_768
slh_alg = kmipkit.slh_dsa_algorithm(shake=True, category=5, fast=True, prehash=True)

# Level 2 accepts typed Structure & Attributes directly (no .to_item() required):
req = ModifyAttributeRequest(
    unique_identifier="key-1",
    new_attribute=Name("rotated-name"),
)

# Level 1 Zero-KMIP one-call facade:
# zk = kmipkit.ZeroKmip(client)
# key = zk.get_or_create_aes_key("payments", 256)
# ct = zk.encrypt_aes_gcm(key.unique_identifier, b"secret", b"aad")
# pt = zk.decrypt_aes_gcm(key.unique_identifier, ct, b"aad")
```

### 3. Node.js / TypeScript

```ts
import {
  CryptoPresets,
  ModifyAttributeRequest,
  mlKemForNistCategory,
  slhDsaAlgorithm,
  makeName,
} from 'kmipkit';

const gcm = CryptoPresets.aesGcm();
const kemAlg = mlKemForNistCategory(3);
const slhAlg = slhDsaAlgorithm({ shake: true, category: 5, fast: true, prehash: false });

// Level 2 accepts typed structures directly without calling .toItem():
const req = new ModifyAttributeRequest({
  uniqueIdentifier: 'key-1',
  newAttribute: makeName({ value: 'rotated-name' }),
});
```

### 4. C#

```csharp
using KmipKit;
using KmipKit.Spec;
using KmipKit.Types;

Item gcm = CryptoPresets.AesGcm();
uint kemAlg = PqcSelectors.MlKemForNistCategory(3);
uint slhAlg = PqcSelectors.SlhDsaAlgorithm(shake: true, category: 5, fast: true, prehash: false);

// Level 2 fluent chaining accepting typed structures and Attributes directly:
var req = new ModifyAttributeRequest()
    .WithUniqueIdentifier("key-1")
    .WithNewAttribute(new Name()
        .WithValue("rotated-name")
        .WithNameType(NameType.UninterpretedTextString));

// S->C handler supporting all 5 OASIS operations:
var handler = new Handler()
    .OnPut(put => { /* store object */ })
    .OnNotify(n => { /* track changes */ })
    .OnQuery((q, ver, answer) => answer)
    .OnDiscoverVersions((dv, ver, answer) => answer)
    .OnSetEndpointRole((ser, ver, answer) => answer);
```

### 5. C++20

```cpp
#include "kmipkit/generated/operations.hpp"
#include "kmipkit/generated/types.hpp"
#include "kmipkit/server_requests.hpp"
#include "kmipkit/zero_kmip.hpp"

void example() {
    auto kem = kmipkit::zero_kmip::ml_kem_for_nist_category(3);
    auto slh = kmipkit::zero_kmip::slh_dsa_algorithm(true, 5, true, false);

    kmipkit::types::Name name;
    name.with_value("rotated-name")
        .with_name_type(kmipkit::spec::NameType::UninterpretedTextString);

    // Fluent chaining accepting typed structures directly (no manual .to_item()):
    kmipkit::ModifyAttributeRequest req;
    req.with_unique_identifier(kmipkit::Id::of("key-1"))
       .with_new_attribute(name);

    kmipkit::Handler handler;
    handler.on_discover_versions = [](const auto&, auto, auto&) {};
    handler.on_set_endpoint_role = [](const auto&, auto, auto&) {};
    (void)kem;
    (void)slh;
}
```

### 6. Java (JDK 22+ FFM)

```java
import io.github.kmipkit.*;
import io.github.kmipkit.types.Name;

Item gcm = ZeroKmip.aesGcm();
int kemAlg = ZeroKmip.mlKemForNistCategory(3);
int slhAlg = ZeroKmip.slhDsaAlgorithm(true, 5, true, false);

ModifyAttributeRequest req = new ModifyAttributeRequest()
    .uniqueIdentifier("key-1")
    .newAttribute(new Name()
        .value("rotated-name")
        .nameType(io.github.kmipkit.spec.NameType.UNINTERPRETED_TEXT_STRING));

Handler handler = new Handler()
    .onDiscoverVersions((dv, ver, ans) -> ans)
    .onSetEndpointRole((ser, ver, ans) -> ans);
```

### 7. Go

```go
gcm, err := kmipkit.ParamsAESGCM()
kemAlg, err := kmipkit.MLKEMForNISTCategory(3)
slhAlg, err := kmipkit.SLHDSAAlgorithm(true, 5, true, false)

req := (&kmipkit.CreateRequest{}).
    WithObjectType(kmipkit.ObjectTypeSymmetricKey)

// Level 1 one-call methods on *Client:
// ct, err := client.EncryptAESGCM(ctx, kmipkit.IDOf("key-1"), plaintext, aad)
// pt, err := client.DecryptAESGCM(ctx, kmipkit.IDOf("key-1"), ct, aad)
// bundle, err := client.SealPQC(ctx, kmipkit.IDOf("kem-pub"), plaintext, aad)
// opened, err := client.OpenPQC(ctx, kmipkit.IDOf("kem-priv"), bundle, aad)
```

### 8. C (C11)

```c
#include "kmipkit.h"

void example(kmip_client *client) {
    kmip_error *err = NULL;
    kmip_item *gcm = NULL;
    uint32_t kem_alg = 0;

    kmip_params_aes_gcm(&gcm, &err);
    kmip_ml_kem_for_nist_category(3, &kem_alg, &err);

    kmip_id key = kmip_id_of_text("key-1");
    kmip_buffer ct = KMIP_BUFFER_INIT, iv = KMIP_BUFFER_INIT, tag = KMIP_BUFFER_INIT;
    const uint8_t msg[] = "hello";
    kmip_bytes pt = { msg, sizeof(msg) - 1 };
    kmip_bytes aad = { NULL, 0 };
    kmip_client_encrypt_aes_gcm(client, &key, pt, aad, &ct, &iv, &tag, &err);

    kmip_buffer_free(&ct);
    kmip_buffer_free(&iv);
    kmip_buffer_free(&tag);
    kmip_item_free(gcm);
}
```
