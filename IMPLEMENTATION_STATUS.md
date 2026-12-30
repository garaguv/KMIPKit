# KMIPKit Zero-KMIP Builders — Implementation Status

**Repository base:** `origin/main` (`7675b1fdd` — Release 1.6.0)
**Worktree:** `/home/ramp1953/Developments/KMIP/kmipkit-wt-zero-kmip`
**Stacked PR branch strategy:** One branch per roadmap phase, stacked sequentially off `origin/main` (local commits only; no remote push without authorization).

## Stacked Branches

| PR | Branch | Base | Phase | Status |
|---|---|---|---|---|
| 1 | `feat/zero-kmip-phase-0` | `origin/main` | Phase 0 — Protocol Model & Generators | Done (committed) |
| 2 | `feat/zero-kmip-phase-3` | `feat/zero-kmip-phase-0` | Phase 3 — Compound Types, Alternatives & Objects | Done (committed) |
| 3 | `feat/zero-kmip-phase-4` | `feat/zero-kmip-phase-3` | Phase 4 — 122 Attributes, Metadata Policy & 19 Containers | Done (committed) |
| 4 | `feat/zero-kmip-phase-2` | `feat/zero-kmip-phase-4` | Phase 2 — 66 Operations, 187 Contracts & Typed Responses | Done (committed) |
| 5 | `feat/zero-kmip-phase-4b` | `feat/zero-kmip-phase-2` | Phase 4B — Messages, Batches, Auth & 5 S→C Handlers | Done (committed) |
| 6 | `feat/zero-kmip-phase-1` | `feat/zero-kmip-phase-4b` | Phase 1 — 83 Level-1 Zero-KMIP Shortcuts & PQC/Migration | In progress |
| 7 | `feat/zero-kmip-phase-5` | `feat/zero-kmip-phase-1` | Phase 5 — V1–V13 Suites, Profiles Manifest & Docs/Examples | Pending |

## Baseline Audit Summary (vs `origin/main` `7675b1fdd`)

### Already Present in `origin/main` (verified by code inspection & baseline tests)
- **Specs (`spec/2.0`, `spec/2.1`, `spec/3.0`):** Extracted from official OASIS KMIP 2.0 OS, 2.1 OS, and 3.0 CSD02 `.docx` tables (all 66 operations, 15 object types, 8 credential types, 18 key format types, 14 item types, 15 query functions, 93 crypto algorithms, 3 KEM algorithms, 16 usage mask bits, 10 derivation methods).
- **Protocol crate (`crates/kmipkit/src/protocol/`):**
  - All 66 operations have Request/Response payloads with version-aware encoding (`Target[UniqueIdentifier]` on 25 ops, `ReKeyKeyPair` `PrivateKeyUniqueIdentifier` 2.x -> `UniqueIdentifier` 3.0, `Revoke` `RevocationReason` required 2.x -> optional 3.0, `Locate` `ObjectGroupMember` 2.x vs `ObjectClassMask` 3.0).
  - All 122 standard attributes declared in `attributes!` macro + `VendorAttribute` + `Attribute::Other`.
  - All 76 compound types mapped in `crates/xtask/src/ffi.rs` (`TYPES`).
  - `RequestMessage` / `ResponseMessage` handle 2.x vs 3.0 (`BatchCount`, `BatchOrderOption`, `UniqueBatchItemID`, `Ephemeral` bool vs enum, `MessageExtension`).
  - `GetConstraintsRequest` is already empty `{}` across Rust, C, Python, Node.js, Go, Java, C#, C++ (roadmap note about `constraints` input setter was from an older state; verified clean in 1.6.0).
  - Baseline `cargo xtask check`: PASS. `cargo xtask generate --check`: PASS. `cargo test -p kmipkit --lib`: 260 passed, 0 failed.

### Real Gaps & OASIS Discrepancies Identified in Audit

#### OASIS Protocol Discrepancies to Fix in Phase 0
1. **`QueryRequest.object_groups` allowed in KMIP 3.0:** `QueryRequest` uses `Optional<Typed<ObjectGroups>>[ObjectGroups]`. Because tag `ObjectGroups` exists in 2.1 and 3.0 (used by `Constraint`, `Right`, `ObjectDefaults`), encoding `QueryRequest` with `object_groups: Some(...)` in 3.0 currently succeeds instead of returning `Error::NotInVersion`. OASIS 3.0 T391 removed `ObjectGroups` from `QueryRequest` (only 2.1 T282 allows it).
2. **S→C `QueryResponse` does not reject server-only fields:** `s2c::answer` encodes whatever `handler.on_query` returns without validating that the 4 server-only fields (`application_namespaces`, `defaults_information`, `protection_storage_masks`, `credential_information`) are absent. OASIS 2.0 T315 / 2.1 T347 / 3.0 T456 permit only the 11 client fields.
3. **`CreateCredentialRequest` discriminant mismatch not checked:** `check_credential` checks that `credential` is one of the 5 credential `ManagedObject` variants, but does NOT verify that `credential_type` matches the variant (e.g., `CredentialType::Password` vs `ManagedObject::Certificate`).
4. **`AdjustmentValue` missing 3 OASIS types:** Currently only `Integer(i32)`, `LongInteger(i64)`, `Interval(u32)`. OASIS §6.1.3 (`AdjustAttribute`, KMIP 3.0 p.102) also requires `BigInteger`, `DateTime`, `DateTimeExtended` for `Increment`/`Decrement` (and `Negate` on integers/booleans).
5. **`SeedPrivateKey` missing non-empty invariant:** OASIS 3.0 §2.2.3.10 requires at least one of `Seed` or `Key` to be present; currently both `None` is encoded/decoded without error.
6. **`s2c::Handler` missing overridable `on_discover_versions` and `on_set_endpoint_role`:** Currently hardcoded in `s2c::answer`, preventing custom handlers across Rust and all 7 FFI bindings.

#### Architectural & Cross-Language Gaps
- **Phase 0:** `ffi.rs` lacks structured-field type mapping for native bindings (causing Python `operations.py` to have 192 `Item` refs and Node.js `operations.ts` to have 336 `Item` refs). `attributes.rs` lacks per-edition/per-operation attribute policy metadata (122 attributes × 3 editions × 5 rules). `starts.rs` leaves 44 STARTS operations without fluent setters in Java/C#/C++/Go.
- **Phase 3:** Most of the 76 compound types lack fluent constructors/builders in Rust, C#, C++, Go, Java, Python, Node.js, and C; `UsageLimits` lacks separate create-input vs read-state constructor; 5 auxiliary groups lack typed fluent builders across bindings.
- **Phase 4:** Rust `WithAttributes` covers 14 of 19 attribute-container operations (missing `Encapsulate`, `Decapsulate`, `ReKeyKeyPair` 3 scopes, `Put`, `Notify`); Java/C#/C++/Go/Python/Node.js lack `WithAttributes` on all 19 operations; 5 attribute modification operations still require `Item` in several bindings; no attribute policy validator (init/modify/delete/multi-instance/always-present).
- **Phase 2:** Rust `Call` is missing ~55 fluent setters across 28 operations (Annex C); Java/C#/C++/Go missing ~82 fluent setters on CORE & STARTS operations; Python & Node.js require raw `Item` on ~34 operations; multi-part streaming session helpers and async poll/wait helpers missing.
- **Phase 4B:** Multi-credential options, full `RequestHeader`/`ResponseHeader`/batch builders, and all 5 S→C handlers need parity across all 8 languages.
- **Phase 1:** All 83 Level-1 Zero-KMIP shortcut groups (20 crypto params, 12 create/activate, 13 register/import, 8 specialized, 11 daily ops, 19 PQC & migration) need implementation across all 8 languages.
- **Phase 5:** V1–V13 verification suites, 288-file OASIS client profile manifest, runnable examples for all 8 languages, and `tests/common/cases.txt` vectors.

## Phase Progress Matrix

| Phase | Items | Done `[x]` | In Progress `[~]` | Inherited `[H]` | Pending `[ ]` | Blocked `[B]` | % Verified |
|---|---:|---:|---:|---:|---:|---:|---:|
| Phase 0 — Model & Generators | 21 | 10 | 11 | 0 | 0 | 0 | 47.6% |
| Phase 1 — Level 1 Shortcuts (83 × 8) | 664 | 0 | 0 | 0 | 664 | 0 | 0.0% |
| Phase 2 — Operations (66 × 8) | 528 | 396 | 132 | 0 | 0 | 0 | 75.0% |
| Phase 3 — Types & Aux Groups (81 × 8) | 648 | 567 | 81 | 0 | 0 | 0 | 87.5% |
| Phase 4 — Attributes & Containers (24 × 8) | 192 | 168 | 24 | 0 | 0 | 0 | 87.5% |
| Phase 4B — Messages & S→C (12 × 8) | 96 | 72 | 24 | 0 | 0 | 0 | 75.0% |
| Phase 5 — V1–V13 Suites (13 × 8) | 104 | 0 | 0 | 0 | 104 | 0 | 0.0% |

## Local Environment Toolchains

| Language | Compiler / Runtime | Status |
|---|---|---|
| Rust | `rustc 1.100.1` / `cargo 1.100.1` | Available |
| C | `gcc 15.2.0` / `cmake 4.2.3` | Available |
| C++ | `g++ 15.2.0` / `cmake 4.2.3` | Available |
| Python | `python3 3.14.4` / `uv` | Available |
| Node.js / TS | `node v26.14.0` / `npm 11.21.3` | Available |
| C# | `.NET SDK 8.0.428` (`DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1`) | Available |
| Java | `openjdk 17.0.21.1` / `javac 17` + `~/.m2/repository` JUnit jars | JDK 17 installed; `bindings/java` uses Java 22 FFM (`java.lang.foreign`); `mvn` not installed |
| Go | — | `go` binary not installed in environment |

## Next Concrete Task
Execute Phase 1 on `feat/zero-kmip-phase-1` (stacked on `feat/zero-kmip-phase-4b`):
1. Implement all 83 Level-1 Zero-KMIP shortcut groups in Rust (`crates/kmipkit/src/shortcuts/`):
   - 1.1 (20 groups): `CryptographicParameters` presets (AES-GCM, CCM, CBC, CTR, XTS, KW/KWP, ChaCha20-Poly1305, FPE disabled/extension-gated, RSA-OAEP/PSS/PKCS1v15, ECDSA, EdDSA, HMAC, CMAC, ML-DSA, HashML-DSA, SLH-DSA, ML-KEM/DH-KEM/RSA-SVE).
   - 1.2 (12 groups): Create & activate workflows (`active()`, AES, wrapping AES, HMAC, RSA, EC, Ed25519/448, X25519/448, ML-DSA, SLH-DSA, ML-KEM with explicit KEM usage policy, hybrid KEM).
   - 1.3 (13 groups): Register & import workflows (raw AES/symmetric, X.509 DER/PEM, CSR DER/PEM, PKCS#8, PKCS#1, SEC1, SPKI, PKCS#12, SeedPrivateKey, wrapped key, SecretData, OpaqueObject).
   - 1.4 (8 groups): Specialized operations (PKCS#11, HKDF/PBKDF2, ECDH/SP800-108, certificate chain validation, Certify CSR/ID, Encapsulate/Decapsulate with attributes, streaming, async wait).
   - 1.5 (11 groups): Daily operations (AES-GCM/ChaCha20-Poly1305 encrypt/decrypt, KEM wrap/unwrap, verify preserving `ValidityIndicator`, `find_by_name`, `get_or_create_aes_key`, `rotate_key`/`rotate_key_pair`, PEM export, explicit raw/PKCS#8 extraction, wrapped export, `random_bytes`).
   - 1.6 (19 groups): PQC & migration (`encapsulate/decapsulate_and_derive_aes_key`, ephemeral KEM bytes, `seal_pqc`/`open_pqc`, quantum-safe policy & NIST category, `SlhDsaSelector`, readiness check, seed create/import/export, external-mu/prehash ML-DSA, XMSS + remaining signatures, `ObjectRef::by_name`, `migrate_to_quantum_safe`, `deactivate_with_reason`, `purge_and_obliterate`, user/credential/group workflows).
2. Expose Level-1 Zero-KMIP shortcut APIs across C, C++, C#, Java, Go, Python, and Node.js with shared Rust/FFI core and idiomatic binding wrappers.
3. Verify V1, V2, V3, V11 tests against in-repo `kmipkit-test-server`, regenerate, and check all bindings.
