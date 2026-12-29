# Threat model: KMIPKit
<!-- threat-model-format: 1 -->

The page for a reader is [docs/evaluating/security.md](docs/evaluating/security.md); this file is the short form that
a review of the code starts from: who may send what, what is protected, and where each rule is enforced.

## System
KMIPKit is a Rust client library for OASIS KMIP (2.0, 2.1, 3.0) with C ABI (`kmipkit-ffi`, `kmipkit-agility-ffi`), crypto-agility policy engine and central server (`kmipkit-agility`), PKCS#11 module and OpenSSL provider (`kmipkit-pkcs11`), Kubernetes operator/CSI provider (`kmipkit-kubernetes`), CLI, probe, and bindings for C, C++, C#, Go, Java, Node.js, and Python. Applications embed KMIPKit to manage keys and perform cryptographic operations against KMIP servers over TLS/HTTPS; `kmipkit-agility` and `kmipkit-kubernetes` also run as long-lived daemons/controllers. `crates/kmipkit-test-server`, `tests/`, `verifications/`, `fuzz/`, `crates/xtask`, and `crates/kmipkit-bench` do not ship for production use.

## Principals
- P1 Network attacker (MitM / unauthenticated peer): anyone on the network between client and KMIP server, or connecting to a KMIP listener / central agility server. Controls: raw TCP/TLS bytes, server/client certificates, HTTP/TTLV/JSON/XML frames. Trusted for: nothing.
- P2 Malicious or compromised KMIP server: authenticated remote KMIP server (or server-to-client caller). Controls: KMIP responses/requests (TTLV, JSON, XML), HTTP status/headers/chunks, server-sent attributes, wrapped keys, errors. Trusted for: honest cryptographic execution of valid KMIP operations (premise of KMIP), not for memory safety, resource limits, or bypassing client-side invariants.
- P3 Untrusted data / ciphertext / policy supplier: party able to modify stored envelope ciphertexts, database blind-index columns, YAML server profiles, signed/unsigned agility policy files, or OpenSSL provider key-address files. Controls: sealed envelope bytes, YAML files, policy signatures, key-address files. Trusted for: nothing unless a valid `TrustedKey` signature verifies.
- P4 Kubernetes workload / cluster actor with limited RBAC: pod or namespace user creating `KmipConnection`/`KmipObject`/`KmipSyncedSecret` CRs or CSI mount requests. Controls: CRD specs, CSI volume attributes/object specs, namespace references. Trusted for: only resources permitted by cluster RBAC, not cross-namespace secret access or host path traversal.
- P5 Local process caller (C ABI / PKCS#11 / Rust application): host application linking KMIPKit or loading `kmipkit-pkcs11`. Controls: API arguments, pointers, buffers, config options. Trusted for: following the C header contract in `kmipkit-ffi` / `kmipkit-agility-ffi`; PKCS#11 callers may pass null/malformed pointers or out-of-order calls.

## Assets
- A1 Cryptographic key material and plaintext: KMIP keys, wrapped keys, data keys, envelope plaintext, and signing/decryption inputs/outputs passing through memory, logs, traces, or errors.
- A2 Authentication credentials: client TLS private keys/PKCS#12 passphrases, KMIP passwords/OTPs/tickets, Kubernetes Secret credentials, and agility signing keys.
- A3 Cryptographic authority and policy integrity: preventing unauthorized key use, revocation, destruction, silent downgrade of TLS/algorithms, or acceptance of forged/expired/withdrawn agility policies.
- A4 Process memory safety and availability: preventing UB/memory corruption in `unsafe` FFI/PKCS#11 code and preventing remote panics, hangs, or unbounded allocations from untrusted peers.

## Wanted
- W1 TLS/mTLS verification bypass, downgrade below TLS 1.2, hostname check bypass, or listener accepting unauthenticated peers without explicit `insecure_*` opt-in. Where: S1, S5. Why: exposes A1, A2, A3 to P1.
- W2 Decoder, HTTP framing, or protocol parser bugs allowing OOM, stack overflow, panic, request/response smuggling, or misreported server answers. Where: S1, S2. Why: violates A3, A4 from P1/P2.
- W3 Secret disclosure in logs, traces, previews, `Debug` output, errors, or failure to zeroize sensitive buffers where `docs/secrets.md` commits to erasing them. Where: S1, S2, S3, S4, S6, S7. Why: exposes A1, A2.
- W4 Envelope encryption integrity, key-commitment, key-allowlist, nonce/reuse-limit, or file-handling flaws (symlink/TOCTOU/permissions). Where: S3. Why: allows P3 to decrypt, forge, or redirect keys for A1.
- W5 Agility policy signature verification bypass, rollback/replay of withdrawn or older policy serials, path traversal in policy/state storage, or central server auth/DoS flaws. Where: S5. Why: undermines A3 from P1/P3.
- W6 Memory safety bugs (UAF, OOB, double free, panic across FFI, unzeroized secret frees, race conditions) in `unsafe` C ABI or PKCS#11/OpenSSL provider code. Where: S4, S6. Why: violates A1, A4.
- W7 Non-idempotent KMIP operations retried silently after bytes were sent, or Kubernetes cross-namespace secret leakage / path traversal / credential exposure. Where: S1, S7. Why: violates A2, A3.

## Not wanted
- N1 Defects in `crates/kmipkit-test-server` or test/example/verification fixtures. Reason: does not ship; not meant to face a network. Source: `SECURITY.md`.
- N2 Effects of explicit opt-in unsafe options (`insecure_skip_verification`, `insecure_accept_anyone`, `accept_any_key`, `keep_unread_answer`). Reason: accepted risk documented on the option. Source: `SECURITY.md`, `docs/evaluating/security.md`, `docs/envelope.md`.
- N3 Un-zeroized copies explicitly listed under "What is not erased" (OpenSSL buffers, `openssl` crate PKCS#12 `CString`, JSON/XML parser intermediates, HTTPS `BufReader` 8 KiB buffer, application copies, stack/swap). Reason: accepted documented limitation (erasing them would need `unsafe` code that handles secrets). Source: `SECURITY.md`, `docs/secrets.md`.
- N4 A hostile KMIP server returning a well-formed lie (wrong key or false "destroyed" response) or OS-level OpenSSL vulnerabilities when linked dynamically. Reason: outside client trust boundary / handled by OS. Source: `SECURITY.md`, `docs/evaluating/security.md`.
- N5 C ABI caller violating documented header ownership/lifetime preconditions in `kmipkit-ffi` / `kmipkit-agility-ffi` (except panics crossing FFI or null-pointer guards where documented). Reason: caller is inside trust boundary. Source: `docs/evaluating/security.md`.

## Validation
- V1 Every finding must name the principal (P1–P5), exact input/call path through source (`file:line`), missing or broken control, and concrete security impact on A1–A4.
- V2 A memory-safety or parser-limit finding must identify the exact size/bounds check bypassed or missing and the concrete violating input shape.
- V3 DoS findings require disproportionate remote amplification, hang past timeouts, unbounded allocation, or crash/panic from P1/P2/P3—not minor CPU work by a trusted local caller.
- V4 A fix comes with a test that fails without it (and runs under the sanitizers for the C ABI where applicable).

## Surfaces
### S1 Network transport, TLS, HTTPS, and client retry/listener
- paths: `crates/kmipkit/src/transport/**`, `crates/kmipkit/src/client/**`, `crates/kmipkit/src/s2c/**`, `crates/kmipkit/src/transfer.rs`, `crates/kmipkit/src/telemetry.rs`
- reached by: P1, P2, P5
- input: TLS handshakes/certificates, HTTP/1.1 responses and listener requests, KMIP streams, retry/pool/timeout state.
- invariants:
  - I1 Outbound TLS defaults to >= TLS 1.2 with certificate and hostname verification unless `insecure_skip_verification` is explicitly called. Enforced: `crates/kmipkit/src/transport/tls.rs` `TlsConfig::new`, `TlsTransport::connect`. A TLS session is reused only with the same settings, host, port and name, for five minutes from its whole handshake, and never with revocation lists. Enforced: `crates/kmipkit/src/transport/sessions.rs`.
  - I2 HTTP head parsing bounds line length (`MAX_LINE = 8 KiB`), header count (`MAX_HEADERS = 100`), rejects ambiguous framing, and enforces body/timeout limits. Enforced: `crates/kmipkit/src/transport/https.rs` `MAX_LINE`, `MAX_HEADERS`.
  - I3 Incoming server-to-client listener requires mTLS client verification unless `insecure_accept_anyone` is set and bounds the time of a handshake. Enforced: `crates/kmipkit/src/transport/listener.rs`.
  - I4 Secret wire buffers are held in `Zeroizing<Vec<u8>>` and redacted from logs/traces/errors; write operations are not auto-retried once sent. Enforced: `crates/kmipkit/src/secret.rs`, `crates/kmipkit/src/client/core.rs`.
- sinks: TLS verification config, socket I/O, response framing, retry dispatch, trace/log emission.

### S2 Wire codecs, KMIP protocol, and YAML profile parser
- paths: `crates/kmipkit/src/ttlv/**`, `crates/kmipkit/src/codec/**`, `crates/kmipkit/src/protocol/**`, `crates/kmipkit/src/profiles/**`, `crates/kmipkit/src/spec/**`, `crates/kmipkit/src/vendors/**`, `crates/kmipkit/src/secret.rs`, `crates/kmipkit/src/signing.rs`, `crates/kmipkit/src/lib.rs`, `crates/kmipkit/src/version.rs`
- reached by: P1, P2, P3, P5
- input: TTLV binary frames, JSON/XML KMIP documents, YAML server profile files, YAML vendor files.
- invariants:
  - I5 TTLV framing checks message length before allocation and enforces strict lengths, padding, UTF-8, and nesting depth (<= 128). Enforced: `crates/kmipkit/src/ttlv/decode.rs` `message_length`, `decode_with`.
  - I6 XML decoding rejects DTDs and checks depth and the attributes of an element (`MAX_ATTRIBUTES`) before full parsing. Enforced: `crates/kmipkit/src/codec/xml.rs` `decode_naming`, `MAX_ATTRIBUTES`.
  - I7 Profile YAML parsing enforces `MAX_BYTES = 64 KiB`, `MAX_DEPTH = 4`, `MAX_ROWS = 256`, refuses anchors/aliases/tags, and never alters TLS/credentials/endpoint. Enforced: `crates/kmipkit/src/profiles/format.rs` `parse`, `refuse_anchor_and_tag`.
  - I8 Secret-tagged fields use `Secret<...>` with `<redacted>` `Debug`, constant-time eq, and zeroize-on-drop; decode errors do not quote secret values. Enforced: `crates/kmipkit/src/secret.rs`, `crates/kmipkit/src/codec/describe.rs`.
- sinks: memory allocation, recursive decoding, protocol field validation, error formatting.

### S3 Envelope encryption and blind index
- paths: `crates/kmipkit/src/envelope.rs`, `crates/kmipkit/src/blind_index.rs`, `crates/kmipkit/src/byok.rs`, `crates/kmipkit/src/jws.rs`
- reached by: P2, P3, P5
- input: sealed envelopes (bytes/streams/files), AAD context, blind-index inputs, JWS/BYOK payloads.
- invariants:
  - I9 `Envelope::open` / `open_stream` / `open_file` enforces accepted KMS key allowlist (`accepted`) unless `accept_any_key` is set and checks key commitment in constant time before decrypting. Enforced: `crates/kmipkit/src/envelope.rs` `Envelope::accepted`, `Keys::check`.
  - I10 STREAM segment encryption authenticates segment counter, position, final-segment flag, header, and context; file output writes atomically to a 0600 temp file and removes on error. Enforced: `crates/kmipkit/src/envelope.rs` `Keys::nonce`, `Keys::open`, `Partial`.
  - I11 Reused and cached data keys enforce message, byte, and TTL bounds and are zeroized on eviction/clear. Enforced: `crates/kmipkit/src/envelope.rs` `Envelope::is_spent`, `Envelope::clear_data_keys`.
- sinks: OpenSSL AES-GCM/HKDF/HMAC calls, filesystem create/rename/chmod, key cache state.

### S4 C FFI boundaries (`kmipkit-ffi`, `kmipkit-agility-ffi`)
- paths: `crates/kmipkit-ffi/src/**`, `crates/kmipkit-agility-ffi/src/**`
- reached by: P2, P5
- input: C pointers, lengths, structs, callbacks, and KMIP responses converted back to C memory.
- invariants:
  - I12 No Rust panic crosses any `extern "C"` boundary (`catch_unwind` wrapper returns error status/null/0/false). Enforced: `crates/kmipkit-ffi/src/status.rs` `guard`, `guard_pointer`, `guard_value`, `guard_void`.
  - I13 Secret buffers allocated for C are zeroized before free; `unsafe_op_in_unsafe_fn` is denied. Enforced: `crates/kmipkit-ffi/src/memory.rs`, `[lints.rust]` of both `Cargo.toml`.
- sinks: raw pointer dereference, slice construction from C lengths, allocation/free, async completion callbacks.

### S5 Crypto-agility policy engine, signatures, store, and central server
- paths: `crates/kmipkit-agility/src/**`
- reached by: P1, P2, P3, P5
- input: YAML policies, signed policy envelopes, `clients.yaml`, central server mTLS push/pull messages, journal/state files.
- invariants:
  - I14 Signed policies are verified against configured `TrustedKey`s before parsing/activation. Enforced: `crates/kmipkit-agility/src/signature.rs` `verified`, `split`.
  - I15 Agility YAML parsing enforces `MAX_BYTES = 256 KiB` and `MAX_DEPTH = 5` and rejects unsafe YAML features. Enforced: `crates/kmipkit-agility/src/yaml.rs` `MAX_BYTES`, `MAX_DEPTH`.
  - I16 Central server uses mTLS listener with handshake/connection limits and persists monotonic policy serials/withdrawals in state journal. Enforced: `crates/kmipkit-agility/src/central.rs` `CentralBuilder::start`, `crates/kmipkit-agility/src/admin.rs` `read_journal`, `record`.
- sinks: signature verification, policy state transitions (deprecate/withdraw/rollback), filesystem reads/writes in policy/state dirs, network listener.

### S6 PKCS#11 module and OpenSSL provider
- paths: `crates/kmipkit-pkcs11/src/**`
- reached by: P2, P3, P5
- input: PKCS#11 C API calls (untrusted pointers/lengths/handles/concurrent threads), OpenSSL provider callbacks, key-address files.
- invariants:
  - I17 All PKCS#11 C pointers and caller-supplied buffer lengths are validated in `memory.rs` before dereferencing; panics are caught before returning to C. Enforced: `crates/kmipkit-pkcs11/src/memory.rs`, `crates/kmipkit-pkcs11/src/lib.rs`.
  - I18 OpenSSL provider key-address file parsing and signing logic use safe Rust without `unsafe`. Enforced: `crates/kmipkit-pkcs11/src/provider/file.rs`, `crates/kmipkit-pkcs11/src/provider/key.rs`.
- sinks: raw pointer reads/writes, global module lock/lifecycle, OpenSSL `OSSL_PARAM` memory writes, KMIP signing calls.

### S7 Kubernetes operator and CSI secrets provider
- paths: `crates/kmipkit-kubernetes/src/**`
- reached by: P2, P4, P5
- input: Kubernetes CRDs (`KmipConnection`, `KmipObject`, `KmipSyncedSecret`), Kubernetes Secrets, CSI gRPC Unix socket requests.
- invariants:
  - I19 Reconciled credentials and synced secret buffers are wiped after use and connections validate TLS specs via `kms::connect`. Enforced: `crates/kmipkit-kubernetes/src/operator.rs` `wipe`, `connection`, `crates/kmipkit-kubernetes/src/kms.rs` `connect`.
  - I20 CSI provider validates requested object entries before returning secret payloads over the CSI socket. Enforced: `crates/kmipkit-kubernetes/src/csi.rs` `entries`, `serve`.
- sinks: Kubernetes API secret reads/writes, cross-namespace Secret/CR lookups, CSI mount responses, KMIP key creation/destruction.

## Global invariants
- G1 `unsafe_code = "forbid"` is the workspace's rule (`kmipkit-agility`, `kmipkit-kubernetes` and the probe among others). `unsafe` is only in `kmipkit-ffi`, `kmipkit-agility-ffi`, `kmipkit-pkcs11` and one file of `kmipkit`, `crates/kmipkit/src/module.rs`: the crate has `unsafe_code = "deny"`, and `cargo xtask check` fails if a second file allows it. Enforced: `Cargo.toml` `[workspace.lints.rust]`, `crates/kmipkit/Cargo.toml` `[lints.rust]`.
- G2 No secret material (keys, passwords, plaintext) is emitted to logs, traces, previews, or error messages. Enforced: `crates/kmipkit/src/secret.rs`, `crates/kmipkit/src/codec/describe.rs`.
