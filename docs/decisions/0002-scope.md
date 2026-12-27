# 0002. Scope: a complete KMIP 2.0/2.1/3.0 client

**Status:** Accepted · 2026-12-07. Help in the editor is in scope since
[0046](0046-help-in-the-editor.md)

## Decision

KMIPKit is a **client** library. Its scope is:

- KMIP **2.0**, **2.1** and **3.0** (the 3.0 draft in the reference documents).
  KMIP 1.x is out of scope.
- **All** client-to-server operations, and **all** server-to-client operations
  (Discover Versions, Notify, Put, Query, Set Endpoint Role), the latter both on
  a role-reversed connection and through a listener for incoming connections.
- **TTLV, JSON and XML** encodings.
- **Raw TLS** (port 5696) and **HTTPS** transports.
- A **high-level, fluent API** as the primary interface, so users do not need to
  know KMIP internals.
- **Rust first.** The C ABI and the Java and Python bindings come after the Rust
  library is complete.

Out of scope: a KMIP server, a proxy, and IDE integrations.

No conformance profile is targeted up front; once the operations are complete,
the library will be tested against the KMIP profiles to state which it meets.
