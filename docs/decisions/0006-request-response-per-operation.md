# 0006. One Request and Response type per operation

**Status:** Accepted · 2026-12-07

## Decision

Each KMIP operation has its own file with an `XxxRequest` and an `XxxResponse`
type. Requests implement a common trait:

```rust,ignore
/// The payload of a request or of a response.
pub trait Payload: Sized {
    fn encode(&self, version: Version) -> Result<Vec<Ttlv>, Error>;
    fn decode(fields: &[Ttlv], version: Version) -> Result<Self, Error>;
}

/// A request payload.
pub trait Operation: Payload {
    const OPERATION: spec::Operation;
    type Response: Payload;
}
```

Requests and responses can both be written and read, so the same types serve
the client and the server side of the server-to-client operations (and the
fake server of the tests).

The payloads are declared as tables of fields (`payload!`, in
`protocol/layout.rs`), one line per row of the specification's table; the
macro writes the struct, its `Payload` implementation and its description
(`protocol::description`), which a program can ask for. A payload a table
cannot express is written by hand in the same file.

The fluent API in `client` is a thin layer that builds these request values.

## Rationale

- One file maps to one section of the specification, which makes review easy.
- Rust has no inheritance; a trait gives the shared behaviour, which is the
  idiomatic equivalent of the object-oriented design this mirrors.
- The same structure maps directly to Java (`CreateRequest implements
  Operation<CreateResponse>`) and Python classes in the future bindings.

## Consequences

- Each operation is written exactly once. The predecessor wrote each one three
  times (request enum, client shortcut, `_with_options` variant); that is not
  allowed here.
