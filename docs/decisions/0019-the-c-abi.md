# 0019. The C ABI: a function per operation, generated from the Rust source

**Status:** Accepted · 2026-12-08. Amended by
[0028](0028-shortcuts-in-every-binding.md) (the fluent conveniences of
Rust in every binding, and in C those that fill more than their
arguments).

## Context

The library is to be used from other languages. The door every language
has is C: a shared library and a header. That door has to be decided once,
because Java and Python will be built on it and whatever it cannot do, they
cannot do.

Two things were asked of it. It must be **complete**: everything that can
be done in Rust can be done through it, with the same documentation,
examples and verification project. And it must stay **simple**: a C
programmer reads a header, not a framework.

The Rust API is fluent (`client.create_aes_key(256).name("k").send()`),
which C cannot express. There are 66 operations, with 299 fields between
their requests and responses, and they grow with each version of KMIP.
Three shapes were considered:

- *A handle per request*, with a setter per field and a getter per field
  of the response. About a thousand functions; every one is a call across
  the boundary and a line of header to keep true.
- *One generic function over a tree of items.* Complete in one function,
  but it is the wire format with another name: the caller must know which
  tag goes where, and nothing is checked until the server answers.
- *A function per operation that takes a structure*, the request, and
  fills another, the response.

## Decision

- **One function per operation, a structure in and a structure out.**
  `kmip_get(client, &request, &response, &error)`. The structures have the
  fields of the Rust payloads with the same names and the same
  documentation. A structure the caller fills begins with its size and is
  started from an `_INIT` macro: a field added later is zero, which always
  means "not given", for a program compiled before it existed.
- **A handle only where a structure cannot do**: a connection
  (`kmip_client`), a pool, a list of attributes, a batch, and an item of a
  message.
- **`kmip_item` is what makes it complete.** Any structure of KMIP can be
  built and read as a tree of items. A field whose type is a number, text,
  bytes, an identifier or an enumeration is a C field; a field that is a
  structure (*Cryptographic Parameters*, a managed object) is a pointer to
  an item. So no operation and no field is out of reach, and the header
  does not need a C structure for each of the hundred structures of the
  protocol. The same tree reads a vendor's extensions and converts between
  TTLV, JSON and XML.
- **The ABI adds no behaviour.** Each function converts what C gives into
  the types of `kmipkit`, calls it and converts the answer back. What KMIP
  says of a field (its tag, its type, the versions that have it) is decided
  in `kmipkit::protocol` and nowhere else: a C structure becomes the Rust
  payload, never a message.
- **Everything is generated from the Rust source** by `cargo xtask ffi`:
  the C structure of each payload and its conversion, from the payload's
  declaration; `kmipkit.h`, from the `extern "C"` functions and `repr(C)`
  structures of `crates/kmipkit-ffi` with their documentation;
  `kmipkit_constants.h`, from the tables of `spec/`. Nobody writes a
  header, so the header cannot say what the library does not do, and an
  operation added to the library is in the ABI the next time the command
  runs. CI fails if it was not run.
- **Errors are a status and an object.** Every function that can fail
  returns a `kmip_status` — the numbers of `ErrorKind` ([decision
  0018](0018-errors-have-a-kind-with-a-number.md)), plus two of the ABI's
  own: the caller gave something unusable, and the library panicked — and
  gives, to who asks, an object with the message, the hint and the server's
  *Result Reason*. No global state: nothing like `errno`.
- **Memory has one rule.** What the caller gives is read during the call
  and not kept; what the library gives belongs to an object the caller
  frees (a response and everything its fields point to with one
  `kmip_response_free`). What may hold a secret is erased when freed.
- **No panic crosses.** Every function catches it and returns
  `KMIP_STATUS_INTERNAL`.
- **Asynchronous use is a function called when the answer arrives.** C has
  no futures. `kmip_async_<operation>` returns once the request is read and
  calls a function of the caller, on a thread the pool owns, with the
  response. It is the asynchronous client of Rust ([decision
  0015](0015-async-is-a-second-client.md)) underneath: many requests in
  flight on one thread. The functions exist only if the library is built
  with the feature `async` (the default).
- **`unsafe` lives in one crate.** The workspace forbids it; a C ABI is
  made of it. `crates/kmipkit-ffi` is the only crate that allows it, every
  block says why it is sound, and the C tests run under the address and
  undefined-behaviour sanitizers.

## Consequences

- A C program, and a binding, has every operation with typed requests and
  responses, and the compiler checks the field names.
- The price of completeness through `kmip_item` is that a structure inside
  a request is built by tag (`kmip_item_add(parameters,
  kmip_item_enumeration(KMIP_TAG_BLOCK_CIPHER_MODE, ...))`). It is checked
  by the library before anything is sent, so a mistake is an error with a
  message, not a refusal of the server. Helpers for the commonest
  structures can be added without changing the shape.
- The fluent conveniences of Rust (`create_aes_key`) are not in C: they are
  sugar over the same requests, and each binding will offer its own in the
  idiom of its language.
- Attributes are given by tag and value, not through one function per
  attribute; the library checks each against the specification when the
  request is read.
- The generator reads Rust as `rustfmt` leaves it and understands only the
  shapes the crate uses. Something new (a type the ABI has no C form for)
  stops the generation with an error instead of guessing.
- The layout of the structures is part of the interface from the first
  release: fields are only added at the end. Until then it can change.
- A response is read by the library and written again as items for C. What
  the library accepts when reading and refuses when writing (a value of an
  enumeration that the version of the connection does not define) is written
  as it was received (`protocol::as_received`), so that C sees every
  response Rust sees. What C gives is checked as always.
- What a call of Rust adds to a request (the *Asynchronous Indicator*,
  fields of a vendor) is a `kmip_call` given to `kmip_send_with`; an
  attribute the library must not check (`Attribute::Other`) is given with
  `kmip_attributes_add_raw`. Both were found missing by writing the
  verification of a server in C (`verifications/runners/c`), which is what keeps
  the two interfaces equal.
- What is strict by default stays strict in C, and what Rust can relax C
  can relax the same way, asked for explicitly: `values_as_given` in a
  `kmip_call` (Rust's `Enumerated::Unknown`), `kmip_send_raw` (a response
  type that keeps the fields undecoded), `kmip_attributes_add_raw`.
- The library is installed with `make install` (headers, a shared library
  with a versioned name, the static one and a pkg-config file). The name a
  program looks for is only given to the library when it is built to be
  installed, so that the tests and the examples keep using the one in
  `target/` by its path.
- The header is valid C99 and C++11, and declares nothing of the
  asynchronous pool when `KMIP_NO_ASYNC` is defined, nor of the probe when
  `KMIP_NO_PROBE` is, for a library built without them. All are tested by
  compiling.
