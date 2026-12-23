# 0023. A listener can be closed and waits 5 minutes; every structure starts with its size; types that grow are non-exhaustive

**Status:** Accepted · 2026-12-09

## Context

Three things, found while preparing the first release, would have been
breaking changes after it:

- **A listener could not be stopped.** `accept` waited for as long as it
  took by default (`ListenerConfig::accept_timeout` was `None`). A program
  that wanted to stop serving had to connect to its own port, or wait for
  a server that might never come; `kmip_listener_free` required that no
  thread be in `kmip_listener_accept`, and the bindings' `close` waited
  for it. A wait with no end is a decision of the client's with no
  reasonable default, which [decision 0017](0017-client-decisions-are-settings.md)
  does not allow.
- **The C structures the library writes into had no size.** The requests
  and options a program gives start with `size` ([decision
  0019](0019-the-c-abi.md)), so a field can be added at their end without
  a new ABI. The responses, `kmip_buffer`, and the structures the library
  lends (`kmip_event`, `kmip_profile_entry`) did not: the library wrote
  them whole, so a field added to a response would have needed a new
  `KMIP_ABI_VERSION` ([decision 0021](0021-versions-and-releases.md)), and
  a response started from `{0}` could not be told from one started right.
  Four structures the program fills had no size either: `kmip_retry`,
  `kmip_vendor`, `kmip_transport` and `kmip_handler`, read whole.
- **Few Rust types were `#[non_exhaustive]`.** Only `Error`, `ErrorKind`
  and `Event` were ([decision 0015](0015-async-is-a-second-client.md),
  rule 4), so a new way for a transport to fail, a new TLS version or a new
  value of a KMIP enumeration would each have broken every `match`.

## Decision

- **A listener can be closed, and closing interrupts an accept.**
  `Listener::close` (`kmip_listener_close`, and `close` / `Close` in every
  binding; dropping or freeing it too) makes an `accept` that waits, in
  any thread, return within a few milliseconds with
  `transport::Error::ListenerClosed`, a new kind `ListenerClosed` (13, the
  next number, [decision 0018](0018-errors-have-a-kind-with-a-number.md))
  whose hint says "stop accepting". The listener looks every 10 ms, so the
  core stays without `unsafe`; the C library frees a listener only after
  the accept in progress has returned.
- **The accept timeout is 5 minutes by default**
  (`listener::DEFAULT_ACCEPT_TIMEOUT`), and stays a setting: any duration,
  or none (`accept_timeout(None)`; a negative `accept_timeout_ms` in C).
  A timeout is not a failure of the listener: every loop that serves, in
  the library's examples, guides and tests, treats it as "accept again",
  and its hint says so. The default is in `docs/configuration.md`, as
  decision 0017 asks.
- **Every structure a pointer is passed to starts with `size_t size`**:
  those the library writes into, as those it read already did: every
  response (`size`, then `owner`), `kmip_buffer`, and the lent
  `kmip_event` and `kmip_profile_entry`; and the four the program filled
  without one, `kmip_retry`, `kmip_vendor` (each element of a list of
  them, which the library steps through by that size) and the structures
  of functions `kmip_transport` and `kmip_handler`, each with its `_INIT`
  macro. Only the values held inside another structure (`kmip_bytes`,
  `kmip_id`, `kmip_data`, the lists) have none: they are part of the
  layout of the structure that holds them, which a size of their own
  would not change. A
  program starts a response or a buffer from its `_INIT` macro; the
  library writes only the fields that fit in `size`, and nothing past it;
  a size of 0, or one too small for what it must write, is
  `KMIP_STATUS_INVALID_ARGUMENT`, as for an input structure. A structure
  the library lends has its `size` set by the library. So a field can be
  added at the end of any of them without a new ABI number. The ABI number
  stays 1: no release has been made.
- **The public types that can foreseeably grow are `#[non_exhaustive]`**:
  the errors, the settings and their enums, `Version`, the transport's
  enums, the protocol's variants (credentials, objects, key material,
  attributes), `s2c`'s ends and replies, and every generated enumeration
  of the specification. Those whose shape is fixed (the payload structs
  generated from the specification, `KeyValue`, `Enumerated<T>`, `Ttlv`,
  `Received`, rows of generated tables) stay exhaustive, so a program can
  still build and destructure them. [docs/rust/stability.md](../rust/stability.md#how-the-interface-grows-without-breaking)
  lists both, with the reason for each.

This amends [0019](0019-the-c-abi.md) (the size is no longer only on what
the caller fills), [0021](0021-versions-and-releases.md) (a field added at
the end of any structure passed by pointer no longer bumps the ABI: of a
response, of a lent structure, of `kmip_retry`, `kmip_vendor`,
`kmip_transport` or `kmip_handler`), rule 4 of
[0015](0015-async-is-a-second-client.md) (more types than `Error` and
`Event`), and a consequence of [0022](0022-server-profiles-and-settings-precedence.md)
(a `codec::Naming` can no longer be written as a literal with
`..Naming::default()` outside the crate: it is made from
`Naming::default()` and changed field by field).

## Consequences

- Breaking changes, allowed before the first release and listed in each
  package's changelog: a program that relied on `accept` waiting forever
  sets `accept_timeout(None)`; a C program that started a response, a
  buffer, a retry, a vendor, a transport or a handler from `{0}` or a
  designated initialiser without `.size` starts it from its `_INIT` macro; a Rust `match` on one
  of the types above needs a `_` arm, and `Limits`, `Naming` and
  `codec::Error` are made from `default()` or `new`.
- A binding gives its native layer's responses and buffers their size (the
  generated layer does it for responses). An accept after close throws or
  returns the binding's form of `LISTENER_CLOSED` in Java, Python and Go
  alike.
- The 10 ms of polling costs a thread that waits a few wake-ups a second;
  a listener that must answer in less than that after a close is not a
  case the library serves.
- A static array of `kmip_vendor` cannot use the macro in each element,
  so each element sets `.size = sizeof(kmip_vendor)` itself; the library
  refuses a list whose elements do not all have the size of the first.

## Amended 2026-12-22: a field the library does not know is refused if it is set

A structure larger than the library's was read as far as the library knew it
and the rest ignored: a program that asked an older library for
`KMIP_TLS_1_3` at least in a listener got TLS 1.2 and no word of it. From
`kmipkit_c` 1.2.0 and `kmipkit_agility_c` 1.1.0 on, the C libraries refuse a structure they read (requests, options,
settings) if any byte past the fields they know is not zero, or if it says it
is larger than 64 KiB, with `KMIP_STATUS_INVALID_ARGUMENT`. Zero is still "not
given", so a program built with a newer header runs as before as long as it
does not use what is new. The structures of functions (`kmip_transport`,
`kmip_async_transport`, `kmip_handler`) and those the library writes into are
let be: a function the library never calls does no harm, and what is past its
fields there is not a request of the program's.

What follows for whoever adds a field: the bindings set it only when the
program gave it, and it leaves no padding without a name, whose bytes a C
program may not have set to zero. The libraries already released cannot be
changed: for a field whose loss would leave the program less protected, the
bindings look whether the library is of the release that brought it, and
refuse.
