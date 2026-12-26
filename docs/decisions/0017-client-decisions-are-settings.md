# 0017. What the client decides has a default and a setting

**Status:** Accepted · 2026-12-08

## Context

A library that talks to a server makes decisions for the program that uses
it: how long to wait, whether to try again and how many times, how many
connections to keep. Some were settings already (the timeout, the number of
retries, the pool's size); others were constants in the code: how the wait
between retries grows and its maximum, which operations are sent again, how
long opening a connection may take, how long a pool makes a caller wait,
the oldest TLS accepted, the KMIP versions offered. A program whose needs
differed had to fork.

## Decision

- **Every decision that is the client's has a default that is reasonable
  for most programs, and a setting to change it.** Neither is optional: no
  setting without a default (the shortest program must work), no decision
  without a setting.
- **They are set on the builder, once**, never per call (the rule of
  [decision 0014](0014-connections-reconnect-retry-pool.md)), and mean the
  same for the synchronous client and the asynchronous one.
- **A default never changes what is safe.** `Retry::also` lets a program
  have more operations sent again; the library still sends again by default
  only what only reads.
- **What is not the client's to decide is not a setting**: what KMIP fixes,
  and the guards against a broken server that no program needs to tune.
  `docs/configuration.md` lists both sides.
- **The defaults are documented in one place**, `docs/configuration.md`,
  and tested (`tests/settings.rs`).

Added with this decision: `ClientBuilder::timeout`, `connect_timeout`,
`limits`, `versions` and `pool_wait`; `Retry::backoff`, `max_delay` and
`also`; `TlsConfig::connect_timeout` and `minimum_version`;
`Error::PoolTimeout`.

## Consequences

- New code that fixes a value must say which of the two kinds it is. If it
  is a decision of the client's, it comes with its setting, its default in
  `docs/configuration.md` and a test.
- `Retry` holds a list now and is no longer `Copy`.
- The limits of a response set on the builder reach the client too; before,
  only the transport knew them.
- The fields of the request header a program can say (1.4.0,
  `ClientBuilder::header_fields`) are settings of the connection that a call
  or a batch may change, unlike those above: they say something of one
  request, not of how the client works.
