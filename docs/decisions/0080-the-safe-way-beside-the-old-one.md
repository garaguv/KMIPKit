# 0080. The safe way beside the old one, until the next major version

**Status:** Superseded by [0084](0084-one-way-in-the-eight-languages.md) · 2026-12-27.
It was accepted on 2026-12-26 and no release followed it.

## Context

[What each language has](../languages.md) still had rows where a language did
less than the others: a batch that can be sent twice by mistake, a receipt that
is taken for one of another batch, a client that goes on working when its pool is
closed. The guides of 1.3.0 describe that behaviour, and in a minor version what
a guide says stays true.

## Decision

- **The safe way is a function or an option beside the old one**, and the guide
  and the examples teach the safe one. The old one stays as it was: `NewBatch` and
  `NewBatchOnce` in Go, `Batch(once=True)` in Python, `once: true` in Node.js,
  `kmip_batch_set_own_receipts` in C, `Pool::close` in Rust, `kmip_pool_close` in
  C and `Pool.CloseAll` in Go.
- **One type, not two.** What the safe way makes is the same `Batch` and the same
  `Pool`, so every other function takes it.
- **No second way where nobody would use it.** What can be had already with
  another setting keeps its mark, and its note says why.
- **What a guide does not say can be put right.** A longest wait of
  `Duration.ZERO` was 1 ms in Java, which no page said: it is no wait now.

## Consequences

- A program of 1.3.0 does the same with 1.5.0, but for the wait in Java above.
- Until the next major version there are two ways in some languages, and a reader may meet the old
  one in a program: its documentation says which is safer.
- 2.0.0 took away the last of the old ways: `close` of a pool, in Rust and in C, is `close_now`.
