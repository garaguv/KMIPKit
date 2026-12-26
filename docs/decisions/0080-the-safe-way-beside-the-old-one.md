# 0080. The safe way beside the old one, until the next major version

**Status:** Accepted · 2026-12-26, from KMIPKit 1.5.0 on. Follows
[0070](0070-the-same-failure-in-every-language.md), and keeps what
[0021](0021-versions-and-releases.md) says of a minor version.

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

## For 2.0

- Go: `NewBatch` is what `NewBatchOnce` is, and `NewBatchOnce` goes. A batch of
  Python and Node.js is sent once without asking.
- C: a receipt always says which batch it is of.
- Go: `Pool.Close` closes the clients the pool lent, and `CloseAll` goes.
- Go: `ValidateRequest` and `PreviewRequest` of a `Pool` need no connection, and
  the error of an ended context is always an `*Error`.
- Python and Go: a length that is not there is `None` or `nil`, and a 0 is a 0.
- Rust: `Pool::new` and `ClientBuilder::pool` refuse a size of zero.
- In every language but Rust, where it is so already: adding to a batch a request
  that the KMIP version of the connection does not have is refused at once, and
  not when the batch is sent.
- Python and Node.js: a time limit of zero for one call is refused, and one that
  is not given is null.
- C, C++, C#, Python, Go and Node.js: a longest wait of zero is no wait, and one
  that is not given is null.

Two marks stay in 2.0 too. In Rust, whoever cancels a request drops its future,
and there is nobody left to tell whether it had been sent. In Java, a
`CompletableFuture` is complete when `cancel` returns, before the library knows.

## Consequences

- A program of 1.3.0 does the same with 1.5.0, but for the wait in Java above.
- Until 2.0 there are two ways in some languages, and a reader may meet the old
  one in a program: its documentation says which is safer.
