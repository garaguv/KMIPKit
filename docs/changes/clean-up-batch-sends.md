Changed: python, go, node

- Breaking: a batch is sent with its own `send`: `batch.send()` in Python and in Node.js, in place of
  `client.send_batch(batch)` and of `client.sendBatch(batch)`, and `batch.Send(ctx)` in Go, in place of
  `client.SendBatch(ctx, batch)`. That of an asynchronous pool is sent in the same way, and in Node.js takes its
  signal: `batch.send({ signal })`.
- Breaking: in Python, the batch of an asynchronous pool is an `AsyncBatch`: `pool.batch()`, or `AsyncBatch(pool, ...)`
  in place of `Batch(pool, ...)`.
