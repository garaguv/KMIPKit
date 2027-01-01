Fixed: java

- What is chained to a future of an `AsyncPool` that is cancelled can wait for `AsyncPool.wasSent(future)` on the only
  thread of the executor of the pool: it waited for ever.
