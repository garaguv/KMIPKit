Added: python

- `CancelledWithAnswer`, an `asyncio.CancelledError` that has the answer that had come when the task of an
  `AsyncPool.wait_for` or an `AsyncPool.purge` was cancelled, in `answer`: the server gives the answer to a *Poll* once
  ([cancelling](../../docs/python/concurrency.md#cancelling)).
