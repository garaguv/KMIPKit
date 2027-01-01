Added: python

- `AnswerKept`, the `__cause__` of the `CancelledError` of an `AsyncPool.wait_for` or an `AsyncPool.purge` whose answer
  had come when its task was cancelled, has it in `answer`: the server gives the answer to a *Poll* once
  ([cancelling](../../docs/python/concurrency.md#cancelling)).
