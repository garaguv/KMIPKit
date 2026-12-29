Added: csharp, python, go, node

- The opening of an asynchronous pool can be ended: with the token of `OpenAsync` in C#,
  by cancelling the task of `AsyncPool.connect` in Python, with the context of
  `NewAsyncPoolContext` in Go and with a `signal` in Node.js.
