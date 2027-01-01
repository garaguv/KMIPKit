Changed: java, csharp

- Breaking: a request already made is sent with `send` alone: `client.send(request)` in place of
  `client.activate(request)` and of the same of every operation (`Send`, and `SendAsync` of a pool, in C#). They looked
  like `client.activate(id)`, which only prepares it for `.send()`, as before. `Operations`, `AsyncOperations`,
  `IOperations` and `IAsyncOperations` have that one method.
- Silent: Breaking: a class of the program that implements one of those four, and answered an operation in the method of
  that operation, compiles, and nobody calls that method: answer it in `send`.
