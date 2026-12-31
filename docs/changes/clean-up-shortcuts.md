Changed: csharp

- Breaking: the interfaces `IShortcuts` and `IAsyncShortcuts` are gone, and so are the classes of extension methods
  `OperationShortcuts` and `KeyShortcuts`: every shortcut is a method of `Client` and of `AsyncPool`, and a call
  written `client.Check(id)` does not change. A program that took an `IShortcuts` takes a `Client`, or an interface of
  its own with what it uses. Write the type of a request, `client.Check(new CheckRequest { ... })`: with `new()`
  alone the compiler cannot tell it from an `Id`, as in `Get`.
- Silent: Breaking: a method of `Client` and of `AsyncPool` goes before an extension method of the program with the same
  name that takes the same: call yours by its class, `MyExtensions.CreateAesKeyFor(client, ...)`, or give it another
  name.
