Changed: csharp

- Breaking: the interfaces `IShortcuts` and `IAsyncShortcuts` are gone, and so is the class of extension methods
  `OperationShortcuts`: every shortcut is a method of `Client` and of `AsyncPool`, and a call
  written `client.Check(id)` does not change. A program that took an `IShortcuts` takes a `Client`, or an interface of
  its own with what it uses.
- Silent: Breaking: a method of `Client` and of `AsyncPool` goes before an extension method of the program with the same
  name that takes the same: call yours by its class, `MyExtensions.CreateAesKey(client, ...)`, or give it another
  name.
