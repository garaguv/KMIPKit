Changed: csharp, csharp-agility, csharp-aspnetcore

- Breaking: they need .NET 10. The versions before it have no security fixes from who makes them; 1.6 goes on working with
  .NET 8 and 9. `IsEncryptedWithKmip` needs EF Core 10.
- Silent: Breaking: Ctrl-C stops a probe, and cleans up, also if a handler of the program cancels the signal: the program
  goes on, and the result says `Stopped`. .NET 10 runs the last handler registered first, so the library cannot wait for
  what the program says. `SIGTERM` stops it as before, though .NET 10 raises no `ProcessExit` with it.
