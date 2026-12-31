Changed: csharp, csharp-agility, csharp-aspnetcore

- Breaking: they need .NET 10. The versions before it have no security fixes from who makes them; 1.6 goes on working with
  .NET 8 and 9. `IsEncryptedWithKmip` needs EF Core 10.
- Silent: Breaking: Ctrl-C and `SIGTERM` stop a probe, and clean up, also if a handler that the program registered before
  the run cancels the signal: the program goes on, and the result says `Stopped`. .NET 10 runs the last handler registered
  first, so the library cannot wait for what the program says. One registered during the run is still heeded.
