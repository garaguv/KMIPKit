Fixed: probe

- The cleanup reads every page of what *Locate* gives for a name, and touches nothing if the server may have more
  objects with it than it gives ([docs/probe.md](../../docs/probe.md)).
