Changed: rust, c, java, csharp, cpp, python, go, node

- Breaking: a *Put* whose *Put Function* is *Replace* and that has no *Replaced Unique Identifier* is
  refused, written or read: KMIP says that it SHALL be there.
- Breaking: a *Seed Private Key* with neither *Seed* nor *Key* is refused, written or read: KMIP 3.0
  says that at least one of them SHALL be there.
- Breaking: a handler that puts *Application Namespace*, *Defaults Information*, *Protection Storage
  Masks* or *Credential Information* in its answer to the *Query* of a server has the server told
  *General Failure*: KMIP has them in the answer of a server alone. So does one whose extensions have a
  tag of KMIP and not of a vendor.
