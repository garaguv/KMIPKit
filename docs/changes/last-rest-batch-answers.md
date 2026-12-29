Fixed: rust, c, java, csharp, cpp, python, go, node

- A request of a server that its version of KMIP does not have, such as a *Ping* in KMIP 2.0, is
  refused by itself with *Operation Not Supported*, and the others of its batch are answered as they
  went. The whole message was answered with one *General Failure*, also if some had been performed. So it was
  if the answer to one could not be written.
