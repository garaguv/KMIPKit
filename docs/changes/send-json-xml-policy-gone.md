Fixed: rust-agility, c-agility, java-agility, csharp-agility, python-agility, node-agility

- A store that follows a central server reads its list again when a policy is taken away while it reads it, also if
  the server says it with *Object Not Found*, which KMIP has since 2.0, and not only with *Item Not Found*.
  Before, that reading failed, and the policies were unavailable until the next.
