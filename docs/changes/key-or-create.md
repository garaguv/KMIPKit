Added: rust-agility, c-agility, java-agility, csharp-agility, cpp-agility, python-agility, go-agility, node-agility

- "Get the key or create it" (`key_or_create`, `keyOrCreate`, `KeyOrCreate`,
  `kmip_agility_key_or_create`; also over an asynchronous pool and a request at a time): the *Active* key
  with a name, as the recipe says, or a new one if nobody has the name. The new key is *Active*, unlike that
  of `create_key`. It never activates, renames nor destroys what another made. On a server that repeats
  names, two programs at once may make two keys, and one of them is told: make its keys from one place.
- The error of several keys with the name has their identifiers.
