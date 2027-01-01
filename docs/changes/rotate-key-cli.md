Changed: cli

- `kmipkit key rotate` reads the key before, and fails with nothing changed where the server decided until now: a key that
  is not *Active*, one that was replaced already (by its *Replacement Object Link*: rotate the new one), one whose
  *Protect Stop Date* or *Deactivation Date* has passed, an object that is neither a symmetric key nor the private key of
  a pair, a pair of which the server does not say the public key, and a server that does not say the *State*. A server
  that closes the connection after each answer needs `--connection per-request`. With `identifier_check` off, what a server
  takes in the place of an identifier, as a tag, is refused: give the identifier
  ([key rotate](../../docs/cli/key.md#kmipkit-key-rotate-id)).
- Silent: Breaking: after it, the new key is activated if the server did not: the user may need permission for *Activate*. What is not as it
  should be is said in lines `problem:` and in `problems` of `--json`, and the exit status is 1, and not 0, if the new key
  is not *Active* or is not known to be, has not the name, is not as the old one or has dates that have passed.
