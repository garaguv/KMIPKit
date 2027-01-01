Added: rust, c, java, csharp, cpp, python, go, node

- Rotating a key, or a pair by its private key, in one call and without a policy (`rotate_key`, `rotateKey`, `RotateKey`,
  `kmip_rotate_key`; also over an asynchronous pool). It refuses before anything changes what cannot be rotated, also a key or a
  pair that was replaced already, by the *Replacement Object Link* of either key, sends the
  *Re-key* once, leaves the new key *Active*, and says both keys, their states and what is not as it should be
  ([how](../../docs/shortcuts.md#rotating-a-key-or-a-pair-in-one-call)).
