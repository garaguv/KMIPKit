Added: rust, c, java, csharp, cpp, python, go, node

- A key, or a pair, of one kind in one call, with the usage that its purpose needs and
  nothing else: AES to encrypt or to wrap, HMAC, RSA, elliptic curves, and by their name
  alone Ed25519, Ed448, X25519, X448, ML-DSA, SLH-DSA, ML-KEM and its hybrids. A length
  or a curve that is not right is refused before anything is sent
  ([shortcuts](../../docs/shortcuts.md#what-the-shortcuts-fill)).
- `active` in *Create*, *Create Key Pair* and *Register*: the object is *Active* in that
  one request, without an *Activate*. A server may refuse the date it sends.
- A usage or an *Activation Date* said twice of a new object is sent once: the last one
  takes the place of the one there was.
