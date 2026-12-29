Changed: rust-agility, c-agility, java-agility, csharp-agility, cpp-agility, python-agility, go-agility, node-agility

- Breaking: signing with two keys and re-encrypting apply two more rules to the key in use, as
  verifying two signatures does: one that `require`s a field of the *Cryptographic Parameters*,
  with its `object_types`, `names` and `when`, and one on the algorithm, the length or the curve
  that the recipe does not say. In a guard that enforces, what neither the parameters nor the key
  say, or a key that could not be made now, is refused
  ([two signatures](../../docs/agility.md#two-signatures)).
- Breaking: verifying two signatures looks at the *Cryptographic Parameters* of the private key too,
  if the signature says none: those of the public key do not stand for them.
- Breaking: a rule on *Attribute Reference* is applied also where a request of KMIP 3.0 names the
  attribute with a text, as in what to wrap with a key.
- Breaking: what a program writes where the mark of the policies goes, and is not a mark, is the
  program's: the rules see it, and the object is not marked, which the guard reports
  ([the mark](../../docs/agility.md#which-policies-each-object-was-made-under)).
