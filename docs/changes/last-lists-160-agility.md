Changed: rust-agility, c-agility, java-agility, csharp-agility, cpp-agility, python-agility, go-agility, node-agility

- Breaking: a key is found by its name only if it is known that no other key in use has it. If the server gives one and
  does not say how many there are (*Located Items*), it is asked for the next ones, with one *Locate* more; if
  it says that there are more and does not give them, or gives the same ones again, that is an error, and nothing is
  rotated ([docs/agility.md](../../docs/agility.md#the-key-in-use-by-its-name)).
- The policies of a KMIP server are read page after page, if it gives some at a time. If it does not give them all,
  or it cannot be known, they cannot be had, as before when it said so.
- An inventory asks a server that says how many objects there are for no page after the last one.
