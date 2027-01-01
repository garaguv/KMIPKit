Fixed: cli

- `kmipkit policy migrate` finds a key that may leave the server, where its recipe says `Sensitive: true` or
  `Extractable: false`: it said that every key was what its recipe says, and `Guard::migrate` replaced that key. Its
  reasons (`why`) are in the words of the library now, with the identifier of the key.
