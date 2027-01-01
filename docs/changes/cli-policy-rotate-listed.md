Fixed: cli

- `kmipkit policy rotate` and `kmipkit policy migrate` do not touch a key that they did not list: if the name passed to
  another key while it was confirmed, that other one was replaced, and `rotate` told the one of the list. Now neither
  is, and they say so, with exit status 1.
- `policy rotate` says the new public key of a pair too: `public_key` in `--json`.
