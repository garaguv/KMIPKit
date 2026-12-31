Fixed: cli

- `kmipkit crypto encrypt`, `decrypt` and `reencrypt` with `--mode gcm` or `ctr` say the *IV Length*,
  which KMIP requires: a server that asks for it refused them. What 1.6.1 encrypted is opened and
  encrypted again as before.
- `kmipkit key export --wrapped-with` an RSA key writes no file if the server does not name the hash of
  the mask of OAEP: in KMIP that is SHA-1, and not the SHA-256 that was asked for.
- `kmipkit key create` says the state that the server gives the key: with an *Activation Date* that had
  passed it said *Pre-Active* of an *Active* one. If the server does not say it, neither does the
  command. `activated` in `--json` is that too, in every command that makes an object, and null if it
  is not known; and `--activate` of one that is *Active* already is no error.
- `kmipkit certificate import` says what *Register* requires of a certificate and it left out: its usage
  (*Verify*, or *Key Agreement* for a key that agrees), its length and type, and the algorithm and length
  of its key. What `--attribute` gives is sent instead.
