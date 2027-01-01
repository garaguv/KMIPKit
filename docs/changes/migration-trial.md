Changed: rust-agility, c-agility, java-agility, csharp-agility, cpp-agility, python-agility, go-agility, node-agility, cli

- Breaking: a migration to Ed25519, Ed448, ML-DSA or SLH-DSA tries the new pair before it gets the name: it signs, and
  the server has to verify it. **The program needs to be allowed to *Sign* and *Signature Verify***; otherwise the
  migration stops with the problem "not tried", and the old key stays in use. Who may not sign turns it
  off. There are two new kinds of problem: "not tried" and "wrong answer". A pair with *Usage Limits*, or that an earlier
  call began to give the name to, gets it without a trial.
- A migration to an algorithm that this version of KMIP cannot write, as ML-DSA in KMIP 2.1, is refused before
  anything is sent, also if there is no such key.
