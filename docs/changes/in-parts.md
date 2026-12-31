Added: rust, c, java, csharp, cpp, python, go, node

- Data in several requests, for what is not whole in memory: *Encrypt*, *Decrypt*, *Sign*, *Signature
  Verify*, *MAC*, *MAC Verify* and *Hash* take it in pieces of any length, with a client or without
  blocking. What comes back is checked, no part is sent twice, and the plaintext of a *Decrypt* says that it
  is not verified until the end ([data in several parts](../../docs/rust/cryptography.md#data-in-several-parts)).
