Added: rust, c, java, csharp, cpp, python, go, node

- Data encrypted and decrypted in one call with AES-GCM or ChaCha20-Poly1305: the server makes
  the nonce, and what comes back is what decrypting takes
  ([shortcuts](../../docs/shortcuts.md#what-programs-use-most)).
- An object by its name, with none, one and several told apart.
- An AES key derived from another with HKDF, or from a password with PBKDF2.
- A key read wrapped with another, and registered or imported so. `create_aes_key_for` makes the key to wrap with,
  and says how it wraps.
- A certificate for a certificate request (CSR) in PEM or DER.
- Whether a server is ready for post-quantum cryptography, as far as it says so, in plain words.
- The hint of a *Decrypt* that the server refuses for cryptography.
