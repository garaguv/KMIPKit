Added: rust, c, java, csharp, cpp, python, go, node

- A key or a certificate registered as a file has it, in PEM or DER, with the attributes
  that KMIP requires of a *Register*: symmetric keys from their bytes, private keys,
  encrypted or not, public keys and X.509 certificates. An encrypted key without its
  passphrase, and an algorithm that is not known, are errors, and nothing is sent
  ([shortcuts](../../docs/shortcuts.md#what-the-shortcuts-fill)).
- The certificate, the certificate request, the public key or the private one that a server
  gives, written in PEM or DER.
