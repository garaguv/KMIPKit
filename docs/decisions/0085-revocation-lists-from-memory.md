# 0085. Revocation lists from memory, and the settings of TLS checked before connecting

**Status:** Accepted · 2026-12-27. Replaces point 6 of [0077](0077-revocation-of-the-servers-certificate.md). Adds to
[0008](0008-tls-with-openssl.md).

## Context

- [0077](0077-revocation-of-the-servers-certificate.md) took the revocation lists from a file and not from memory: the crate
  `openssl` has no safe call for it. A program that gets its settings from somewhere else than a disk (a Kubernetes *Secret*,
  a vault) had to write the lists to a temporary file. The authorities, the certificate and the key never needed one.
- Since then the library has one file with `unsafe`, for what that crate lacks
  ([0071](0071-envelope-suite-2.md#unsafe-in-the-library-in-one-file)). The newest `openssl`, 0.10.83, still has no safe call that
  adds a list to a store.
- A wrong file, passphrase or cipher was found only by connecting. The command line and the probe each gave their
  lists to OpenSSL on their own, to say it before.

## Decision

1. **`crl_pem`, beside `crl_file`**, as `ca_pem` is beside `ca_file`. The lists of both count.
2. **One more call in `crates/kmipkit/src/module.rs`: `X509_STORE_add_crl`.** The store takes a reference of its own to the list, and
   the list is freed by who read it. No other file has `unsafe`.
3. **One reader for the text and for the file.** Every list in it counts. One with no list, or with something in PEM that is not a
   list, is refused: to pass over it would be a check of revocation that nobody makes. OpenSSL's own reader of
   files passes over it.
4. **A list from memory does not change.** It is that of the client, or of the pool, while it lives. A file is still read again
   for each connection. A program whose lists change and that has no disk makes another client.
5. **The settings of TLS are checked by one function**, `TlsConfig::check`, with its name in each language. It does what a
   connection does before it opens the socket, with the same code, and keeps nothing. So it cannot say another thing than
   connecting.
6. **The error says which setting, as a value** (`transport::Error::Setting`, `kmip_error_values.setting`), when checking and when
   connecting. The word is the name of the field in C, the same in the eight languages, so that a program can point at the
   line of its own configuration. The words are in [one list](../tls-recipes.md#which-setting-is-wrong).

## What was considered and left out

- **A temporary file made by the library.** It would leave a file on the disk of a program that chose to have none.
- **A list as DER.** The authorities and the certificates are PEM too. `openssl crl -inform DER` converts it.
- **Checking the date of the lists, or whether there is one for each authority.** It needs the chain of the server, which only a
  connection has.

## Consequences

- `transport::Error::Configuration` is no longer the error of a wrong file or cipher in Rust: it is `Setting`. The kind of the error of
  the client is the same.
- Checking loads what a connection would load: with a private key that a provider of OpenSSL reads from a device, its module, which may
  open a session and log in. Nothing goes to the KMS.
