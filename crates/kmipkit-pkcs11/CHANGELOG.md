# Changelog: `kmipkit-pkcs11`

All notable changes to the PKCS#11 module of KMIPKit (`crates/kmipkit-pkcs11`) are
written here. The format is
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the version follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html) by compatibility: of the
configuration, of what the objects and their attributes are, and of the functions and
mechanisms.

A change to the module adds a line under **Unreleased** in the same commit.

## [Unreleased]

### Added

- The module (docs/pkcs11.md), PKCS#11 2.40, one file per platform (Linux and macOS on
  x86-64 and ARM64, Windows on x86-64) with OpenSSL inside. Each server of the
  configuration file of `kmipkit` is a token, first the one of its `default:` (without
  that line, the one called `default`). Private keys of RSA and of the curves
  P-256, P-384 and P-521 sign, with the hash made by the module's caller or not, and
  AES keys encrypt and decrypt with CBC and GCM, all of it in the KMS. Public keys and
  certificates are read. Each signature is verified before it is handed out. Nothing is
  made, changed or destroyed. `C_Logout` ends the operations that are on, if the token
  needs a PIN. A child of `fork` starts the module again, and its logs (`KMIPKIT_LOG`)
  never wait for a lock of the parent. It erases the configuration that the parent had
  read and the data of its operations, but not what the parent's open connections keep:
  the client's key and the password or PIN (docs/pkcs11.md, Safety).

[Unreleased]: https://github.com/garaguv/KMIPKit/tree/main/crates/kmipkit-pkcs11
