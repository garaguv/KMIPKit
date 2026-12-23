# Changelog of `kmipkit-agility` (Node.js)

What changed in the npm package `kmipkit-agility`, released as
`node-agility-vX.Y.Z`. The format is that of
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the versions
follow [Semantic Versioning](https://semver.org/) as
[docs/releases.md](../../docs/releases.md) says.

## [Unreleased]

### Added

- The first version of the package: everything the other packages of
  crypto-agility have at 1.3.0, for Node.js 22.13 or later. Policies, signed
  or not, applied by a guard to every request of a client or a pool; keys by
  recipe and by name, their rotation, their migration and the inventory, as
  CSV and as a CBOM; two signatures of two algorithms; stores that follow a
  folder, a KMS or a central server; and the central server itself.
- `certificates` gives the certificates of a server and says which end within
  a time (`InventoryCertificate.expiring`), and `renewCertificate` renews
  one, for the same key pair or for another (docs/certificates.md). Neither
  needs a `Guard`. They need `kmipkit_agility_c` 1.2.0, which the package has inside.
- `Policy.checkAnswer` gives the report of `check` from the answer to a *Query* of
  `Policy.CHECK_ASKS` that the program sent itself, with `sendRaw` of an `AsyncPool`
  for example.
- `RENEWING_SUFFIX`: what is added to the name of a certificate while
  its renewal has a *Certify* make the new one.
