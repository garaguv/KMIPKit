# Changelog: `kmipkit-agility`

All notable changes to the crate `kmipkit-agility` (`crates/kmipkit-agility`)
are written here. The format is
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the version
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html) by
compatibility.

A change to the crate adds a line under **Unreleased** in the same commit.

## [Unreleased]

### Added

- `certificates` reads the certificates of a server and says which end within a
  time (`InventoryCertificate::expiring`), and `renew_certificate` renews one:
  for the same key pair (*Re-certify*), or for a new one or with a PKCS#10
  request (*Certify*). The new certificate is compared with the old one before
  it takes its names, the old one is neither revoked nor destroyed, and a
  renewal that stopped goes on when it is called again. Neither needs a policy.
  Also `certificates_async`, `renew_certificate_async`, `Steps::certificates`,
  `Steps::renew_certificate` and the problem `NotAsReplaced` (docs/certificates.md).
- The inventory says whether each key resists a quantum computer
  (`InventoryKey::quantum_safe`), and `Inventory::csv` and `Inventory::cbom`
  write it as CSV and as a CycloneDX 1.6 CBOM.
- Policies for standards, to copy and start from: PCI DSS v4.0.1, NIST SP
  800-57 Part 1 Rev. 5, CNSA 2.0 and Spain's ENS. They are files of the
  repository (docs/agility/packs.md), not a call of the crate.

## [1.0.2] - 2026-12-18

### Fixed

- A push of the central server that comes late, after a refresh already read
  a newer version of the policy, no longer brings the older version back
  until the next push: the store asks the server again.

## [1.0.1] - 2026-12-17

### Fixed

- The feature `tokio` alone did not compile, for a reason of `kmipkit` 1.0.0, nor
  did docs.rs make the documentation of the crate: it asks for `kmipkit` 1.0.1.

## [1.0.0] - 2026-12-17

The first release of crypto-agility for KMIPKit: policies kept outside the
program, applied to every request of a client before it leaves ([what it
is](https://github.com/garaguv/KMIPKit/blob/rust-agility-v1.0.0/docs/agility.md), [in Rust](https://github.com/garaguv/KMIPKit/blob/rust-agility-v1.0.0/docs/rust/agility.md)). It needs
`kmipkit` 1.0.0. The format of a policy file is settled: a file with
`format: 1` is read the same way by every later version.

### Added

- `Policy`: a YAML file ([its format](https://github.com/garaguv/KMIPKit/blob/rust-agility-v1.0.0/docs/agility/policy-format.md),
  [samples](https://github.com/garaguv/KMIPKit/blob/rust-agility-v1.0.0/docs/agility/samples.md)) with **recipes**, how each kind of
  key is made, and **rules** on any field of any operation, by the names of the
  specification (`allow`, `deny`, `warn`, `require`, `fill`). It is read
  strictly and checked whole.
- `Guard`: a set of policies applied through the client's request hook, in
  `Mode::Enforce`, `Mode::Warn` or `Mode::Off` (the default). What it does is
  logged and given to `Guard::on_finding`.
- Keys by recipe and by name: `Guard::create_key`, `Guard::key`,
  `Guard::rotate` and `Guard::rotate_if_due` (`rotate_every` of the recipe),
  and `Guard::inventory`, which says under which policies each key was made and
  whether the rules would allow it today. The guard writes that mark in each
  object made under its policies. None of them destroys or revokes a key.
- Migration to another algorithm or length: `Guard::migrate`,
  `Guard::reencrypt`, and two signatures of two algorithms with
  `Guard::sign_dual` and `Guard::verify_dual`.
- `Store`: policies read from a folder, from *Opaque Objects* of a KMIP server
  or from a central server, kept up to date while the program runs, each new
  version checked before it is in force; a floor no policy can lower; and what
  to do when the policies cannot be had (`WhenUnavailable`).
- The central server of policies, `CentralServer` and the program
  `kmipkit-agility-server`: it speaks KMIP, gives each program the policies
  that `clients.yaml` assigns to the name of its certificate, pushes each new
  version, and keeps the history of what it published. Its commands `validate`,
  `deprecate`, `restore`, `status` and `check` are functions too.
- Signed policies, optional (`SigningKey`, `TrustedKey`,
  `StoreBuilder::signed_by`): an older version cannot come back.
- Whether a KMS can make the keys of a policy, before it is published:
  `Policy::check`, `Store::check_with` and `CentralServer::check`.
- With the feature `tokio`, the calls that send requests have an `_async` form.
  `Guard::steps` gives them a request at a time, for a client of another
  language.

[Unreleased]: https://github.com/garaguv/KMIPKit/compare/rust-agility-v1.0.2...HEAD
[1.0.2]: https://github.com/garaguv/KMIPKit/releases/tag/rust-agility-v1.0.2
[1.0.1]: https://github.com/garaguv/KMIPKit/releases/tag/rust-agility-v1.0.1
[1.0.0]: https://github.com/garaguv/KMIPKit/releases/tag/rust-agility-v1.0.0
