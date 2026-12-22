# Changelog: `kmipkit-agility-ffi`

All notable changes to the C library of crypto-agility, `kmipkit_agility_c`
(`crates/kmipkit-agility-ffi`), are written here. The format is
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the version
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html) by
compatibility.

A change to the library adds a line under **Unreleased** in the same commit.

## [Unreleased]

### Added

- `kmip_agility_certificates` gives the certificates of a server as JSON and
  says which end within a time, and `kmip_agility_renew_certificate` renews
  one, with `kmip_agility_renewal` (docs/certificates.md). Neither needs a
  guard. For a program that sends the requests itself,
  `kmip_agility_certificates_start` and `kmip_agility_renewal_start`. A renewal
  may have a new problem, `KMIP_AGILITY_PROBLEM_NOT_AS_REPLACED`.
- The inventory says whether each key resists a quantum computer
  (`quantum_safe`), and `kmip_agility_inventory_export` writes it as CSV or
  as a CycloneDX 1.6 CBOM.

## [1.0.1] - 2026-12-18

### Fixed

- A push of the central server that comes late, after a refresh already read
  a newer version of the policy, no longer brings the older version back
  until the next push: the store asks the server again.

## [1.0.0] - 2026-12-17

The first release of the C library of crypto-agility, `kmipkit_agility_c`:
policies kept outside the program, applied to every request of a client before
it leaves ([what it is](https://github.com/garaguv/KMIPKit/blob/c-agility-v1.0.0/docs/agility.md), [in
C](https://github.com/garaguv/KMIPKit/blob/c-agility-v1.0.0/docs/c/agility.md)). The ABI is **1** (`KMIP_AGILITY_ABI_VERSION`). A
program links `kmipkit_c` 1.0.0 (ABI 1), or a newer one of that ABI, too.

### Added

- Policies (`kmip_agility_policy_*`), with signing and trusted keys, and the
  guard (`kmip_agility_guard_*`), which applies them through the request hook
  `kmip_agility_hook`, with its findings and its mark.
- Keys by recipe and by name: `kmip_agility_create_key`, `kmip_agility_key`,
  `kmip_agility_rotate`, `kmip_agility_rotate_if_due` and
  `kmip_agility_inventory`.
- Migration to another algorithm or length: `kmip_agility_migrate`,
  `kmip_agility_reencrypt`, `kmip_agility_sign_dual` and
  `kmip_agility_verify_dual`.
- The store (`kmip_agility_store_*`): policies from a folder, a KMIP server or
  a central server, kept up to date while the program runs.
- The central server (`kmip_agility_central_*`) and its commands
  `kmip_agility_validate`, `kmip_agility_deprecate` and `kmip_agility_restore`.
- Whether a KMS can make the keys of a policy, before it is published:
  `kmip_agility_policy_check`, `kmip_agility_central_check` and
  `kmip_agility_check_with_server`.
- `kmip_agility_guard_start`, `kmip_agility_steps_next` and
  `kmip_agility_steps_answer`: the same procedures a request at a time, for a
  binding or an asynchronous client.
- Archives for Linux (x86-64, arm64), macOS (arm64, x86-64) and Windows
  (x86-64), with the header, the shared and the static library and
  `kmipkit_agility.pc`.

[Unreleased]: https://github.com/garaguv/KMIPKit/compare/c-agility-v1.0.1...HEAD
[1.0.1]: https://github.com/garaguv/KMIPKit/releases/tag/c-agility-v1.0.1
[1.0.0]: https://github.com/garaguv/KMIPKit/releases/tag/c-agility-v1.0.0
