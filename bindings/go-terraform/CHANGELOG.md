# Changelog: `terraform-provider-kmip`

All notable changes to the Terraform provider, `kmipkit/kmip`
(`bindings/go-terraform`), are written here. The format is
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the version
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html) by
compatibility: of its resources, their arguments and what a plan does with
them.

Each change is written in a file of its own in `docs/changes`, in the same commit,
and a release gathers those files here, under its version and its date
([docs/releases.md](../../docs/releases.md#writing-down-a-change)).

## [Unreleased]

## [1.6.1] - 2026-12-30

### Added

- The setting `profile` takes `keytend-kmip-server 0.10.0` and `PyKMIP 0.11.0`
  ([profiles](../../docs/profiles.md#profiles)). They set nothing: those servers were measured and need nothing beyond
  KMIP, and a connection with one is the same as without it.

### Changed

- It brings the client of KMIPKit 1.6.1, which says why a server refused a request, and in which version, when it
  answers in one that the library does not speak ([the kinds of error](../../docs/diagnostics.md#error-kinds)).

## [1.6.0] - 2026-12-30

### Added

- `require_subject_alt_name = true`: the name of the server is looked for only in the *Subject
  Alternative Name* of its certificate, as RFC 9525 asks ([decision 0090](../../docs/decisions/0090-the-name-of-the-server.md)).
- The connections of the provider after the first offer the server the TLS session of an earlier one, and the
  handshake is shorter. `disable_tls_session_reuse = true` makes a whole handshake for
  every connection ([what is kept](../../docs/tls-recipes.md#reusing-sessions)).

### Changed

- Breaking: a name is not used if the server may have more objects with it than it gives: asked for the next,
  it gives the same ones again, and does not say how many there are. It was taken for all of them. The error
  says to give the Unique Identifier ([docs/terraform.md](../../docs/terraform.md#adopt-keys-that-exist)).
- The search of an object by its name is left after 20 minutes, or if the identifiers the server
  gives are more than 16 MiB together: the error says to give the Unique Identifier
  ([docs/terraform.md](../../docs/terraform.md#adopt-keys-that-exist)).

### Fixed

- An error of `key`, or of `KMIP_KEY`, says what is wrong and not what was written there, which may be
  the key itself.
- An identifier that is not a plain word is quoted in the warnings and the errors, with its control
  characters as escapes.
- An error that lists the objects with one name lists twenty at most.
- The resources and the data source work with a server of KMIP 3.0 that names its objects by a *Reference*
  ([docs/terraform.md](../../docs/terraform.md#adopt-keys-that-exist)). The states of earlier versions are read as they are.
- When the server says that it will make an object later, the error of the provider says that the object may be
  there, and how to adopt it.

## [1.5.1] - 2026-12-28

### Changed

- The OpenSSL inside the provider is 4.0.4. It was 3.6.3, whose line has
  no support since November 2026 ([what a program may notice](../../docs/upgrading-to-1.5.1.md)).
- A list of key exchange groups with one that the OpenSSL inside does not have is
  refused with the name of that group, and not with the whole list.

## [1.5.0] - 2026-12-27

### Added

- What TLS offers and accepts can be set: `minimum_tls_version`, `maximum_tls_version`,
  `cipher_list`, `cipher_suites`, `groups`, `signature_algorithms`, and `crl_file`, the revocation
  lists of the server's certificate; with their `KMIP_` variables too. A suite of TLS 1.3 that this
  OpenSSL does not have is refused by its name.
- The connection can have a PKCS#12 archive (`pkcs12`, `pkcs12_password`), the path of HTTPS (`https_path`),
  more time limits (`connect_timeout`, `exchange_timeout`), `connection = "per-request"` and the *Device*
  credential (`device_serial_number`, `device_password`, `device_identifier`, `network_identifier`,
  `machine_identifier`, `media_identifier`); with their `KMIP_` variables, and `KMIP_TIMEOUT` for `timeout`.
- A wrong setting of TLS is said before connecting, by its name: a file of `ca` or `crl_file` that
  is not what it has to be, or a name in a list that OpenSSL does not have.

### Changed

- Breaking: `port` over HTTPS is 5696 if it is not said. It was 9998: write 9998 for
  Cosmian KMS.
  KMIP's *Profiles* say 5696 for both, and 9998 is where Cosmian KMS has it.

## [1.3.1] - 2026-12-27

### Fixed

- The documentation of `id` says that it is the private key's only for `kmip_key_pair`.
- A *State* that the server gives and cannot be read is said with a warning, in the
  resources and in `kmip_object`: the object may have been revoked outside Terraform.
- When a server denies the destruction of an object over KMIP 3.0, the error says to try
  `kmip_version = "2.1"`: Utimaco ESKM 8.54.9 lets nobody deactivate over 3.0.
- `kmip_key_pair` looks at its public key as at the private one: a public key that was
  revoked, or whose *State* cannot be read, is said with a warning, and a custom attribute
  changed or removed only on the public key is a change to put back.
- A `profile` without a version is named in the error, and not as `""`.
- A PKCS#12 archive or an encrypted key that OpenSSL has no algorithm for, as with its FIPS
  provider, is an error that says so, with a hint of how to write it again: it said that the
  password could be wrong, or the passphrase (docs/fips.md).
- The SBOM writes the package URLs of Go modules in lower case, as their format says.
- The zip has `LICENSE-third-party.txt`: the licence of each Go module inside the program and
  the address of its source, as the Mozilla Public License 2.0 of HashiCorp's asks.

## [1.3.0] - 2026-12-24

The first release.

### Added

- The provider (docs/terraform.md), for Terraform and OpenTofu 1.11.1 and
  later and servers of KMIP 2.0, 2.1 and 3.0: the resources
  `kmip_symmetric_key`, `kmip_key_pair` and `kmip_secret_data`, with
  custom attributes, import by identifier and by name, and drift read from
  the server; the data source `kmip_object`. No key and no secret is in the
  state. `terraform destroy` revokes and destroys the object, for ever, with
  a warning in the plan; `skip_destroy = true` leaves it on the server. One
  file per platform with the C library and OpenSSL inside: Linux (x86-64
  and arm64, Alpine too), macOS (both) and Windows (x86-64).

[Unreleased]: https://github.com/garaguv/KMIPKit/compare/terraform-v1.6.1...HEAD
[1.6.1]: https://github.com/garaguv/KMIPKit/releases/tag/v1.6.1
[1.6.0]: https://github.com/garaguv/KMIPKit/releases/tag/v1.6.0
[1.5.1]: https://github.com/garaguv/KMIPKit/releases/tag/v1.5.1
[1.5.0]: https://github.com/garaguv/KMIPKit/releases/tag/v1.5.0
[1.3.1]: https://github.com/garaguv/KMIPKit/releases/tag/v1.4.0
[1.3.0]: https://github.com/garaguv/KMIPKit/releases/tag/terraform-v1.3.0
