# Changelog: KMIPKit for VS Code

All notable changes to the extension `kmipkit.kmipkit` (`ides/vscode`) are
written here. The format is
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the version
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html) by
compatibility: of its settings and its commands.

Each change is written in a file of its own in `docs/changes`, in the same commit,
and a release gathers those files here, under its version and its date
([docs/releases.md](../../docs/releases.md#writing-down-a-change)).

## [Unreleased]

## [1.6.0] - 2026-12-29

### Added

- The settings `disable-tls-session-reuse` and `require-subject-alt-name`, in the command line's configuration file.
- The setting `remember-labels` of the PKCS#11 module, in the command line's configuration file.
- The schema of the configuration file of `kmipkit` knows `credential-file`, `setting` and `retry`.
- The schema of the configuration file of `kmipkit` knows `vendor` and `vendor-file`: the vendor whose tags and
  values are known by their names.
- The schema of the file with what a vendor's product adds to KMIP, for `*.kmip-vendor.yaml` and
  `vendors/<name>/vendor.yaml`: completion of its keys and of the names of KMIP, what each key is, and a mark
  on what is wrong ([the format](../../vendors/README.md)).
- The schema of the configuration file of `kmipkit` knows `find-timeout`, which is for the PKCS#11 module.

### Changed

- *Open a sealed file* asks for the KMS key that sealed it, and opens it only if it was that one. The
  command line of 1.6.0 needs it.
- The schema of the configuration file of `kmipkit` says that the settings of a server are for its `host`
  alone.
- The snippet that encrypts in C takes the whole `kmip_id` of the key, and not its text: a server
  of KMIP 3.0 may name it by a *Reference*, and take nothing else back.
- The snippet that encrypts says the *IV Length* too, which KMIP asks for with GCM as it does the
  *Tag Length*.

## [1.5.0] - 2026-12-27

### Added

- The settings of TLS of the command line's configuration file: `minimum-tls-version`,
  `maximum-tls-version`, `cipher-list`, `cipher-suites`, `groups`, `signature-algorithms` and
  `crl-file`.
- The rest of the connection in the same file: `key-passphrase-file`, `pkcs12`, `https-path`,
  the time limits, `connection`, the *Device* credential and `pool-wait`.

### Changed

- The snippet that encrypts says the *Tag Length*, which KMIP asks for with GCM.
- The help of `port` in the file of the command line says 5696 over HTTPS too, which is what
  the command line takes now.

## [1.2.1] - 2026-12-27

### Changed

- The snippet that encrypts asks the server to make the IV (*Random IV*): some
  servers refuse a request that neither gives an IV nor asks for one.
- The snippets that encrypt in Rust, C++ and C# are as the examples are now: an answer
  that leaves out the data, the IV or the tag is an error and not a crash.

### Fixed

- The C++ snippet that encrypts did not give the tag back to decrypt, and a server
  refuses GCM without it.

## [1.2.0] - 2026-12-24

### Added

- Snippets for TypeScript and JavaScript, with `kmipkit` for Node.js.
- The schema of the configuration file of `kmipkit` knows `pool` and `timeout`, which
  are for the PKCS#11 module.

## [1.1.0] - 2026-12-18

### Added

- The extension (docs/editors.md): the JSON Schemas of policies, server
  profiles and the configuration file of `kmipkit`, for the YAML extension
  of Red Hat; snippets for Rust, C, C++, Java, C#, Python, Go and YAML;
  commands that validate a policy (also on save, its problems in the file),
  check it against the server, take the inventory of the keys, seal and open
  a file and test the connection, with the tool `kmipkit`; the settings
  `kmipkit.path`, `kmipkit.server`, `kmipkit.config` and
  `kmipkit.validateOnSave`. Nothing runs in a workspace that is not trusted.

[Unreleased]: https://github.com/garaguv/KMIPKit/compare/vscode-v1.6.0...HEAD
[1.6.0]: https://github.com/garaguv/KMIPKit/releases/tag/v1.6.0
[1.5.0]: https://github.com/garaguv/KMIPKit/releases/tag/v1.5.0
[1.2.1]: https://github.com/garaguv/KMIPKit/releases/tag/v1.4.0
[1.2.0]: https://github.com/garaguv/KMIPKit/releases/tag/vscode-v1.2.0
[1.1.0]: https://github.com/garaguv/KMIPKit/releases/tag/vscode-v1.1.0
