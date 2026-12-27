# Changelog: `kmipkit-cli`

All notable changes to the crate `kmipkit-cli` (`crates/kmipkit-cli`), whose
program is `kmipkit`, are written here. The format is
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the version
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html) by
compatibility: of the program, its options, its exit status and the shapes of
its `--json`, which scripts depend on.

A change to the crate adds a line under **Unreleased** in the same commit.

## [Unreleased]

### Added

- `kmipkit inventory`: the keys of the server, compared with no policies, as text, JSON,
  CSV or a CycloneDX CBOM (`--format`). `kmipkit policy inventory PATH` compares them
  with policies, as before.
- `--certificates`, with `--format cbom`, of `kmipkit inventory` and of
  `kmipkit policy inventory`: the CBOM has the certificates of the server too (docs/cli.md).
- The JSON of `kmipkit certificate expiring` has the `signature_algorithm`,
  `key_algorithm` and `key_length` of each certificate.
- What TLS offers and accepts can be set: `--minimum-tls-version`, `--maximum-tls-version`,
  `--cipher-list`, `--cipher-suites`, `--groups`, `--signature-algorithms`, and `--crl-file`, the
  revocation lists of the server's certificate; with their `KMIP_` variables and in the
  configuration file (docs/cli.md).
- `kmipkit config check` says the version, the cipher suite and the group TLS agreed on; `tls`
  with `--json`.
- The connection can have an encrypted key (`key-passphrase-file`), a PKCS#12 archive (`pkcs12`,
  `pkcs12-password-file`), the path of HTTPS (`https-path`), the time limits (`timeout`,
  `connect-timeout`, `exchange-timeout`), a connection for each request (`connection: per-request`) and the
  *Device* credential (`device-serial-number`, `device-password-file`, `device-identifier`,
  `network-identifier`, `machine-identifier`, `media-identifier`): as flags, as `KMIP_` variables
  and in the configuration file. `KMIP_KEY_PASSPHRASE`, `KMIP_PKCS12_PASSWORD` and `KMIP_DEVICE_PASSWORD`
  have the secrets themselves (docs/cli.md).

### Changed

- `timeout` of the configuration file, which was for the PKCS#11 module alone, is of the command line
  too: in a file that both read, what was written for the module now bounds the command line.
- A wrong setting of TLS is said before connecting, by the name it was given with: `--ca`,
  `KMIP_CRL_FILE`, or that of the configuration file. A wrong file was said without its option (docs/cli.md).
- Breaking: over HTTPS the port is 5696 if it is not said, as over TLS. It was 9998: for
  Cosmian KMS write `--port 9998`, `KMIP_PORT=9998` or `port: 9998`.
  KMIP's *Profiles* say 5696 for both, and 9998 is where Cosmian KMS has it.

### Fixed

- A transfer that goes on says that an object it had moved is destroyed in the target, and
  does not make it again, also if the target keeps the record of what is destroyed, as KMIP
  2.1 §6.1.15 says. It read that record as an object that is there.
- Envelope encryption tells the server the *Tag Length* and the *IV Length* of
  AES-GCM each time it wraps or unwraps a data key, as KMIP 2.1 §4.16 says. A server that
  held to it refused the request. What was sealed before opens as before.
- In JSON and XML, the program also reads the name of a tag that differs from
  KMIP's only in underscores or in upper and lower case, and the name of a value in any case.
  Cosmian KMS writes `CertificateSubjectCn` for `CertificateSubjectCN`, and the whole answer
  about a certificate was refused. What is written does not change ([docs/profiles.md](../../docs/profiles.md#how-a-response-is-read)).
- A transfer of keys to a server that does not find by *Alternative Name* asks each object
  of the target only for that attribute, and asks for all of them only if no object gives one.
  An object whose answer cannot be read no longer stops the transfer of the others: a note of
  the report says how many there are
  ([docs/transfer.md](../../docs/transfer.md#stopping-and-going-on)).
- `kmipkit rewrap-all` with the same PATH twice moves, and counts, each of its files once.
- `kmipkit decrypt --show --json`, without `--out`, is wrong usage (exit status 2): it
  printed the plaintext as it is, which is not JSON. And with both `--show` and `--out`,
  where the plaintext goes only to the file, a line on standard error says so.
- `kmipkit run` with `kmip@ID` does not refuse a secret for a *Name* that cannot be read,
  which a server that sends more than it is asked for gives: the *Name* is not used then.
- `kmipkit config check --json` says `file`, not `flag`, when `insecure` comes from the
  configuration file.
- The text of `kmipkit policy inventory` writes a line break in the name of a key as `\n`:
  a name could look like the line of another key.
- The `serial` of the policies for NIST SP 800-57 and PCI DSS is 2. What they refuse has changed
  since 1.3.0, and a store that asks for signed policies takes a new version only with a higher
  serial.
- `kmipkit key create` and `kmipkit key import` with an algorithm of key pairs that they do
  not make (`Ed25519`, `ML-DSA-65`) are wrong usage (exit status 2). They asked the server
  for a symmetric key of it.
- The policies for NIST SP 800-57 and PCI DSS refuse new DSA keys: FIPS 186-5 no longer
  approves DSA to sign (docs/agility/packs.md).

## [1.3.0] - 2026-12-24

### Added

- `kmipkit transfer NAME --to-server SERVER --journal FILE`: moves the keys and
  other objects of a KMIP server to another, wrapped on the way, with a rehearsal
  (`--dry-run`), a run that can be stopped, a report and the table of old and
  new identifiers (docs/transfer.md). Of the real servers, it has run on Cosmian KMS and Utimaco ESKM.
- `kmipkit --version`, and `-V`.
- `kmipkit key byok ID --cloud aws|azure|google --wrapping-key FILE --out FILE`:
  the file that AWS KMS, Azure Key Vault or Google Cloud KMS imports, with the key
  wrapped by the server (docs/byok.md).
- `kmipkit certificate expiring --within DAYS`: the certificates of the server
  that end soon, by the date in each one; exit status 3 if one does, 1 if none
  does but one could not be read. `kmipkit certificate renew ID` has one issued
  again, for the same key pair or for another (docs/certificates.md).
- `kmipkit run -- PROGRAM [ARGUMENT...]`: runs a program with the secrets its
  environment names. A variable whose value is `kmip@name=NAME`, or `kmip@ID`,
  gets the value of that object of the KMS; if one cannot be read the program does
  not run (docs/cli.md).
- The archives of the release carry the policies for standards in `policies/`:
  PCI DSS v4.0.1, NIST SP 800-57 Part 1 Rev. 5, CNSA 2.0 and Spain's ENS, to
  copy and start from (docs/agility/packs.md). They are not a certification.
- The configuration file may have `pool` and `timeout`, which are for the PKCS#11
  module that reads it too (docs/pkcs11.md) and do nothing here.

### Fixed

- The configuration file: ` #` inside a value in quotes is part of it, not a comment. A
  quote that is not closed, or text after it, is an error.
- `kmipkit key list` reads every page of a server that gives fewer at a time than
  `--limit` (Utimaco ESKM gives 1000). If there are more than it shows it says so, and
  `--json` has `"more"`.
- `password-file` without `username` is an error: it was ignored.
- The password read from the terminal or a file is erased from memory after use.
- `key create --name NAME` of a key pair calls the private key NAME and the public key
  NAME-public. Both had the same name, which KMIP does not allow, and a server that
  holds to it refused the pair (Utimaco ESKM 8.54.9, `NOT_UNIQUE`).
- A configuration file without `default:` uses the server called `default`, as the
  PKCS#11 module does with the same file; `kmipkit` said that there was no server.
- `key create --algorithm EC`, `ECDSA` or `ECDH` of 256, 384 or 521 bits says the curve
  too: P-256, P-384 or P-521. With the length alone the server chose it, and
  Cosmian KMS 5.30.0 made a Curve25519 pair, which cannot sign.
- `--policy`, `policy check` and `policy inventory`: a policy judged a key that
  comes wrapped (*Register*, *Import*) by the algorithm of the key that wraps it
  too, if its *Key Wrapping Data* names one: a rule that allows only AES keys
  refused an AES key wrapped with RSA. Now a rule with `operations` or
  `object_types`, the `when` of any rule and a `fill` look at the algorithm of
  the key only. A rule with neither still looks at both
  ([docs/agility/policy-format.md](../../docs/agility/policy-format.md#where-a-field-is-looked-for)).
- On Windows, sealing, opening or rewrapping a file does not fail at once if
  another program (a reader, a backup, an antivirus) has the file it replaces
  open: the replacing is tried for a second. After that it fails and leaves
  the file as it was.
- `policy inventory` of a server that gives other identifiers with each page of a
  *Locate* never ended. More than 1,048,576 objects of one type are now an error.

## [1.2.0] - 2026-12-23

### Added

- `policy inventory --format text|json|csv|cbom` writes the inventory as CSV or
  as a CycloneDX 1.6 CBOM; each key says whether it resists a quantum computer
  (`quantum_safe` in the JSON).
- `kmipkit rewrap-all PATH... --from OLD --to NEW`: after a rotation of the
  KMS key, moves every sealed file of the paths (folders walked) to the new
  key in place. It reads the header of every file, every time: a stopped run
  goes on when it is run again, and one more run proves that nothing is left
  before the old key is destroyed. A file that fails and a link that is not
  followed are reported, and the exit status is then 1. The unfinished file
  a stopped run may leave (`.NAME.kmipkit-....tmp`) is not taken for one of
  the folder.

### Fixed

- `kmipkit key revoke` with a reason that is not a compromise (`superseded`,
  `cessation`...) sends *Deactivate* to a server of KMIP 3.0, and the key is
  left *Deactivated*. It sent *Revoke*, which in 3.0 makes a key *Compromised*
  whatever the reason is, and that cannot be undone. The answer says the state
  the key is left in, and `--json` has it as `state`.
- `--json` writes the control characters U+007F to U+009F of a name as
  `\u007f`: they reached the terminal as they were.
- `kmipkit rewrap FILE` keeps the permissions, the owner and the group of the
  file (on Unix), or fails and leaves it as it was if the system does not let
  whoever runs it: run it as root or as the owner. If FILE is a link, the
  file it points to is rewrapped; the link was replaced by a file before.

## [1.1.0] - 2026-12-18

### Added

- The program `kmipkit`, for administrators and scripts (docs/cli.md):
  `info`, `config check`, `key create|list|show|activate|revoke|destroy|rotate|export|import`,
  `encrypt`, `decrypt`, `rewrap` and `inspect` of files with envelope
  encryption, `policy validate|check|inventory|rotate` and `--policy` on every
  command, and `completions`. The connection from flags, `KMIP_...` variables
  and a configuration file of named servers, in that order; a password only
  from `KMIP_PASSWORD`, a file only its owner reads, or asked without echo.
  Output for people or `--json`; exit status 0, 1, 2 or 3.

[Unreleased]: https://github.com/garaguv/KMIPKit/compare/cli-v1.3.0...HEAD
[1.3.0]: https://github.com/garaguv/KMIPKit/releases/tag/cli-v1.3.0
[1.2.0]: https://github.com/garaguv/KMIPKit/releases/tag/cli-v1.2.0
[1.1.0]: https://github.com/garaguv/KMIPKit/releases/tag/cli-v1.1.0
