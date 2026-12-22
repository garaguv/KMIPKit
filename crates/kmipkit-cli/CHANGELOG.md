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
- `policy inventory --format text|json|csv|cbom` writes the inventory as CSV or
  as a CycloneDX 1.6 CBOM; each key says whether it resists a quantum computer
  (`quantum_safe` in the JSON).
- `kmipkit rewrap-all PATH... --from OLD --to NEW --journal FILE`: after a
  rotation of the KMS key, moves every sealed file of the paths (folders
  walked) to the new key in place. The journal lets a stopped run go on; a
  file that fails is reported, the others still move, and the exit status
  is then 1. The unfinished file a stopped run may leave
  (`.NAME.kmipkit-....tmp`) is not taken for one of the folder.
- The archives of the release carry the policies for standards in `policies/`:
  PCI DSS v4.0.1, NIST SP 800-57 Part 1 Rev. 5, CNSA 2.0 and Spain's ENS, to
  copy and start from (docs/agility/packs.md). They are not a certification.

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

[Unreleased]: https://github.com/garaguv/KMIPKit/compare/cli-v1.1.0...HEAD
[1.1.0]: https://github.com/garaguv/KMIPKit/releases/tag/cli-v1.1.0
