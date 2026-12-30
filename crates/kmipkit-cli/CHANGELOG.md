# Changelog: `kmipkit-cli`

All notable changes to the crate `kmipkit-cli` (`crates/kmipkit-cli`), whose
program is `kmipkit`, are written here. The format is
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the version
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html) by
compatibility: of the program, its options, its exit status and the shapes of
its `--json`, which scripts depend on.

Each change is written in a file of its own in `docs/changes`, in the same commit,
and a release gathers those files here, under its version and its date
([docs/releases.md](../../docs/releases.md#writing-down-a-change)).

## [Unreleased]

## [1.6.1] - 2026-12-30

### Added

- The [profiles](../../docs/profiles.md#profiles) of keytend-kmip-server 0.10.0 and PyKMIP 0.11.0, for `--profile`.
  They set nothing: those servers were measured and need nothing beyond KMIP, and a connection with one is the same as
  without it. `kmipkit profile list` says it of each profile without settings.

### Fixed

- A refusal that a server answers in a version of KMIP that this library does not speak (1.x) is an error of the
  server, with its *Result Reason* and its text, and the message says the version: `refused (Invalid
  Message) in KMIP 1.4` ([the kinds of error](../../docs/diagnostics.md#error-kinds)). Before, it was an answer that is
  not valid, and it said neither. An answer in such a version that says that something was done is still not valid.
- Connecting to a server that refuses every version so, with *Invalid Message* or *Unsupported Protocol
  Version*, is the error of no version in common, as [the page](../../docs/versioning.md#which-version-a-connection-speaks) says.
- In JSON and XML, a message writes in hexadecimal a value of an enumeration, or a bit of a mask, that only a later
  version of KMIP defines: ML-KEM-512, of KMIP 3.0, is `0x00000039` in KMIP 2.1, where it has no name
  ([the setting](../../docs/configuration.md#server-compatibility)). Its name is still read. In JSON,
  a mask that has only such bits is still a number by default.
- `kmipkit send` tells the answer of a connection in JSON or XML as it does in TTLV
  ([any operation](../../docs/cli/send.md)). Before, with a *Request Payload*, a *Batch Item* or a message
  without header, the server did what was asked and the command ended with an error, without the answer.

## [1.6.0] - 2026-12-30

### Added

- `--require-subject-alt-name true`, a variable and a setting of the file too: the name of the server is looked for only in the *Subject
  Alternative Name* of its certificate, as RFC 9525 asks ([decision 0090](../../docs/decisions/0090-the-name-of-the-server.md)).
- The connections of a command after the first offer the server the TLS session of an earlier one, and the
  handshake is shorter. `--disable-tls-session-reuse true`, a variable and a setting of the file too, makes a whole handshake for
  every connection ([what is kept](../../docs/tls-recipes.md#reusing-sessions)).
- The configuration file can have `remember-labels`, a setting of the PKCS#11 module that the command line does
  nothing with.
- `--dry-run` in every command that changes something in the server: it shows the first request that would
  change it, without its secrets, and does not send it
  ([docs/cli.md](../../docs/cli.md#trying-it-first---dry-run)).
- `-` in the place of an identifier: `key show`, `activate`, `revoke`, `destroy` and `rotate` are done for
  each line of the standard input, as it is, over one connection
  ([docs/cli.md](../../docs/cli.md#identifiers-from-the-standard-input)).
- `--trace`: each message sent and received, as text without its secrets, on standard error.
- `kmipkit key --help` lists the commands that begin with `key`.
- `kmipkit send FILE`: any operation of KMIP or of a vendor, written in JSON, XML or TTLV: the payload of one,
  several in one message, or a whole message, sent as it is. It asks before what may not be undone, and
  tells the answer without its secrets, unless `--show` or `--out`
  ([docs/cli/send.md](../../docs/cli/send.md)).
- `kmipkit message show` and `message convert`: a message or any item of KMIP as text without its secrets,
  or in another encoding, without a server.
- `--vendor` and `--vendor-file` (`KMIP_VENDOR`, `KMIP_VENDOR_FILE`, `vendor`, `vendor-file`): the vendor whose
  tags and values are known by their names.
- What the library does and with which command, row by row
  ([docs/cli/coverage.md](../../docs/cli/coverage.md)).
- `kmipkit vendor check FILE`: all that is wrong in the file with what a vendor's product adds to
  KMIP, each with its line and an example of the right thing, without a server
  ([docs/cli/vendor.md](../../docs/cli/vendor.md#kmipkit-vendor-check-file)).
- `kmipkit attribute list`, `get`, `add`, `set`, `modify`, `delete` and `adjust`: the attributes of an object, one
  by one, of KMIP or of a vendor by its name, or from a file in JSON, XML or TTLV; `delete` asks first
  ([page](../../docs/cli/attribute.md)).
- `kmipkit key retire` revokes a key if it is *Active* and destroys it; `key obliterate` leaves no trace of an
  object (KMIP 3.0); `key archive` and `key recover`; `key check` asks whether a key may be used so, and ends
  with 3 if not; `key lease` and `key allocate` obtain a lease and units of its *Usage Limits* (the second asks first).
- `kmipkit key list`: `--type`, `--since`, `--until`, `--attribute`, `--archived`, `--offset`, and `--ids`, which prints
  only the identifiers, for a command that takes `-`.
- `kmipkit key revoke --compromised-at DATE`: when the compromise happened.
- `kmipkit key create` makes a pair of any algorithm KMIP has (`Ed25519`, `X25519`, `ML-DSA-65`, `ML-KEM-768`...),
  and gives a key any attribute with `--attribute`.
- `kmipkit key export` and `key import` with `--key-format`: PEM, DER or a *Key Format Type* of KMIP, private and public
  keys too, an encrypted one with `--passphrase-file`; and with `--wrapped-with`, a key that another of the server
  wraps on its way. `key export` gives the bytes of any object, and `key import` reads the standard input.
- `kmipkit key derive`: a new key out of one of the server, by any *Derivation Method*, *Encrypt* too with its
  `--mode` and `--iv`.
- `kmipkit secret create` and `secret import`, `opaque import`, `split-key create` and `split-key join`
  ([page](../../docs/cli/stored.md)).
- `kmipkit object backup` writes an object with all its attributes to a file, wrapped or not, and `object restore`
  puts it back.
- `kmipkit certificate import`, `certificate show`, `certificate issue` and `certificate validate`.
- `kmipkit crypto encrypt`, `decrypt`, `sign`, `verify`, `mac`, `mac-verify`, `hash`, `random` and `seed`: the
  server does it with its key, which never leaves it. The *Cryptographic Parameters* are options (`--mode`,
  `--padding`, `--hash`, `--algorithm`) or a file (`--parameters`), and `--part-size` sends a large file in parts.
  What is secret goes to a new file that only its owner can read, or to the terminal only with `--show`; a
  signature or a code that is not good ends with exit status 3.
- `kmipkit crypto encapsulate` and `decapsulate`: a shared secret that stays in the server (ML-KEM, KMIP 3.0).
- `kmipkit jwt sign`, a JSON Web Token signed by a key of the server, and `kmipkit jwt jwks`, the public keys as
  a JWK Set.
- `kmipkit constraints get` and `set`, `kmipkit defaults get` and `set`: what the server requires of the attributes
  of its objects, and what it gives to a new one, read, kept in a file and replaced
  ([page](../../docs/cli/administration.md)). What replaces them shows those there are, and asks first.
- `kmipkit session login`, `delegate` and `logout`: a ticket to authenticate with, for you or for somebody else, in
  a file that only its owner can read.
- `kmipkit user create`, `group create` and `credential create` (KMIP 3.0). They ask first.
- `kmipkit async list`, `poll`, `cancel` and `process`: the requests that a server answers later. `poll` ends with
  exit status 3 while there is no result.
- `kmipkit tape create-key`, `tape find` and `tape attributes`: the key of a tape made with its barcode and its KAD, as
  the *Tape Library Client* profile asks, and found by its KAD; and those attributes for any other command, without
  a server ([page](../../docs/cli/tape.md)).
- `kmipkit listen`: the requests that a server sends by itself, *Notify* and *Put*, over TLS or HTTPS, said as they
  come, and the objects kept in a folder ([page](../../docs/cli/listen.md)).
- `kmipkit profile list`, `show` and `check`, and `kmipkit probe`, which measures a server with the connection of
  `kmipkit` ([page](../../docs/cli/profile.md)).
- `kmipkit vendor list` and `show`: the vendors the library knows, and what each adds to KMIP, with its numbers.
- `kmipkit server ping` and `kmipkit server log`.
- `kmipkit info --all`: all that the server says of itself, each function of *Query*.
- `kmipkit config check --offline`: looks at the settings, the files of TLS and the key of the client without a
  connection.
- Settings of the connection, as an option, a variable and in the configuration file: `--credential-file`, a
  *Credential* of KMIP of any type, a ticket too; `--setting NAME=VALUE`, the settings of server compatibility one by
  one; and `--retry TIMES[,SECONDS]`, how many more times it is tried when the connection cannot be opened or is lost.
- `kmipkit policy sign` and `policy verify`: sign a policy with a private key, and tell whether a policy, or each
  one of a folder, is signed by a key you trust ([page](../../docs/cli/policy.md)).
- `kmipkit policy fetch`: the policies that a KMS or a central server keeps, checked, and written in a new
  folder for `--policy`.
- `kmipkit policy migrate`: a new key for every key that is not what its recipe says now, or for one with
  `--name` and `--recipe`. It says which and why, and asks first.
- `kmipkit policy server`: the central server of policies, with `validate`, `deprecate`, `restore`, `status` and
  `check` after it, as in `kmipkit-agility-server` ([page](../../docs/cli/central.md)).
- `--policy-mode warn`, beside `--policy`: what the policies do not allow is sent and said, with its rule, on standard
  error and in the `findings` of `--json`, and the exit status is 3. The default, `enforce`, refuses it, as before.
- `--trusted FILE`, once or more: the public keys, one of which has to have signed each policy, those of
  `--policy` and those of the commands that begin with `kmipkit policy`. One that none signed is
  refused ([docs/cli.md](../../docs/cli.md#--trusted-file-only-policies-that-a-key-signed)).
- The configuration file may have `find-timeout`, which is for the PKCS#11 module alone
  ([docs/pkcs11.md](../../docs/pkcs11.md#how-long-a-search-may-take)).
- `kmipkit crypto reencrypt`: data that an old key encrypted, under the key in use of a recipe, checked before
  they are written. Data without a tag, or of a key that no link of the server leads to, only with `--old-key`.
- `kmipkit blind-index create-key` and `kmipkit blind-index fingerprint`: the key of the fingerprints that find a
  row by an encrypted value, and those of the lines of a file.
  The key is of one column, `--context`, or of `--any-column`, and is opened with the KMS key `--key-id`, or with
  `--any-key`.
- `kmipkit policy sign-dual` and `policy verify-dual`: two signatures of the same data, with the keys of two recipes.
  To verify them it asks for the public keys, `--signed-by`, or for `--any-key`.

### Changed

- Breaking: `kmipkit rewrap` needs `--from ID`, the KMS key the file is sealed with, as `rewrap-all`
  does. A file that names another key is refused and left as it was
  ([docs/cli/envelope.md](../../docs/cli/envelope.md#kmipkit-rewrap-file)).
- Breaking: `kmipkit decrypt` needs `--key-id ID`, the KMS key that sealed the file, or `--any-key`,
  which opens it with the key it names, as before without either
  ([docs/cli/envelope.md](../../docs/cli/envelope.md#kmipkit-decrypt-file)).
- Breaking: what the configuration file says of a server is for the `host` of that server alone. If
  `--host` or `KMIP_HOST` says another, the server of `default:` is not used at all: neither its user name,
  password and certificates, nor its `ca`, `server-name` and `insecure`. If the server was named, with
  `--server` or `KMIP_SERVER`, it is wrong usage. A server without `host` is for any
  ([docs/cli.md](../../docs/cli.md#a-server-of-the-file-is-for-its-host)).
- Breaking: with `--server` and a server that has its own `password-file`, a `KMIP_PASSWORD` or a `KMIP_PASSWORD_FILE`
  that is set is wrong usage, and no password is sent; the same for `device-password-file` and `KMIP_DEVICE_PASSWORD` or
  `KMIP_DEVICE_PASSWORD_FILE`, and for `credential-file` and `KMIP_CREDENTIAL_FILE`.
  With `KMIP_SERVER` the variable wins, as before ([docs/cli.md](../../docs/cli.md#the-connection)).
- Breaking: the password is asked for on a terminal only once it does not show what is typed. If the terminal
  cannot hide it, and always on Windows, it is an error: give the password with `KMIP_PASSWORD` or
  `--password-file` ([docs/cli.md](../../docs/cli.md#the-connection)).
- Breaking: `-` is the standard input for `key show`, `activate`, `revoke`, `destroy` and `rotate`, which took it for an
  identifier, and for `key import`, which took it for the name of a file. Such a file is `./-`, and such an object is
  named by a line `-` of the standard input. `key revoke` and `key destroy` need `--yes` with it
  ([docs/cli.md](../../docs/cli.md#identifiers-from-the-standard-input)).
- Breaking: what `kmipkit policy check`, `policy inventory` and `policy rotate` send follows the policies they are given, as
  with `--policy`: a request that a rule refuses is not sent ([docs/cli/policy.md](../../docs/cli/policy.md)).
- Breaking: `kmipkit policy rotate` ends with exit status 1 if the server does not give all its keys, and says so, also in the
  `complete` of `--json`.
- Breaking: `kmipkit run` with `kmip@name=NAME` asks for every page of the objects with that name. If the
  server may have more of them than it gives, the program does not run
  ([docs/cli/run.md](../../docs/cli/run.md)).
- Breaking: `kmipkit key create --recipe` with `--algorithm`, `--length`, `--usage` or `--group` is wrong usage. They did
  nothing: the recipe says what the key is.
- Breaking: `kmipkit transfer --table` does not take the file of `--journal`, nor one that has only a part of the first line
  of a table. A table of an earlier run is replaced once the new one is whole.
- `kmipkit key create --algorithm DSA` without `--length` is wrong usage: it asked for 256 bits, which is no DSA key.
- The help of `kmipkit encrypt` and `kmipkit decrypt` says when to use `kmipkit crypto encrypt` and
  `kmipkit crypto decrypt`.
- `kmipkit key export --json` always has `key_hex`, null without `--show`.
- With a user name and a device, the user name goes first in each request, as in every language.
  KMIP gives the order no meaning.
- `kmipkit key list` takes identifiers of up to 64 MiB in all: more is an error
  ([docs/cli/key.md](../../docs/cli/key.md#kmipkit-key-list)).
- What reads every key or certificate of the server (`kmipkit inventory`, `kmipkit policy inventory`,
  `kmipkit policy rotate`, `kmipkit policy migrate` and `kmipkit certificate expiring`) takes an hour at most, or what
  `--time-limit SECONDS` says ([docs/cli/policy.md](../../docs/cli/policy.md#kmipkit-inventory)). If the server has not ended
  its list by then, it is an error; what was listed and not read yet has its error in its line.
- A transfer with no object chosen (an empty list, and in Go neither `Everything` nor `Only`) says
  so in the notes of its report ([moving keys](../../docs/transfer.md)). It moves nothing, as before.

### Fixed

- The text of what the library refuses in the middle of a command (a rotation, a migration, a
  re-encryption, a renewal, a dual signature) ends in `(the call had sent others before)`: the
  requests before it were sent.
- A text of the server or of a file (an identifier, a name, an error, what is wrong in a policy) stays on its
  line in the output of every command and in the question of `kmipkit policy rotate`: a line break in it
  is shown as `\n`, and a tab and the line separators of Unicode are escaped. Some commands did it already.
- An output that cannot be written, as on a full disk, ends with exit status 1. A reader that went away (`| head`) is still no
  failure.
- The error of an option that does not exist has the name of the option, and not its value.
- The commands that `kmipkit key create --activate` suggests when the key is not activated have its
  identifier only if it is of letters, digits and `-_.:`; if not, they say `ID`.

## [1.5.1] - 2026-12-28

### Changed

- The OpenSSL inside the archives for macOS and Windows is 4.0.4. It was 3.6.3, whose line has
  no support since November 2026 ([what a program may notice](../../docs/upgrading-to-1.5.1.md)).
- A list of key exchange groups with one that the OpenSSL in use does not have is
  refused with the name of that group, and not with the whole list.

### Fixed

- The archives for macOS and Windows have the licence of the OpenSSL inside,
  `LICENSE-OpenSSL.txt`. Those of the versions before, from 1.1.0 on, did not.

## [1.5.0] - 2026-12-27

### Added

- What TLS offers and accepts can be set: `--minimum-tls-version`, `--maximum-tls-version`,
  `--cipher-list`, `--cipher-suites`, `--groups`, `--signature-algorithms`, and `--crl-file`, the
  revocation lists of the server's certificate; with their `KMIP_` variables and in the
  configuration file (docs/cli.md). A suite of TLS 1.3 that this
  OpenSSL does not have is refused by its name.
- `kmipkit config check` says the version, the cipher suite and the group TLS agreed on; `tls`
  with `--json`.
- The connection can have an encrypted key (`key-passphrase-file`), a PKCS#12 archive (`pkcs12`,
  `pkcs12-password-file`), the path of HTTPS (`https-path`), the time limits (`timeout`,
  `connect-timeout`, `exchange-timeout`), a connection for each request (`connection: per-request`) and the
  *Device* credential (`device-serial-number`, `device-password-file`, `device-identifier`,
  `network-identifier`, `machine-identifier`, `media-identifier`): as flags, as `KMIP_` variables
  and in the configuration file. `KMIP_KEY_PASSPHRASE`, `KMIP_PKCS12_PASSWORD` and `KMIP_DEVICE_PASSWORD`
  have the secrets themselves (docs/cli.md).
- `kmipkit fips-state`: whether OpenSSL's FIPS module is in use by the command line, and which
  ([docs/fips.md](../../docs/fips.md#asking-the-library)).
- `kmipkit encrypt --suite 2`: a second way to encrypt what an envelope seals, whose nonces are made inside
  the cryptographic module of OpenSSL, for who has to work with a validated one. The
  default is still suite 1, and what is sealed with either opens with no setting.
  KMIPKit 1.4.0 and earlier do not read suite 2: update every program that reads
  first ([the two suites](../../docs/envelope.md#the-two-suites)).

### Changed

- `timeout` of the configuration file, which was for the PKCS#11 module alone, is of the command line
  too: in a file that both read, what was written for the module now bounds the command line.
- A wrong setting of TLS is said before connecting, by the name it was given with: `--ca`,
  `KMIP_CRL_FILE`, or that of the configuration file. A wrong file was said without its option (docs/cli.md).
- Breaking: over HTTPS the port is 5696 if it is not said, as over TLS. It was 9998: for
  Cosmian KMS write `--port 9998`, `KMIP_PORT=9998` or `port: 9998`.
  KMIP's *Profiles* say 5696 for both, and 9998 is where Cosmian KMS has it.
- The policies for CNSA 2.0, NIST SP 800-57 and PCI DSS of the archives (`policies/`) say what they
  were checked against on 2026-12-26, and have the next serial: 2 that for CNSA 2.0, and 3 the other
  two. **They refuse and report the same as in 1.4.0.** That for CNSA 2.0 now rests on two drafts of
  the NSA, and says that the edition of the NSA's FAQ, given before as 2.2, was not confirmed
  (docs/agility/packs/cnsa-2.0.md).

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
- `kmipkit decrypt` with an OpenSSL that cannot decrypt says so. It said that the data had been
  changed.
- When `encrypt`, `decrypt` or `rewrap-all` replaced a file and only writing the rename to the disk
  fails (Unix), the error says that the file was replaced. It said that it cannot be written.
- If OpenSSL fails to make a SHA-256 that tells one policy from another, the `policy` commands say
  so. The failure was ignored, and a new version could pass for the old one.

## [1.4.0] - 2026-12-27

### Added

- `kmipkit inventory`: the keys of the server, compared with no policies, as text, JSON,
  CSV or a CycloneDX CBOM (`--format`). `kmipkit policy inventory PATH` compares them
  with policies, as before.
- `--certificates`, with `--format cbom`, of `kmipkit inventory` and of
  `kmipkit policy inventory`: the CBOM has the certificates of the server too (docs/cli.md).
- The JSON of `kmipkit certificate expiring` has the `signature_algorithm`,
  `key_algorithm` and `key_length` of each certificate.

### Changed

- The policies for NIST SP 800-57 and PCI DSS of the archives (`policies/`) refuse new DSA
  keys: FIPS 186-5 approves DSA only to verify what was signed before. To register an old
  DSA public key, add DSA to your copy (docs/agility/packs.md).

### Fixed

- `kmipkit decrypt --show --json`, without `--out`, is wrong usage (exit status 2): it
  printed the plaintext as it is, which is not JSON. And with both `--show` and `--out`,
  where the plaintext goes only to the file, a line on standard error says so.
- `kmipkit run` with `kmip@ID` does not refuse a secret for a *Name* that cannot be read,
  which a server that sends more than it is asked for gives: the *Name* is not used then.
- `kmipkit config check --json` says `file`, not `flag`, when `insecure` comes from the
  configuration file.
- The text of `kmipkit policy inventory` writes a line break in the name of a key as `\n`:
  a name could look like the line of another key.
- `kmipkit key create` and `kmipkit key import` with an algorithm of key pairs that they do
  not make (`Ed25519`, `ML-DSA-65`) are wrong usage (exit status 2). They asked the server
  for a symmetric key of it.
- `kmipkit rewrap-all` with the same PATH twice moves, and counts, each of its files once.
- The `serial` of the policies for NIST SP 800-57 and PCI DSS is 2. What they refuse has changed
  since 1.3.0, and a store that asks for signed policies takes a new version only with a higher
  serial.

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

[Unreleased]: https://github.com/garaguv/KMIPKit/compare/cli-v1.6.1...HEAD
[1.6.1]: https://github.com/garaguv/KMIPKit/releases/tag/v1.6.1
[1.6.0]: https://github.com/garaguv/KMIPKit/releases/tag/v1.6.0
[1.5.1]: https://github.com/garaguv/KMIPKit/releases/tag/v1.5.1
[1.5.0]: https://github.com/garaguv/KMIPKit/releases/tag/v1.5.0
[1.4.0]: https://github.com/garaguv/KMIPKit/releases/tag/v1.4.0
[1.3.0]: https://github.com/garaguv/KMIPKit/releases/tag/cli-v1.3.0
[1.2.0]: https://github.com/garaguv/KMIPKit/releases/tag/cli-v1.2.0
[1.1.0]: https://github.com/garaguv/KMIPKit/releases/tag/cli-v1.1.0
