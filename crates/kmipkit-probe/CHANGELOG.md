# Changelog: `kmipkit-probe`

All notable changes to the crate `kmipkit-probe` (`crates/kmipkit-probe`)
are written here. The format is
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the version
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html) by
compatibility.

Each change is written in a file of its own in `docs/changes`, in the same commit,
and a release gathers those files here, under its version and its date
([docs/releases.md](../../docs/releases.md#writing-down-a-change)).

## [Unreleased]

## [1.6.1] - 2026-12-30

### Changed

- It brings the client of KMIPKit 1.6.1, which says why a server refused a request, and in which version, when it
  answers in one that the library does not speak ([the kinds of error](../../docs/diagnostics.md#error-kinds)). It
  also has the profiles of keytend-kmip-server 0.10.0 and PyKMIP 0.11.0 ([profiles](../../docs/profiles.md#profiles)).
- The report of a program that loaded a profile of the server compares with that one, and not with a built-in one,
  and finds it by the product or by its name (`keytend_kmip_server`).

## [1.6.0] - 2026-12-30

### Added

- `--require-subject-alt-name`: the name of the server is looked for only in the *Subject
  Alternative Name* of its certificate, as RFC 9525 asks ([decision 0090](../../docs/decisions/0090-the-name-of-the-server.md)).
- `--disable-tls-session-reuse`: a whole TLS handshake for every connection
  ([what is kept](../../docs/tls-recipes.md#reusing-sessions)).
- A server with nothing but JSON or XML over HTTPS gets a profile. Without a channel in TTLV to compare
  with, each request is compared with the same one without what the setting changes; before, the profile had only
  the forms without which the server answered nothing, and every setting was *not probed*. What it
  cannot tell without TTLV is in [docs/probe.md](../../docs/probe.md#without-ttlv).

### Changed

- A run makes no object once *Locate* has given it more than 64 MiB of identifiers, and the report says so: it
  remembers no more, and could not tell an object of its own from the others.

### Fixed

- `KMIPKIT_LOG`, `KMIPKIT_LOG_FILE` and `KMIPKIT_PROBE_*` are not read in a program with more rights than who started
  it: one that is setuid or setgid, or whose file has capabilities.
- What a run or a cleanup says of a server (`problems`, `Lost::why`, `Checked::destroy`, `Remains`) is one line, whatever
  the server put in its *Result Message*: a control character is written as an escape (`\u{a}`).
- `--cleanup` ends with Ctrl-C or SIGTERM while no server has answered it. A server that opens connections and answers
  nothing is asked 13 times at most, and not in every other form of JSON and XML too.
- A *Locate* that gives hundreds of thousands of objects takes no longer than its answer takes to read.
- A server of KMIP 3.0 that names its objects by a *Reference* is measured with an object too, and the object is destroyed. A ledger
  with such an identifier is not read by an earlier `kmipkit-probe`.
- What `--cleanup` says of a ledger of another server has no digest of the query of the HTTPS path, and the
  `{:?}` of `Options` does not have the query.
- The cleanup reads every page of what *Locate* gives for a name, and touches nothing if the server may have more
  objects with it than it gives ([docs/probe.md](../../docs/probe.md)).

## [1.5.1] - 2026-12-28

### Changed

- The OpenSSL inside the archives for macOS and Windows is 4.0.4. It was 3.6.3, whose line has
  no support since November 2026 ([what a program may notice](../../docs/upgrading-to-1.5.1.md)).
- A list of key exchange groups with one that the OpenSSL in use does not have is
  refused with the name of that group, and not with the whole list.

### Fixed

- The archives for macOS and Windows have the licence of the OpenSSL inside,
  `LICENSE-OpenSSL.txt`. Those of the versions before, from 0.1.0 on, did not.

## [1.5.0] - 2026-12-27

### Added

- What TLS offers and accepts can be set: `--minimum-tls-version`, `--maximum-tls-version`,
  `--cipher-suites`, `--groups`, `--signature-algorithms`, and `--crl-file`, the revocation lists of
  the server's certificate (docs/probe.md). A suite of TLS 1.3 that this
  OpenSSL does not have is refused by its name.
- An encrypted key (`KMIPKIT_PROBE_KEY_PASSPHRASE`, only a variable), `--connect-timeout`,
  `--exchange-timeout`, `--connection per-request` for a server that closes the connection after its
  answer (`Options::per_request`), and the *Device* credential (`--device-serial-number`, `--device-password`,
  `--device-identifier`, `--network-identifier`, `--machine-identifier`, `--media-identifier`).

### Changed

- Breaking: `--https-port` and `Options::https_port` are 5696 if not said. They were 9998: for
  Cosmian KMS write `--https-port 9998`.
  KMIP's *Profiles* say 5696 for both, and 9998 is where Cosmian KMS has it.
- Breaking: `Options::credential` is `credentials`, a `Vec`: write
  `options.credentials = vec![credential]`. Each goes in every request, as those of a
  client do.
- A wrong setting of TLS is said before the run, by the name of its option or of its variable:
  a wrong file or passphrase was found as a server that did not answer (docs/probe.md).

### Fixed

- `--pkcs12` with `--cert` and `--key` is refused: the archive was used, and the others left out
  without a word.
- The probe measures the names of a vendor's extensions also on a server that makes its key
  pairs *Active*, and refuses to activate them again with *Wrong Key Lifecycle State*. It gave
  up there, and left that setting unmeasured.
- The note of `text_reading: lenient` in a profile it writes says that names of tags, and names
  in another case, are read too.
- If OpenSSL fails to make the SHA-256 of the query of the server's path, nothing is measured or
  cleaned, and the report says why. The failure was ignored, and a cleanup could take one server for
  another.

## [1.1.1] - 2026-12-27

### Fixed

- A PKCS#12 archive or an encrypted key that OpenSSL has no algorithm for, as with its FIPS
  provider, is an error that says so, with a hint of how to write it again: it said that the
  password could be wrong, or the passphrase (docs/fips.md).

## [1.1.0] - 2026-12-24

### Added

- The example `probe.rs`, a whole program that measures a server and is stopped with
  Ctrl-C, and [the page of the probe from Rust](../../docs/rust/probe.md).

### Fixed

- With `KMIPKIT_LOG`, a line is written without a lock. A process made with `fork`
  while another thread wrote one waited for ever at its own first line.

## [1.0.0] - 2026-12-17

The first stable release: from here on a change that breaks a program, or a
script that runs the command, is a MAJOR version. The breaking changes since
0.2.0 come first under *Changed*, with what to do.

### Changed

- **Breaking:** the command refuses what it took in silence, and measures
  nothing: an option that is missing its value (`--product --read-only` took
  the second for the value of the first; a value that begins with `--` is given
  as `--option=VALUE`), an empty variable of a switch, a variable
  `KMIPKIT_PROBE_...` of no option or that is not UTF-8, `--timeout 0`, a date
  or a product's version that a profile cannot have, and `--replay` with
  `--transcript`, which wrote no transcript. A script that has one of them
  takes it out.
- **Breaking:** a ledger says where each object was made, and the identifiers
  that are of others; version 0.2.0 does not read it. Run the cleanup of a run
  with the version that made it, or a later one. On Unix it is locked while its
  run, or a cleanup, works with it.
- `cleanup` and `cleanup_run` refuse options with `read_only` or `replay`, and
  a run played back writes no ledger.
- A second object with the name of one of the run's is not destroyed: it may be
  of another run with the same `--run`. It is reported, and the run fails.
- A stop asked during the cleanup ends the run as stopped, and a run that
  differs from the transcript it plays back fails (`Probe::exit`): neither has
  a profile.

### Fixed

- The cleanup destroys only what one check proves to be the probe's: an object
  of a ledger, or found by its name, needs exactly its name and its type, both
  readable; an identifier once refused is not taken for its name; and an object
  is destroyed at the port (TLS or HTTPS) it was made at. *Revoke* and a second
  *Destroy* follow only a refusal for the state of the object, or a new proof
  that it is the probe's.
- What is not known counts as left: a *Locate* that is not answered or counts
  more objects than it gives, a creating answer that is neither success nor
  failure or has no identifier, a ledger that changed during its cleanup. An
  object that *Locate* gives twice is one.
- **Security**: a transcript has no secret that came as a text (*Ticket Value*,
  *OTP Seed*, hashed password, *Derivation Data*, *Random*, *Seed*), as a
  *Reference* or a *Name Reference*, in a repeated member of JSON, in a comment
  of XML or in the error of a malformed answer; the report and the ledger do
  not have the query of `--https-path`; and the library erases its copies of
  the passwords of the command line.
- The settings needed on different channels are tried together, and are a
  conflict where they do not work so; a channel in JSON or XML is looked for in
  every version; and without TTLV the profile has the forms without which the
  server answers nothing.
- The name, the version and the vendor of different products are not put
  together, and `identifies` is written only if one answer has them all.
- The report compares with the profile of the version measured when the product
  has several, found by `--product` and `--product-version` too.
- Nothing is measured if an object has the identifier the probe asks for as one
  that nobody has.
- Of two requests in one message, the first that fails is said.
- `--cleanup` uses the tables of `--vendor`.
- A run told to stop asks for nothing more while it identifies the server or
  measures the items of the vendor, and does not say that they failed.
- A ledger cut in the middle of a character is read, long messages of a server
  are cut when they arrive, and two runs that end at once in one directory do
  not mix their files.

## [0.2.0] - 2026-12-12

### Added

- The probe also looks at what no setting changes, and says what departs
  from KMIP: `Probe::observations`, with `Observation` and `Verdict`. Each *Query
  Function*, the operations the server lists against those it has, its
  versions, several operations in one message, the attributes it writes
  otherwise. It creates and changes nothing, and does not change how a run
  ends.
- `Options::product_vendor` (`--product-vendor` in the command): who makes the product, for a
  server that does not say it.

### Changed

- The probe measures nothing of a server that does not say its name, its
  version (`major.minor.patch`) or its vendor until they are given: the run
  fails at once and says which option gives each. Before, it took the
  vendor's name for the product's, and a missing version ended the run with
  code 2 after measuring.
- `Identity::name` no longer falls back on the *Vendor Identification*.

### Fixed

- A profile whose product, version or vendor were given by hand no longer
  says `version_from: server_version`: it has no `identifies`.

## [0.1.0] - 2026-12-11

### Added

- The feature `vendored-openssl`: the program with OpenSSL compiled in, as
  the released programs of macOS and Windows will be.
- The command `kmipkit-probe`: measures the eleven settings of a server
  profile against a KMIP server, over TLS and HTTPS, in TTLV, JSON and XML,
  and writes the profile (`format: 1`) and a report of every request
  ([guide](../../docs/probe.md),
  [decision 0033](../../docs/decisions/0033-the-profile-probe.md)).
- One rule to stop a run (`Options::stop`; Ctrl-C and SIGTERM for the
  command): at any moment and as many times as wanted, it stops the
  measuring, and the cleanup runs to its end. `Probe::stopped` says it.
- No trace: it makes objects only for `unreadable_attributes` and, with
  `--vendor cosmian`, `extension_names`; destroys them after success, an
  error, a panic, Ctrl-C and SIGTERM; and checks with the server that they
  cannot be used. `--read-only` makes none. `--cleanup` finishes a run that
  was killed, from its ledger or its identifier.
- Nobody else's objects are touched. Before anything else is done with the
  identifier a creating answer gave, the server is asked for the name and
  the type of that object; one that a *Locate* showed, or that another
  answer gave, is not taken for the run's. What *Locate* finds by name, and
  what a ledger says is the run's, is destroyed only if the server says that
  the object has that name, no other, and the type that was made (or, for a
  certificate without a name, the subject the probe gave it). A name whose
  object cannot be found or proved is reported as one that may be left
  (`Probe::lost`, `Cleanup::lost`), with exit code 1.
- No object is made whose name could not be written in the ledger first. The
  ledger also has the channel, the version and the settings that worked, so
  that a cleanup reaches a server that does not read the standard forms. A
  ledger of another server is refused, and on Unix one that is a symbolic
  link, that another user owns, or that others can write.
- No file of an earlier run is written over: the profile and the report
  take a number if theirs is there, and a ledger or a transcript that is
  there is refused. A ledger and a transcript are their owner's alone.
- `--transcript` and `--replay`: a run recorded, without credentials or key
  material, and played back without the server. An answer that cannot be
  read, which might have a key, is left out.
- The library: `run`, `cleanup`, `cleanup_run`, `Options`, `Probe`, `Cleanup`, `Finding`,
  `Outcome`, `LedgerFile`, `Lost`; and `command::run`, the whole command from
  its arguments, which the commands of the other languages run too. The
  program is behind the default feature `command`: without it the crate is
  the library alone, which catches no signal.
- `KMIPKIT_LOG` and `KMIPKIT_LOG_FILE` turn the library's logs on, as in a
  program over the C library: off by default, to the standard error or to a
  file ([guide](../../docs/probe.md#running-it)).

[Unreleased]: https://github.com/garaguv/KMIPKit/compare/probe-v1.6.1...HEAD
[1.6.1]: https://github.com/garaguv/KMIPKit/releases/tag/v1.6.1
[1.6.0]: https://github.com/garaguv/KMIPKit/releases/tag/v1.6.0
[1.5.1]: https://github.com/garaguv/KMIPKit/releases/tag/v1.5.1
[1.5.0]: https://github.com/garaguv/KMIPKit/releases/tag/v1.5.0
[1.1.1]: https://github.com/garaguv/KMIPKit/releases/tag/v1.4.0
[1.1.0]: https://github.com/garaguv/KMIPKit/releases/tag/probe-v1.1.0
[1.0.0]: https://github.com/garaguv/KMIPKit/releases/tag/probe-v1.0.0
[0.2.0]: https://github.com/garaguv/KMIPKit/releases/tag/probe-v0.2.0
[0.1.0]: https://github.com/garaguv/KMIPKit/releases/tag/probe-v0.1.0
