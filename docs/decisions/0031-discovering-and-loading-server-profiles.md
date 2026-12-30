# 0031. Discovering server profiles, and loading them at run time

**Status:** Accepted · 2026-12-10. The second phase, the probe, is
[0033](0033-the-profile-probe.md), which also settles the format.

## Context

[Decision 0022](0022-server-profiles-and-settings-precedence.md) made a
server profile the list of settings a connection needs for one product at
one version, generated into the library from two CSV tables per product.
Two things were left open:

- **Finding out that a profile is needed.** An independent programmer
  tried the library against Eviden KMS (formerly Cosmian KMS) in every language and failed in
  the same places in all of them, without learning that a profile existed
  for that server. The hints of the errors named the settings and the
  profiles, but only for the four symptoms that had been seen, and nothing
  asked the server what it was.
- **A server the library has no profile for.** Its settings exist, but a
  program could only repeat them on each connection, and a profile could
  only be added by changing the library and building it again.

The owner decided to answer both in two phases: first the hints, a
detection that only suggests, and profiles loaded from files at run time;
then a program, `kmipkit-probe`, that measures a server setting by setting
and writes its profile. This record is the first phase. The format of the
files is provisional until the probe has written profiles of real servers
with it.

## Decision

- **Nothing is automatic.** The default stays the standard
  ([decision 0013](0013-standard-first-flexible-on-request.md)): no
  connection asks the server what it is, and no profile is ever applied by
  the library. Detection suggests; the program decides.
- **Detection is a pure function over *Query*.** `profiles::identify`
  takes an answer to *Query* and gives a `Detected`: the *Vendor
  Identification* (without the spaces around it, as each text), *Server Name*, *Product Name* and *Server Version*, the
  version when it is `major.minor.patch`, the product a profile recognises,
  the profiles prepared for that version, and, when there is none, the
  profile of the nearest **older** version, never applied (the rule of
  `UnknownVersion`). `Client::detect_profile` (synchronous and
  asynchronous) sends *Query Server Information* and calls it; a refusal
  or an unreadable answer is that call's error. In C,
  `kmip_profile_detect` on a client and `kmip_profile_identify` on a
  `kmip_query_response`, with a result the caller frees, and
  `kmip_async_detect_profile` on an asynchronous pool, whose completion is
  lent the result; each binding has the same on its blocking client and on
  its asynchronous pool.
- **A profile says how the server names itself.** `identifies:` holds the
  *Vendor Identification* (compared whole, without regard to ASCII case;
  Eviden KMS 5.30.0 answers `cosmian`, measured on 2026-12-10), and
  optionally a *Server Name* and a *Product Name*, and where the version is
  (`version_from: server_version`). When two profiles recognise one
  server at one version, both are listed, those loaded first.
- **Hints say how to find the profile.** The hints of the errors stay
  out of the message ([decision 0018](0018-errors-have-a-kind-with-a-number.md));
  the four symptoms that were measured keep their patterns and their
  `INTEROP` notes. One general row is added: a request refused as
  malformed (*Invalid Message*, *Invalid Field* or no reason) in JSON or
  XML, on a connection without a profile, and every hint that names the
  profiles, also say to call `client.detect_profile()` and, if there is no
  profile, to write one (docs/profiles.md). No symptom is invented for a
  setting no server was seen to need. The hints name loaded profiles as
  they name the built-in ones, in every language. The connection never
  remembers what the server said of itself: its identity comes only from
  an explicit detection.
- **A profile is one YAML file** (`profiles/<product>/profile.yaml`), in an
  open format with a version (`format: 1`), specified in
  [`docs/profiles/format.md`](../profiles/format.md), with a JSON Schema
  for editors generated from the table of settings
  (`docs/profiles/profile.schema.json`, `cargo xtask codegen --check`).
  The two CSV tables of decision 0022 are gone. The note's last field is
  `evidence`: a test that runs without the server, or, later, the request
  of the probe that measured it; in the library it is still
  `Note::tested`, so nothing breaks.
- **One reader for built-in and loaded profiles.** The module that reads
  and checks a file (`crates/kmipkit/src/profiles/format.rs`) has no path
  into the rest of the library; `cargo xtask codegen` includes it by
  `#[path]` and generates static tables from the files, as before, so the
  built-in profiles need no parser at run time. A loaded profile and a
  built-in one obey the same rules, and the file of a built-in profile,
  loaded, gives the built-in profile itself.
- **The reader is strict, for files of third parties.** YAML is read as a
  stream of events with `saphyr-parser`; anchors, aliases, tags, a second
  document, a key given twice, a key the format does not have, more than
  64 KiB, nesting deeper than four, more than 256 items in a list are
  refused before a value is used. Every value is text (a version needs no
  quotes); block scalars are allowed. Every refusal names the file and,
  for what is wrong in its text, the line, the column and the key. A loader fuzzer runs with the others.
- **What a profile never sets.** Only the eleven settings of decision 0022
  (`tag_names` to `negotiation`). Never TLS, credentials, host, port,
  path, `identifier_check` or `keep_unread_answer`: they belong to the
  program, or to whoever diagnoses a server; the reader refuses them by
  name and says why, as the setting of a row or as a key anywhere. `vendor:` names a vendor table the library has, or
  is absent.
- **A loaded profile belongs to the library.** Loading (`load_file`,
  `load_str`, `Profile::from_file`, `Profile::from_str`; in C
  `kmip_profile_load_file` and `kmip_profile_load_text`) adds it to the set
  of the process, which `find`, `identify`, `tables` and the hints see. It
  is never freed nor changed, so `Profile` stays a small value that can be
  copied, with `'static` data, and a `const kmip_profile *` stays valid:
  no type, function or structure of 0.1.0 changes. The same content loaded
  twice gives the first; a profile of a product and version the library
  has already is refused unless it says exactly the same; at most 256
  distinct profile files are loaded in one process, since none is ever
  freed.
  The set is guarded by a lock.
- **The parser is behind a feature.** `profile-files` of `kmipkit`, off by
  default like `tokio`: a Rust program that does not load profiles has no
  YAML parser. `kmipkit-ffi` turns it on, so C, Java, Python and Go always
  have it.
- **The limits are not settings.** The size, depth and row limits are part
  of the format, the same for every reader; the bound on loaded profiles
  is a property of the process, not of a connection to a server. None is
  a decision about a server
  ([decision 0017](0017-client-decisions-are-settings.md)).

This amends decision 0022 where it says profiles are two CSV tables
generated into the library and that the hint of a refusal names the
profiles the library has: they are one YAML file, may be loaded at run
time, and the hint also says how to detect the server's.

## Consequences

- Additive in every package: the next release is 0.2.0 of each, with
  `KMIP_ABI_VERSION` still 1 (`cargo xtask ffi --since` against the
  `abi.txt` of `c-v0.1.0`). `Table` gains fields (`identifies`, `source`,
  `built_in`), `profiles::Error` a variant (`Load`): both were
  `#[non_exhaustive]`.
- Four crates come with the feature (`saphyr-parser`, `arraydeque`,
  `thiserror`, `thiserror-impl`) and `syn` 3 as one more version; the C
  library and the bindings carry them
  ([supply chain](../evaluating/supply-chain.md#with-profile-files)).
- The test server answers *Query*, and `--identity` starts servers that
  say they are a given product at a given version, for the tests of
  detection in every language.
- **Later, the probe.** `kmipkit-probe` will measure each setting against
  a server and write a profile and a report. Until it has written the
  profiles of real servers with it, the format (`format: 1`) is
  provisional and may change in a minor release, `identifies` most
  likely; the probe phase freezes it, and its hints will name the probe where these say to write a
  profile.
