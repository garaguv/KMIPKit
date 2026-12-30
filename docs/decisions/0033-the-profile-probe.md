# 0033. The profile probe: what it measures, and no trace on the server

**Status:** Accepted · 2026-12-10. Amends
[0031](0031-discovering-and-loading-server-profiles.md). Amended 2026-12-11:
the probe in every language, and a release package of its own (amends
[0021](0021-versions-and-releases.md) and
[0025](0025-publishing-to-registries.md)); and 2026-12-16: one proof before
anything is destroyed

## Context

[Decision 0031](0031-discovering-and-loading-server-profiles.md) let a
program load the profile of a server the library does not know, and left
for a second phase the program that writes one. Until then, writing a
profile meant running the complete verification (some 540 checks, hundreds
of objects created), reading which checks failed for a form of JSON or an
attribute, and trying the settings by hand. And the format of the files was
provisional, because nothing had yet written one by measuring.

The owner set one condition above the others: the probe must leave the
server as it found it, and must say what it cannot undo.

## Decision

`kmipkit-probe` is a crate of its own (`crates/kmipkit-probe`), a library
and a command, over the public API of `kmipkit`.

**It decides by comparing.** TTLV has one form for everything; JSON and XML
have several. A form works if the server answers a request written with it
as it answers the same request in TTLV. Each setting is tried with the
others as found so far, on each channel and version, until nothing changes.
The standard form is kept wherever it works. There is no guess and no
score: the same answers give the same profile, so a run can be recorded and
played back, which is how CI checks it against a real server's answers.
Without TTLV (from 1.6.0 on), what a request is compared with is the same one without what the
setting changes: its answer, a refusal too, is that of a request that was read.

**It creates nothing where it can avoid it.** Nine of the eleven settings
are measured with *Query*, *Discover Versions*, and *Locate*, *Get* and
*Get Attributes* that match no object: the reason of a refusal tells a
request that was read from one that was not. Only two need an object:
`unreadable_attributes` (one AES key) and `extension_names` (a key pair and
certificates, only when a vendor is named).

**No trace.** As rules of the code:

1. An object is made only for those two settings, with the name
   `kmipkit-probe-<run>-<n>`. The name is written in a ledger before the
   request, and synced, and the identifier when it arrives. If it cannot be
   written, the object is not made: after a kill nobody would know of it.
2. The cleanup runs after success, an error, a panic, Ctrl-C and SIGTERM:
   *Destroy* in reverse order, with *Revoke* first only where the server
   asks for it.
3. Then the server is asked: *Get* of each identifier, *Locate* by each
   name. What could not be checked counts as left. Anything left makes the
   exit code 1, with its identifier in the report; `--cleanup` finishes
   from the ledger, also after a kill.
4. No request acts on an object that is not proved to be the probe's. An
   identifier is trusted only from the answer to the request that made the
   object, and only those are written in the ledger. One that *Locate* gave
   is used only if *Locate* gives nothing for a name no object has, and if
   *Get Attributes* of that identifier answers exactly the name looked for.
   Otherwise the object is not touched, and the name whose answer was lost
   is reported as one that may be left, with exit code 1. A server that
   ignores the *Name* in *Locate* answers with everybody's objects, and
   servers with such departures are what the probe is for. (The first
   version of the cleanup, never published, destroyed what *Locate* gave.)
   An identifier read from a ledger file is checked too, and a ledger of
   another server, or with a name that is not the probe's, is refused (what
   is asked of each is in the amendment
   [below](#amendment-2026-12-11-nothing-the-server-says-is-taken-on-trust)).
5. Only standard KMIP removes anything. Eviden KMS (formerly Cosmian KMS) can remove the record
   of a destroyed object with a request of its own; the probe does not use
   it: a program that promises to be harmless does not send what KMIP does
   not define.
6. `--read-only` sends nothing that creates or changes anything.
7. The tests compare the server's objects before and after, in each of
   these endings.

**It says what it cannot undo.** KMIP has no operation that removes the
record of a destroyed object, nor one that touches a server's logs. The
report says so for each object, and
[probe.md](../probe.md#what-kmip-cannot-erase) has what one real server
keeps, compared in its database.

**The format is settled.** The probe wrote the profile of Eviden KMS
5.30.0 with the same six settings as the one written by hand, and
`identifies` had what it needed, so `format: 1` no longer changes: what
does not fit gets a new number.

**The hints name the probe** where they said that a profile could be
written.

## Alternatives

- **Deriving the profile from the verification.** It creates and changes
  hundreds of objects, against the owner's condition, and its result is
  about operations, not settings.
- **A mode of `kmipkit-verify`.** That program is not published and exists
  in five languages with one catalogue; the probe is one program for
  everyone, and needs none of the catalogue.
- **The probe inside `kmipkit`.** Every program that uses the library would
  carry it. Outside, it also proves that the public API is enough.
- **Measuring with objects of the server's.** Their attributes are there to
  read. But they belong to someone, and the report would have their names.

## Consequences

- One more crate with its own version (0.1.0) and changelog, and three more
  packages in `Cargo.lock` (`signal-hook` and the two it brings). None is
  in the library.
- The test server can depart from KMIP on request, also for the tests of
  the bindings ([testing](../testing.md#the-profile-probe)).
- The Rust verification takes a profile (`--profile FILE`), so that what
  the probe wrote can be tried on everything KMIP defines.
- A server that ignores what it does not understand, without refusing it,
  is not told apart from one that reads it, except for `extension_names`.
  [The guide](../probe.md#how-each-setting-is-measured) says so.

## Amendment, 2026-12-11: the probe in every language

The probe was a Rust program. It is now in the C library too, and through it
in Java, Python and Go: as functions, and as the same command.

- **One implementation.** The C library carries `kmipkit-probe` without its
  program, and its functions (`kmip_probe_*`) only translate. It is a
  feature of the C library, `probe`, on by default as `async` is, and the
  ABI stays 1: they are additions.
- **The command too is one.** `kmip_probe_command` takes the arguments and
  does everything: the help, the files, what is printed, the exit code. The
  command of each language is that call and the signals, so that their
  options cannot drift apart. The one of Java is the jar itself.
- **Whoever calls stops it, and the library cleans up.** A library does not
  take the signals of a program, so `kmip_probe_stop_now` can be called from
  another thread or a signal handler, and each language ties it to what it
  has: the interruption of a thread and the end of the JVM in Java,
  `KeyboardInterrupt` in Python, the end of the context in Go. The call
  returns when the cleanup has run, and what remains is in its result, also
  when the language raises an error.
- **The library writes no file but the ledger**, and only if it is given a
  path: without it a killed process leaves nothing to clean up from.
- **The same cases for every language**, kept once:
  `crates/kmipkit-probe/tests/scenarios/` has what each kind of server gives
  and how it must be left, and every language must give that text. Every
  command, given the same transcript, must write the same bytes.

- **It works in a thread of the library's own**, and the thread that called
  waits and makes the calls of the progress function. A JVM before 28 on
  Windows can leave a thread 32 KB of stack for native code (JDK-8394484) and
  ends without a word when it needs more; the probe needs 35 KB, so a run in
  the caller's thread could be cut with its objects on the server. Committing
  that stack from the binding instead was tried and made it worse: native
  code then writes over what the thread has in use. Every other call is
  covered since by [0034](0034-the-stack-of-the-callers-thread.md), and the
  probe keeps its thread.

What it costs: the release library is larger (on Linux x86-64, 11.2 MB where
it was 10.0). Who does not want it builds the library without the feature.

## Amendment, 2026-12-11: nothing the server says is taken on trust

Two reviews from outside looked for ways to make the probe harm what is not
its own, or show what is secret. Nothing of it had been released. What was
decided:

- **The answer that makes an object is checked too.** Before the probe
  activates, certifies, reads, revokes or destroys the identifier that a
  creating answer gave, it asks for its *Name* and its *Object Type*. Another
  name or another type is somebody else's object: it is not touched, and the
  probe's is reported as one that may be left. No name, or no answer, is
  accepted for the answer to the run's own request, unless the identifier is
  one that *Locate* had shown before or that another request had given.
- **From a ledger file, the server has to prove each object**: with no name,
  or an error, it is not touched and is reported. The exception is what the
  ledger says is a certificate, if the server says it is one and it has the
  probe's own subject, because Eviden KMS keeps no name of a certificate.
  A ledger that is a symbolic link, of another user or that others can write
  is refused, and the files of a run are its owner's alone (`0600`).
- **The ledger says how the objects were made** (the transport, the version
  and the settings that worked), so that the cleanup talks to the server in
  the way that is known to work. Its format is the probe's own, and may
  change in any version.
- **What cannot be redacted is not kept.** An answer that cannot be read, or
  bytes nobody knows the meaning of, leave a mark in the transcript in their
  place. A transcript with a hole is worth less; one with a key is a leak.
- **No file that is there is written over**: the profile and the report of a
  second run take a number.
- **One bad ledger or report does not stop the others.** The exit code is
  that of the worst.
- **A switch in the environment says yes or no**; anything else is refused
  before connecting. `KMIPKIT_PROBE_READ_ONLY=0` used to mean read-only, and
  `KMIPKIT_PROBE_INSECURE=0` insecure.

**One rule to stop**, the same in every language and in the command: a stop
asked at any moment, and as many times as wanted, stops the measuring; the
cleanup runs to its end, the call does not return before that, and the caller
learns that it was stopped ([the moments](../probe.md#stopping-a-run)). So a
second Ctrl-C no longer ends the command at once, as it did: people press it
twice out of habit, and what it cut was the cleanup. Who wants it ended kills
it, and `--cleanup` finishes. Java, Python and C run the measure in a thread
of its own for it, so that the one that waits can be interrupted at any
moment; in Go a goroutine watches the context.

## Amendment, 2026-12-11: a release package of its own

- **The sixth package**, `probe`, with its version, its tag `probe-vX.Y.Z`
  and its changelog, as [0021](0021-versions-and-releases.md) says of the
  others. Its releases have the crate and the program for each platform of
  the C library, for people who have none of the languages.
- **Adding it releases nothing.** A package whose changelog has no dated
  section for its version is never tagged, released or published, by the
  workflow alone or by a person who starts it. Before, only the absence of a
  tag kept a new package back, and a run by hand of every package would have
  released it. A test runs the workflow's decision, the script itself, with
  each case.
- **The first publish to crates.io is made by a person**, for any crate: the
  job publishes new versions of crates that exist.
- **The `kmipkit` it asks for is the one it is written against**: `cargo
  xtask check` holds the number, and the job that packs the crate compiles
  it against what crates.io has, so a release of the probe before that of
  the library it needs stops before any tag.

## Amendment, 2026-12-11: a server that does not say what it is, and what no setting changes

KMIP requires of a server no more than its *Vendor Identification*, and some
give nothing else. The probe took the vendor's name for the product's, ended
with code 2 after measuring everything, and, when the version was given by
hand, wrote `version_from: server_version` in a profile whose server gives
none. And it said nothing of an answer to *Query* that no client can read.

- **The name, the version and the vendor are required before anything is
  measured.** They are asked for in every version and channel; what is
  missing has to be given (`--product`, `--product-version`,
  `--product-vendor`), or the run fails with code 1, at once. A profile of
  nobody's is worth nothing, and whoever runs the probe can read the version
  on the server's own pages. The vendor is never taken for the product.
- **`identifies` is written only when all of it came from the server.** A
  profile given any of it by hand could not be detected, or would be by
  mistake (every product of that vendor).
- **The probe also looks at what no setting changes** (an *observation*):
  each *Query Function*, the operations, the versions, the batch, the
  attributes. It reads, and creates and changes nothing. It does not touch
  the exit code, which is about the settings: nearly every server departs
  from KMIP somewhere, and a code that is always 2 says nothing.
- **It does not take the place of the verification.** What each operation
  does with real objects needs hundreds of objects of every kind; the probe
  makes one key.

## Amendment, 2026-12-16: one proof before anything is destroyed

A review from outside found ways left to destroy what is not the run's, or to
say that a server is clean without knowing it. One rule replaces the checks
that each place had:

- **The proof is one.** An object the run did not just make (read from a
  ledger, found by *Locate*, or whose *Destroy* ended in doubt) is the
  probe's only if the server says exactly its *Name* and no other, and its
  *Object Type*, both readable. The type follows from the number in the
  name. The exception is still the nameless certificate with the probe's
  subject.
- **One name, one object.** A second object with the name of the run's was
  destroyed too, as the result of a *Create* sent twice by a proxy. It may as
  well be of another run given the same `--run`, so now it is left and
  reported, and so are all of them when the answer to *Create* was lost.
- **An identifier refused stays refused**, and the ledger keeps it.
- **An object is of the port that made it.** TLS and HTTPS may be two servers
  with the same identifiers. The three encodings over HTTPS are one: they
  share the host, the port and the path.
- **What is not known counts as left**: a *Locate* that is not answered, or
  that counts more objects than it gives; a status that is neither success
  nor failure; a ledger that changed while it was being worked from.
- **The identifier nobody has is checked to be nobody's** before any request
  that would read or use a key. *Get Attributes* of it goes first; where it
  finds an object, the run ends there.
- **`--read-only` is not lost in silence**: a missing value, an empty or
  unreadable variable and a variable of no option are refused, and the
  cleanup of the library refuses it as the command does.
