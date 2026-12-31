# 0021. Versions and releases: one line per package, an ABI number, tags made by CI

**Status:** Accepted · 2026-12-09. Since 2026-12-17 what it says of the ABI of
`kmipkit_c` also holds for `kmipkit_agility_c`, with a number of its own,
`KMIP_AGILITY_ABI_VERSION`
([releases](../releases.md#the-abi-of-the-c-library-of-crypto-agility)). Since
2026-12-17 a KMIP version that adds a field to a message is a MAJOR of the
Rust crate, where a program that writes the whole request has to change;
in the other packages it stays a MINOR
([releases](../releases.md#what-a-version-number-says)). Since 2.0.0 it is a MINOR of
the Rust crate too: nothing of KMIP is written there as a literal. Since KMIPKit 1.4.0 the
files of every package are in one GitHub release, by
[0078](0078-one-release-for-every-package.md); the tags stay one per package.
Since 1.1.0 the jar and the NuGet package carry the C library, by
[0042](0042-the-c-library-inside-the-packages.md): a fix of the core or of OpenSSL is a
PATCH of them too. Since 2026-12-28 a MINOR may make the library
stricter where that makes a program safer, although a program may have to change: the
maintainer chose this rule over a narrower one, of limits and of what comes from outside
only, and it promises less of every later MINOR. What it may do, what it never does and
how it is said are in [releases](../releases.md#where-a-minor-may-be-stricter).

## Context

Until now a version of KMIPKit was a commit: every crate, the `pom.xml`
and the `pyproject.toml` said `0.1.0`, there was no tag and no changelog,
and the Java and Python bindings refused a native library whose version
string was not their own. That check could not tell two commits apart,
and it would have been wrong once anything was released: a fix in the
Java binding would have needed a new C library only to keep the strings
equal.

Five things are published, or will be: the Rust crate, the C library (its
headers and prebuilt binaries), the Java jar, the Python package and the
Go module. They change at different speeds. Most changes touch one of
them, and the bindings follow the C library, not the other way round.

What a binding, or a C program, needs from the library is not a version:
it is that the structures and functions it was compiled or generated
against are laid out as the library lays them out. That is the binary
interface, and it changes far less often than the library.

## Decision

- **SemVer by compatibility, not by importance.** MAJOR when a program
  that uses the package has to change (its API or its behaviour); MINOR
  when something is added: an operation, a setting, **the support of
  another KMIP version** (that is a MINOR, never a MAJOR); PATCH for a
  fix. While a package is 0.x, a MINOR may break and a PATCH does not. 1.5.0 is
  the one other MINOR that breaks more than the *Status* above says
  ([0084](0084-one-way-in-the-eight-languages.md)). The
  KMIP versions a release supports are in a compatibility table of the
  documentation ([releases](../releases.md)), not in its number.
- **One version line per published package**, each with its own tag:

  | Package | Version in | Tag |
  |---|---|---|
  | Rust crate `kmipkit` | `crates/kmipkit/Cargo.toml` | `rust-vX.Y.Z` |
  | C library `kmipkit_c` (crate `kmipkit-ffi`, headers, binaries) | `crates/kmipkit-ffi/Cargo.toml` | `c-vX.Y.Z` |
  | Java `io.github.kmipkit:kmipkit` | `bindings/java/pom.xml` | `java-vX.Y.Z` |
  | Python `kmipkit` | `bindings/python/pyproject.toml` (and `__version__`) | `python-vX.Y.Z` |
  | Go module `.../bindings/go` | `bindings/go/version.go` (`ModuleVersion`) | `bindings/go/vX.Y.Z`, the form Go requires for a module in a subdirectory |

  A fix in the Java binding releases Java and nothing else. All start at
  0.1.0. What is not published (xtask, the test server, the verifications)
  keeps the version of the workspace and is never tagged.
- **The C library has an ABI number of its own**, `KMIP_ABI_VERSION` in
  the header and `kmip_abi_version()` in the library: an integer, 1 at
  first. It is **bumped only when a program compiled against the older
  header could misbehave with the newer library**:
  - a function removed, renamed, or with another signature or return type;
  - a structure changed in any way other than a field added **at its end**
    to one that starts with `size` (requests, `kmip_options`,
    `kmip_listener_options`, `kmip_call`, `kmip_naming`), whose `size` the
    program sets and the library reads no further than;
  - a field added to a structure without `size` that the program allocates
    or fills: every response, `kmip_retry`, `kmip_vendor`,
    `kmip_transport`, `kmip_handler` (the library writes or reads them
    whole). `kmip_event`, which the library allocates and only lends to
    the program, may grow at its end;
  - a number of `kmipkit.h` (a status, a constant of the library) that
    changes its value or disappears.

  Adding a function, a structure, a status, a constant or an event kind
  does not bump it; nor does anything in `kmipkit_constants.h` (KMIP's
  numbers) or in the `static inline` functions, which are compiled into
  the program. This is what [the C guide's stability
  page](../c/stability.md) already said the layout would keep from the
  first release; the number makes it checkable. A program of ABI *N* runs
  with any library of ABI *N* **as new as its header or newer**: an older
  library of the same ABI may lack a function it calls (the loader says
  so) or ignore a field it sets.
- **The ABI is checked by a machine, three times.** `cargo xtask ffi`
  writes the interface the headers describe, as a list, to
  `crates/kmipkit-ffi/abi.txt` (`--check` in CI keeps it current, so every
  change to it shows in review); `cargo xtask ffi --since <old abi.txt>`
  fails when the interface breaks the old one under the same number, and
  the release workflow runs it against the `abi.txt` of the last C
  release; and every binding refuses, when it loads the library, one whose
  `kmip_abi_version()` is not the number it was generated for, saying
  which file it loaded, its ABI and the one needed. Java, Python and
  Node.js had a switch to load it anyway, for whoever tests a library built
  apart: 2.0.0 took it away. Go compiles against the header and loads the shared library when
  the program starts: a library of another ABI stops the program in the
  package's `init`, with the same message; there is no switch, because a
  Go program that wants another library is compiled again against its
  header. Each binding still gives the library's version, for
  information.
- **The installed library is named for its ABI**: `libkmipkit_c.so.<abi>`
  (macOS `libkmipkit_c.<abi>.dylib`) is its file and its soname. Two
  releases of one ABI replace each other; programs built for another ABI
  keep finding theirs.
- **A fix of the core that ships inside a binding needs a release of that
  binding.** A Python wheel carries `kmipkit_c` inside it: a fix in the
  Rust core or the C library that its users need is a PATCH of the C
  library *and* of the Python package, whose wheels are rebuilt with it.
  The jar and the Go module carry no native code, and need nothing.
- **Changelogs.** Each package has its `CHANGELOG.md` (Keep a Changelog),
  next to its version. A change to a package adds its line under
  *Unreleased* in the same commit; a release moves them under a heading
  with the version and the date and bumps the version, in one commit to
  `master`. (Since 2026-12-29 the line goes in a file of its own in
  `docs/changes`, which the release gathers, so that two pull requests do not
  conflict: [releases](../releases.md#writing-down-a-change).)
  `cargo xtask check` fails if a released package's version has
  no section, or if the two places that state the Python version differ.
- **Releases are made by CI, from `master`.** The workflow `release.yml`
  waits until every required workflow (CI, Java, Python, Go, Dependencies)
  has succeeded on a commit of `master`; then, for every package whose
  version has no tag yet and which has been released before, it makes the
  tag, the GitHub release with the section of the changelog, and the
  files of the release, with checksums, an SBOM and a provenance
  attestation. **The first release of each package is made by hand**:
  the same workflow, started by hand, with `publish` on; without it, it
  builds everything and keeps it as artifacts of the run (a dry run).
- **OpenSSL in the prebuilt C libraries**: linked to the system's
  (`libssl.so.3`) on Linux, so that the distribution's security updates
  and its FIPS provider apply; built into the library
  (`vendored-openssl`) on macOS and Windows, which have no system OpenSSL
  a library can link, and in the Python wheels, as Python's packaging
  expects. The price of the second is that a vulnerability of OpenSSL
  needs a PATCH release of the C library and of the Python package
  ([releases](../releases.md#openssl-in-the-prebuilt-libraries)).
- **No registry yet.** Nothing is pushed to crates.io, Maven Central or
  PyPI: the accounts do not exist. The release workflow has the place for
  each, off, and [releases](../releases.md#registries) says what each
  needs.

## Consequences

- The version of a package says what changed in it for its users; the
  number of the ABI says whether a binary still fits. Neither has to move
  for the other's sake.
- A binding and a library from different commits work together when they
  have the same ABI and the library is at least as new; the old rule,
  "build both from the same commit", is now only the safe default of a
  clone.
- The soname of an installed library changes from `libkmipkit_c.so.0`
  (the first number of the version, which said nothing) to
  `libkmipkit_c.so.1`.
- Several commits between two releases may each break the ABI; the
  number moves once, before the release. `cargo xtask ffi` warns when a
  change breaks the previous headers, and the release fails if it was not
  moved.
- Releasing is a commit, not a ceremony: version and changelog in one
  commit; CI does the rest after the tests pass. A release cannot be made
  from a commit whose tests did not pass, nor twice.
- Until 1.0, a MINOR may break an API; the ABI number is what a binary
  relies on, already now.
