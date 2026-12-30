# 0083. The verification with the published packages: the program of the same tag

**Status:** Accepted · 2026-12-27, from KMIPKit 1.5.0 on. Extends
[0016](0016-verification-is-its-own-project.md) and
[0082](0082-the-verification-in-suites.md).

## Context

The eight programs of [`verifications/`](../../verifications/README.md) took the library from the
sources beside them: a path in Rust, a `ProjectReference` in C#, a `replace` in Go, `file:` in
Node.js. Java named a version, and took the one installed from the sources. So:

- The maker of a KMS had to install Rust and build our library, whatever their language.
- Nobody ran the programs on what the registries serve. The release workflow tries the packages it
  has just built, before they are published; a registry that serves another thing, or a package that
  asks for one that is not there, was seen by the first user.

The sources are still needed: a check of a function that is not published yet can be built only
with them.

## Decision

- **Both ways, and the sources go on as the default inside the repository.** CI and whoever changes
  the library use them.
- **The program is that of the tag of the package**, and never the one of `main` on a published
  package. A program uses the functions of its version: the one of 1.5.0 does not build with 1.4.0.
  A maker downloads the sources of the release (`v1.5.0`), where `verifications/` is, and there is
  nothing else to publish.
- **Only what is written in the page.** Each language changes the source of the library for the
  published package with the commands of its own package manager (`cargo add`, `dotnet add
  package`, `go mod edit`, `npm install`). The build files of the programs do not have two ways in
  them.
- **`cargo xtask verify --published [VERSION]`** does the same for the eight, out of the repository
  and without the sources of the library, so that nothing of the tree can be used by mistake.
  Without a version, the newest tag of each language. With one, the newest that is not above it:
  not every package has every number (Go 1.4.1 when KMIPKit is 1.4.2).
- **The versions are those of the files of the tag**, for the package of the core and for that of
  crypto-agility, which has its own.
- **The report says it.** `xtask` writes in each report, and in the comparison, which library the
  program had. It compares the version the program reads from the library with that of the package.
- **A registry that is late is not a failure of the package.** The command names it and what it has,
  waits if it is asked to (`--wait`), and runs the others.
- **A job after each release** (`interop-published.yml`), and by hand. It only reads.

## What a package does not bring

With 1.3.0 every program installed, was built and ran from outside the repository, in Linux x86-64
(2026-12-27, against Eviden KMS 5.31.0, formerly Cosmian KMS: the same 462 of 633 checks of
KMIP 2.1 in the eight). Two languages need more than their package manager, by design:

| Language | What is missing in the package | Who brings it |
|---|---|---|
| Go | The C libraries: a module cannot carry them | The command `kmipkit-library` of the module ([installing](../go/install.md)) |
| C++ | The C libraries: the archive has only sources | The option `KMIPKIT_AGILITY_CPP_FETCH_C` of CMake ([installing](../cpp/install.md)) |

C has no package manager: its archives are the package.

## Rejected

- **The programs of `main` on the last published packages.** They fail to build most of the time
  between two releases, and that says nothing of the packages.
- **To publish the programs in the registries.** Eight packages more to release, for something that
  is run a few times; and a program that destroys objects is better not one command away.
- **A second way inside each build file** (a property in the `.csproj`, a variable in
  `CMakeLists.txt`). The tags that exist do not have it, and the commands of the package manager are
  what a user of the library writes.
- **Containers for each language.** They would hide what the package needs of the system, which is
  what is to be seen.

## Consequences

- A fault in a published package is seen by the job after the release, not by a user. The fix is a
  new version: what is published is not replaced.
- For a report made by hand with the published packages, the page says the way and not the
  report: only `xtask` writes that line. The version of the library is in every report.
- The Rust program says the version of the manifest beside it, which is the version of the crate it
  asks for (`=`), because the crate has no function that says it.
