# 0078. One release for every package

**Status:** Accepted · 2026-12-26, from KMIPKit 1.4.0 on. Amends
[0021](0021-versions-and-releases.md), in which each package had a GitHub
release of its own: the versions, the changelogs and the tags of each package
stay as they are there.

## Context

There are twenty-five packages with a version each, and 1.3.0 was twenty-five
releases of GitHub in one hour. Someone who arrived at the page of releases saw
the last few, by the order they were made in, and not the one they needed. Each release had a table
with links to the others, which was right only on the day it was written.

## Decision

- **GitHub has one release for each version of the libraries**, `KMIPKit X.Y.Z`
  with the tag `vX.Y.Z`, with the files of every package. A library with a
  version above the number of the latest release makes one. Anything else updates the
  latest: its files are added, its row changes, and an entry goes in
  *Updates*. The tools and the integrations never make one.
- **A fix of an older line makes a release of its own number**, which is not the
  latest: it must not lower what the latest says.
- **A file of a public release is never replaced nor removed.** Two versions of
  a package can be in the same release, so each file has the version in its name, and those
  that several packages would call the same (checksums, SBOMs) have the package's too.
- **Each package has a file of checksums, uploaded after its other files.** That it is
  there says that the package is whole. One file for the whole release would have to be
  replaced with each update.
- **The text is written whole each time, from what GitHub has**: the files of the
  releases, when each was uploaded, and the changelogs at the tags. Nothing is read
  from the text of before. So a run that was cut, or two at once, lose no entry.
- **A new release is a draft until it has every file and every tag.** In an update
  the tag goes first: it says which commit the files are of, and a run of another commit
  adds none to them.
- **`cargo xtask release plan` decides, and the workflow carries it out.** The tests
  cut a run after each step and start it again: it must end as the one that was not cut.
- **The runs that release go one at a time** (`concurrency`, with a queue in which none is
  dropped).

## Consequences

- The tags of the packages (`java-v1.4.0`, `bindings/go/v1.4.0`) have no release. Go, the
  attestations and the jobs of the registries use them as before.
- The number in a link to a file is that of the release, and not always the package's. The
  command `kmipkit-library` of Go and the options of CMake, which download the C libraries,
  have both; `cargo xtask check` compares them with the versions, and the plan with where the library is.
- The releases made up to 1.3.0 stay, and their links go on working. `cargo xtask check` fails for a
  link to a release of one package that was never made.
- All the packages of a run are released, or none: one that fails to upload keeps the others waiting,
  where before each had its own release.
- A run that starts again from nothing, and not with *Re-run failed jobs*, may build other files than
  those a public release got from it before it was cut. It stops with an error rather than replace them.
