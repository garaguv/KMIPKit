# 0042. The C library inside the Java and C# packages, and a command for Go and C++

**Status:** Accepted · 2026-12-17. Adds to
[0008](0008-tls-with-openssl.md) and [0025](0025-publishing-to-registries.md).
Amends [0021](0021-versions-and-releases.md): a fix of OpenSSL is a PATCH of these
packages too

## Context

Up to 1.0.0, a program in Java, C#, Go or C++ needed two downloads: the
package of its language and the archive of a release of the C library,
named to the package with a path. Python's wheels already carried the
library. It was the first thing a new user had to get right, and the first
thing that failed.

A jar and a NuGet package can carry native libraries for several platforms
(sqlite-jdbc does, and NuGet has `runtimes/<rid>/native/` for it). A Go
module cannot without making every download of the repository heavier, and
C++ has no package of its own: CMake builds it from source.

On Linux a library has two ways to have OpenSSL: link the system's
`libssl.so.3`, which gets the distribution's security updates and its FIPS
settings, or carry its own, which runs on a system without OpenSSL 3 (a
minimal container image). Neither serves everyone.

## Decision

1. **Java and C# carry the library, for the five platforms of a release.**
   The jar has `native/<platform>/<library>-<flavour>` and the nupkg
   `runtimes/<rid>/native/<library>-<flavour>`, for the core and for
   crypto-agility, built by the same jobs and from the same commit as the C
   archives, with OpenSSL's licence. A build of a developer has none.
2. **The library inside is the last place looked.** First what the program
   or the environment names, then the system's loader: a library an
   administrator installed wins. One found of another ABI gives way to the
   package's instead of failing; one named still fails, with its reason.
3. **On Linux, both flavours; the system's first.** `system` (the archive's
   library, linked to `libssl.so.3`) is tried, and `bundled` (OpenSSL
   built in) when it does not load. `KMIPKIT_OPENSSL=system|bundled` (Java:
   also `-Dkmipkit.openssl`) forces one; another value is an error, and so
   is `system` on macOS and Windows, which have only `bundled`. The core
   and crypto-agility take the same. `KMIPKIT_LIBRARY` still decides over
   everything, for a library with a newer OpenSSL.
4. **Java copies the library out of the jar safely.** To a new directory
   the process makes, of a random name, owner-only where the system has
   POSIX permissions (`-Dkmipkit.library.extractDir` for a `/tmp` mounted
   `noexec`); the file is removed once loaded, and on Windows, which keeps a
   loaded DLL, what earlier runs left is removed at a later start.
5. **Go and C++ fetch the release archive.** `go run
   .../cmd/kmipkit-library@vX.Y.Z` and the CMake option
   `KMIPKIT_CPP_FETCH_C` download it over HTTPS, check it against the
   release's `SHA256SUMS`, refuse an entry or a link out of its directory,
   and unpack it in a directory of their own. The release they take is the
   one of their commit; `cargo xtask check` keeps the two equal.
6. **Which OpenSSL is in use is a function.** `kmip_openssl_version()`, and
   its counterpart in every language, says the OpenSSL loaded at run time.
   It is an addition: the ABI stays 1, and the bindings still load an older
   library (Go and C++ look it up instead of linking it).
7. **Every package is tried as a user gets it.** The release runs a program
   of an empty project with the jar and the nupkg, on four platforms, with
   no C library on the machine, in the dry run too; nothing is published
   unless it passes.

## What was considered and left out

- **Only `bundled` everywhere**, as the wheels: simpler, but the system's
  updates and FIPS would no longer apply on Linux, where most servers run.
- **Only `system` on Linux**: a program on an image without OpenSSL 3 would
  not start.
- **Choosing the flavour per library**: the core and crypto-agility would
  then run two OpenSSLs in one process for no gain.
- **Python with the system's flavour**: the `manylinux` rules do not let a
  wheel link `libssl`. Python keeps `KMIPKIT_LIBRARY` for it.

## Consequences

- A jar is about 35 MB and a nupkg about 30 MB (measured from the Linux
  build), against tens of kilobytes. Every package that carries OpenSSL is
  in the PATCH a fix of OpenSSL needs: the jars and the NuGet packages join
  the C libraries, the probe and the wheels.
- The release builds both C libraries whenever a jar or a NuGet package is
  built, and keeps what it put in the jars so that the job of Maven Central
  can check its rebuild byte for byte.
- `io.github.kmipkit.NativeLibraries` is public so that the jar of
  crypto-agility can use it; it is not part of the interface.
