# Installing and running

Part of the [Java guide](../java.md). What the binding needs, how to get it
into a project, and how the JVM must be started.

From 1.1.0 on, the jar carries the C library it runs on, for every
platform of a release: add the dependency, start Java with one flag, and
the program runs.

```xml
<dependency>
  <groupId>io.github.kmipkit</groupId>
  <artifactId>kmipkit</artifactId>
  <version>1.6.1</version>
</dependency>
```

```bash
java --enable-native-access=ALL-UNNAMED -cp kmipkit-1.6.1.jar:app.jar app.Main
```

`Kmip.libraryVersion()` and `Kmip.openSslVersion()` say which library and
which OpenSSL the program runs with. What is inside the jar, and how to use
a library of your own instead, is [below](#the-library-inside-the-jar).

The binding is two parts: the Java classes (no dependency but the module
`java.base`; [`Telemetry`](telemetry.md#opentelemetry) alone needs one, that the program adds) and the library itself, in Rust, behind its C ABI
(`libkmipkit_c.so` on Linux, `libkmipkit_c.dylib` on macOS,
`kmipkit_c.dll` on Windows), one build per system and processor. The jar
needs a library of the binary interface it was generated for (its ABI,
`Kmip.abiVersion()`; [the library and the jar](#the-library-and-the-jar)).
Up to 1.0.0 the jar had no library: it came from the archive of a C release
or a build, and the JVM was told where it was
([a library of your own](#a-library-of-your-own)). The jar is tagged
`java-vX.Y.Z`, the C library `c-vX.Y.Z`, each with its own version; the
latest jar is 1.6.1, the latest C library 1.6.1, of ABI 2.

## Requirements

Where the program runs:

| | Version | For |
|---|---|---|
| A Java runtime | 22 or later | The Foreign Function & Memory API (`java.lang.foreign`) is final from Java 22. Java 21 and earlier cannot load the classes: they are compiled for 22. |
| OpenSSL | 3.0 or later, or none | From 1.1.0 on, nothing to install: on Linux the jar's library uses the system's OpenSSL 3 (`libssl.so.3`) if it has one, and else carries its own; on macOS and Windows it carries its own ([which, and why](#the-library-inside-the-jar)). A library of your own built from source, or from a Linux archive of a C release, needs the system's. |

To build the jar and the library from source, also:

| | Version | For |
|---|---|---|
| Maven | 3.9 or later | Building the jar. The build refuses older ones. |
| Rust | 1.94 or later | Building the native library ([platforms.md](../platforms.md#what-every-language-needs)). |
| OpenSSL's headers | 3.0 or later | Building the native library. |
| A C compiler | | The Rust build of OpenSSL's bindings needs one. The binding itself has no C code. |

On Windows no option of the JVM is needed: the library works around
[a defect of the JDKs before 28](troubleshooting.md#on-windows-without-a-report)
that can end a program in a native library.

TLS is done by the native library, not by the JDK: `javax.net.ssl`,
`KeyStore` and the JDK's trust store play no part
([Connecting](connecting.md#openssl-not-the-jdks-tls)).

## In a Maven or Gradle project

The coordinates are **`io.github.kmipkit:kmipkit:<version>`**, published to
Maven Central by the release workflow with the release `java-vX.Y.Z`
([releases](../releases.md#maven-central)): the jar, its sources and its
Javadoc, each with a GPG signature (`.asc`) made with the project's
release key ([a signature from Maven
Central](../releases.md#a-signature-from-maven-central)). The jar of Maven
Central is the jar of the GitHub release, with the C library inside from
1.1.0 on ([the library inside the jar](#the-library-inside-the-jar)). The group id is
expected to move to a domain of the project's own in a future MAJOR
version ([stability](stability.md#the-maven-coordinates)).

Maven:

```xml
<dependency>
  <groupId>io.github.kmipkit</groupId>
  <artifactId>kmipkit</artifactId>
  <version>1.6.1</version>
</dependency>
```

with `<maven.compiler.release>22</maven.compiler.release>` or later, and for
the tests, the flag of [native access](#native-access) in the `argLine` of
the Surefire plugin (with 1.0.0, or a library of your own, also
`-Dkmipkit.library.path=/path/to/libkmipkit_c.so`):

```xml
<plugin>
  <artifactId>maven-surefire-plugin</artifactId>
  <configuration>
    <argLine>--enable-native-access=ALL-UNNAMED</argLine>
  </configuration>
</plugin>
```

Gradle (Kotlin DSL):

```kotlin
plugins { application }

repositories { mavenCentral() }

dependencies { implementation("io.github.kmipkit:kmipkit:1.6.1") }

val kmipkitFlags = listOf("--enable-native-access=ALL-UNNAMED")
application {
    mainClass = "app.Main"
    applicationDefaultJvmArgs = kmipkitFlags
}
tasks.withType<Test> { jvmArgs(kmipkitFlags) }
```

The Maven dependency and the Gradle file were tried by hand against the test
server of the repository (Maven 3.9, Gradle 9, Java 25), before the first
release, with the jar taken from the local Maven repository (`mavenLocal()`
in Gradle) where `mvn install` had put it; the Surefire lines are those of
the binding's own `pom.xml`. In the continuous integration, the two other
packages of the project (`kmipkit-agility` and the Spring Boot starter) take
the jar as a Maven dependency; no job builds a Gradle project that depends on
it.

To use a version of the binding that is not released (a commit of `main`),
build it from source: `mvn install` puts it in the local Maven repository
under the version of its `pom.xml`, and Gradle reads that repository with
`repositories { mavenLocal() }`; that jar has no C library inside
([building from source](#building-from-source)). Services and plugins that
build a dependency from its Git address (JitPack, Gradle's source
dependencies) were not tried; one that did would build only the jar, not
the native library.

For a team, the same three jars can be put in the organisation's own
repository manager (as a proxy of Maven Central, or with its usual `deploy`
step); from 1.1.0 on the C library goes with them, inside the jar.

## From a release's files

[The release of KMIPKit](../releases.md#one-release-for-every-package) has the jar and the native library, each with its
own version ([what a release contains](../releases.md#what-a-release-contains)); up to 1.3.0 each
had a release of its own, `java-vX.Y.Z` and `c-vA.B.C`.
Check what you download against its checksums and its
attestations first ([checking a download](../releases.md#checking-a-download)).

**The native library.** From 1.1.0 on the jar has it, and this is needed
only for [a library of your own](#a-library-of-your-own) (and for 1.0.0):
the archive of `kmipkit_c` A.B.C for the platform the program runs on,
`kmipkit_c-A.B.C-<platform>.tar.gz` (`.zip` on Windows), of the ABI the jar
was generated for, the release it was generated against or a newer one
([the library and the jar](#the-library-and-the-jar)). The platforms are
`linux-x86_64`, `linux-aarch64`, `macos-arm64`, `macos-x86_64` and
`windows-x86_64` ([which systems each runs on](../releases.md#what-a-release-contains)).
Unpack it anywhere: the library is one file of it, and the JVM is given
that **file**:

| Platform | The file, in the unpacked archive | |
|---|---|---|
| Linux | `lib/libkmipkit_c.so` | Links to the system's OpenSSL 3. |
| macOS | `lib/libkmipkit_c.dylib` | OpenSSL inside. |
| Windows | `bin/kmipkit_c.dll` | OpenSSL inside. |

```bash
curl -LO https://github.com/garaguv/KMIPKit/releases/download/v1.6.1/kmipkit_c-1.6.1-linux-x86_64.tar.gz
tar -xzf kmipkit_c-1.6.1-linux-x86_64.tar.gz
java --enable-native-access=ALL-UNNAMED \
     -Dkmipkit.library.path=$PWD/kmipkit_c-1.6.1-linux-x86_64/lib/libkmipkit_c.so \
     -cp kmipkit-1.6.1.jar:app.jar app.Main
```

`-Dkmipkit.library.path` names the file, not its directory
([finding the native library](#finding-the-native-library)). The headers,
the static library and `kmipkit.pc` of the archive are for C programs:
Java needs none of them. [What to ship](#what-to-ship) is the same as for
a build.

**The jar, without Maven Central.** The release has
`kmipkit-X.Y.Z.jar`, `kmipkit-X.Y.Z-sources.jar`,
`kmipkit-X.Y.Z-javadoc.jar` and `kmipkit-X.Y.Z.pom`: the files Maven
Central serves, without their signatures. A program run by hand needs only
the jar, on the class path; the jar has no dependency. To use them from
Maven or Gradle without Maven Central, put them in the local Maven
repository:

```bash
mvn install:install-file -Dfile=kmipkit-1.6.1.jar -DpomFile=kmipkit-1.6.1.pom \
    -Dsources=kmipkit-1.6.1-sources.jar -Djavadoc=kmipkit-1.6.1-javadoc.jar
```

The project then depends on `io.github.kmipkit:kmipkit` as in
[the section above](#in-a-maven-or-gradle-project), reading `mavenLocal()`.

## Building from source

For a platform no C release has an archive for, a library that links to
the system's OpenSSL everywhere, or a commit that is not released. The jar
`mvn install` makes has no C library inside (the release puts it in with
`-Dkmipkit.native=<directory>`): the program is given the one cargo builds.

```bash
git clone https://github.com/garaguv/KMIPKit
cd KMIPKit
cargo build -p kmipkit-ffi --release                     # target/release/libkmipkit_c.so
mvn -q -f bindings/java/pom.xml install -DskipTests
```

`--release` is the build to deploy: about a tenth of the size of the debug
build that `cargo build -p kmipkit-ffi` leaves in `target/debug/`, which is
over 100 MB on Linux. Both behave the same.

`mvn install` compiles the classes, makes three jars in
`bindings/java/target/` and copies them to the local Maven repository
(`~/.m2/repository/io/github/kmipkit/kmipkit/1.6.1/`):

| File | What |
|---|---|
| `kmipkit-1.6.1.jar` | The library. |
| `kmipkit-1.6.1-sources.jar` | Its sources, for the IDE. |
| `kmipkit-1.6.1-javadoc.jar` | Its Javadoc, for the IDE. |

`-DskipTests` skips the tests of the binding, which need the debug build of
the native library and of the test server
(`cargo build -p kmipkit-ffi -p kmipkit-test-server`); without the flag,
`mvn install` runs them ([how it is tested](internals.md#how-it-is-tested)).
A jar built at a commit after a release still says the version of its
`pom.xml`, which is the last release's until the next one is prepared: in
the local Maven repository it takes the place of the released jar of that
version.

**Kotlin and Scala** call the same classes: there is nothing Java-only in
the interface (no annotation processor, no reflection asked of the caller).
The classes carry no nullability annotations, so Kotlin sees platform types;
the Javadoc of each method says when it returns null. Neither language is
tested by this project.

## Native access

The binding calls native code, which Java treats as a *restricted*
operation: the JVM wants to be told that the program allows it.

```bash
java --enable-native-access=ALL-UNNAMED -cp kmipkit-1.6.1.jar:app.jar app.Main
```

| The jar is on | Flag |
|---|---|
| The class path (`-cp`, the usual case) | `--enable-native-access=ALL-UNNAMED` |
| The module path (`--module-path`) | `--enable-native-access=io.github.kmipkit` |

`ALL-UNNAMED` allows native calls to everything on the class path, not only
to this jar: the class path has no finer grain. The module path has, and
names this library alone.

**Without the flag** Java 22 to 25 still run the program, and print this on
standard error the first time the library is used:

```text
WARNING: A restricted method in java.lang.foreign.SymbolLookup has been called
WARNING: java.lang.foreign.SymbolLookup::libraryLookup has been called by io.github.kmipkit.Library in an unnamed module (file:/app/lib/kmipkit-1.6.1.jar)
WARNING: Use --enable-native-access=ALL-UNNAMED to avoid a warning for callers in this module
WARNING: Restricted methods will be blocked in a future release unless native access is enabled
```

As the last line says, a later Java will refuse instead of warning. Java 24
and later can be told to refuse already, which is what that future looks
like:

```text
$ java --illegal-native-access=deny -cp kmipkit-1.6.1.jar:app.jar app.Main
Exception in thread "main" java.lang.UnsatisfiedLinkError: native access is denied to KMIPKit: start Java with --enable-native-access=ALL-UNNAMED, or =io.github.kmipkit for a jar on the module path (docs/java/install.md#native-access)
Caused by: java.lang.IllegalCallerException: Illegal native access from an unnamed module (file:/app/lib/kmipkit-1.6.1.jar)
```

So: give the flag now, wherever the JVM is started.

| Started by | Where the flag goes |
|---|---|
| `java` on a command line or in a script | On the command line, before `-cp` or `-jar`. |
| `java -jar app.jar` | The same; or the line `Enable-Native-Access: ALL-UNNAMED` in the manifest of `app.jar` itself. |
| Something that hides the command line | The environment variable `JDK_JAVA_OPTIONS`, which the `java` launcher reads. |
| Maven Surefire, Gradle | `argLine`, `jvmArgs`: [above](#in-a-maven-or-gradle-project). |

The manifest of `kmipkit-1.6.1.jar` has `Enable-Native-Access: ALL-UNNAMED`
too, but Java reads that attribute only from the jar given to `java -jar`:
it serves the command of the jar ([the probe](probe.md#the-command)), and for
a library on the class path it changes nothing.

## Finding the native library

The library is loaded the first time a class of the binding needs it, once
per JVM. It is looked for in this order:

| | Where | Meant for |
|---|---|---|
| 1 | The file named by the system property `kmipkit.library.path` | A deployment that knows where it put the file: `-Dkmipkit.library.path=/opt/app/lib/libkmipkit_c.so` |
| 2 | The file named by the environment variable `KMIPKIT_LIBRARY` | The same, when the command line is not yours. |
| 3 | From 1.1.0 on, the one inside the jar | Everything else: [the library inside the jar](#the-library-inside-the-jar). |
| 4 | One installed on the system: `libkmipkit_c.so.3`, then `libkmipkit_c.so` (the number is the ABI; macOS: `libkmipkit_c.3.dylib`, `libkmipkit_c.dylib`; Windows: `kmipkit_c.dll`): on Linux where its loader looks (`LD_LIBRARY_PATH`, the system's directories), on macOS in `/usr/local/lib`, and on each system in the directories of `java.library.path` | A jar built without the libraries, or a platform it has none for. |

The first two name the **file**, not its directory. A file named and not
found, or not usable, is an error at once; the search does not go on to the
next row. A library installed on the system is the last, from 1.6.0 on: the
property or the variable names it if it is the one to use. The working directory is not searched: the entries of
`java.library.path` that are not whole paths are left out. On Windows, from 2.0.0 on, `PATH` is not
searched: when the property is not given, the JVM puts in it the directory of `java.exe`, those of the
system and then those of `PATH`, which are left out. To use a library that is in one of them, name the
file with `kmipkit.library.path`.

A program with more rights than who started it (setuid, setgid, or a file with
capabilities) does not read `KMIPKIT_LIBRARY`, `KMIPKIT_AGILITY_LIBRARY` nor
`KMIPKIT_OPENSSL`: who started it wrote its environment. The properties serve
there. On macOS, from 2.0.0 on, row 4 has for such a program only the directories that are root's and
in which nobody else may write.

The file's own dependencies are found by the system, not by Java: OpenSSL 3
must be where the system's loader finds it, unless the library carries it
(the jar's on macOS and Windows, its second one on Linux, and the macOS and
Windows archives of a C release do). For a library built from
source on Windows, that means the directory of OpenSSL's DLLs in `PATH`
(`C:\Program Files\OpenSSL\bin` in the project's tests).

Only 64-bit systems are supported: the binding refuses to load on a 32-bit
JVM.

A library that cannot be used fails no class of the binding: every use of
it throws the same `UnsatisfiedLinkError`, which names the file and why.

When it is not found, see
[troubleshooting](troubleshooting.md#unsatisfiedlinkerror-the-library-is-not-found).

### The library inside the jar

From 1.1.0 on, the jar has the C library of the same release of the
repository for `linux-x86_64`, `linux-aarch64`, `macos-arm64`,
`macos-x86_64` and `windows-x86_64`, in `native/<platform>/`, with
OpenSSL's licence (`native/LICENSE-OpenSSL.txt`). Two on Linux, one
elsewhere:

| Platform | `system`: linked to the system's OpenSSL 3 | `bundled`: OpenSSL built in |
|---|---|---|
| Linux | Tried first: the distribution's updates of OpenSSL, and its configuration, apply; [with a FIPS provider](../fips.md). | Used when the first does not load (no `libssl.so.3`). |
| macOS, Windows | None: the system has no OpenSSL to link to. | Used. |

`KMIPKIT_OPENSSL=system` or `bundled` (or `-Dkmipkit.openssl=`) takes only
that one; `system` on macOS or Windows is an error, as is any other value
([configuration](../configuration.md#the-library-inside-the-packages)).
`Kmip.openSslVersion()` says which OpenSSL is in use. A fix of OpenSSL
reaches the `bundled` library only with a new release of the jar
([releases](../releases.md#openssl-in-the-prebuilt-libraries)).

Java cannot load a library from inside a jar: it is copied to a new
directory first, made by the process with a random name and open to its user
only (on Windows, from 1.6.0 on, with an access list; a disk that has none is
refused), under `java.io.tmpdir`.
`-Dkmipkit.library.extractDir=<directory>` puts it elsewhere, for a
`/tmp` mounted `noexec`. On Linux and macOS the copy is removed as soon as
it is loaded, and the directory when the program ends. Windows does not let
a loaded DLL be removed: the copy stays until a later start removes what
no program uses any more (directories `kmipkit-native-*` older than an
hour).

The jar of kmipkit-agility does the same for its library, and takes the
OpenSSL the core's took ([agility](agility.md)).

### A library of your own

A library built from source, one with a newer OpenSSL, or one for a
platform the jar does not cover: name it with `-Dkmipkit.library.path` or
`KMIPKIT_LIBRARY` (rows 1 and 2 above). From the archive of a C release, as 1.0.0 needed:
[from a release's files](#from-a-releases-files).

### The library and the jar

The jar is generated for one binary interface of the C library, its ABI
(`Abi.ABI_VERSION`, `3` today). When the library is loaded, the jar asks
it its ABI (`kmip_abi_version()`) and refuses one of another, unless the
system property `kmipkit.library.checkAbi` is `false`
([troubleshooting](troubleshooting.md#the-library-has-another-abi)).
`Kmip.abiVersion()` gives the ABI of the library loaded,
`Kmip.libraryVersion()` its version, and `Kmip.libraryPath()` (from 1.3.0 on)
its file ([diagnostics](diagnostics.md#without-a-server)), for information.

A jar and a library work together when they have the same ABI and the
library is the release the jar was generated against, or a newer one
([releases](../releases.md#the-abi-of-the-c-library)). The jar of
`java-v1.6.1` and the library of `c-v1.6.1` are such a pair, and so are a
jar and a library built from the same commit.

## The module path

The jar has no `module-info`: it is an automatic module named
`io.github.kmipkit` (the `Automatic-Module-Name` of its manifest). A modular
program writes `requires io.github.kmipkit;` and is started like this:

```bash
java --module-path kmipkit-1.6.1.jar:app.jar \
     --enable-native-access=io.github.kmipkit \
     -Dkmipkit.library.path=/opt/app/lib/libkmipkit_c.so \
     --module app/app.Main
```

Loading the automatic module this way, with the flag naming it, was run by
hand on Java 22 and 25. The tests of the project use the class path. A
runtime image made with `jlink` was not tried: `jlink` does not take
automatic modules.

## What to ship

| | |
|---|---|
| `kmipkit-X.Y.Z.jar` | With the program's other jars. From 1.1.0 on it carries the native library: nothing else to ship. |
| The flag | `--enable-native-access`. |
| A library of your own, if any | One build per system and processor the program runs on, of the jar's ABI ([the library and the jar](#the-library-and-the-jar)), named with `-Dkmipkit.library.path` unless it is on the system's path; and OpenSSL 3 on the machine, unless the library carries it. |

On Linux the native library also links to the C library it was built
against (glibc): build it on a system no newer than the oldest it runs on.
A build for musl (Alpine) is not tested.

## Where it is tested

On every change, and every week, `.github/workflows/java.yml` builds the
native library and runs the whole test suite of the binding (`mvn install`)
on six combinations:

| | Java 22 | Java 25 |
|---|:---:|:---:|
| Linux x86-64 (`ubuntu-latest`) | yes | yes |
| macOS arm64 (`macos-latest`) | yes | yes |
| Windows x86-64 (`windows-latest`) | yes | yes |

The JDK is Eclipse Temurin. 22 is the oldest Java the binding runs on; 25 is
the long-term-support release current when this was written. Other JDK
builds and the versions between are not tested. What no job covers (Linux on
arm64, musl, 32-bit systems) is in
[platforms.md](../platforms.md#what-is-not-tested).
