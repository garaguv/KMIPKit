# Stability of the Java interface

Part of the [Java guide](../java.md). What can be relied on today, what can
change, and how to live with that. The project's releases, versions and
promises that hold for every language are in [releases](../releases.md) and
[governance](../evaluating/governance.md#releases-and-versions); this page
is what they mean for a Java program.

## Current status

| | Today |
|---|---|
| Version | `1.4.0` in `bindings/java/pom.xml`, the jar's own: the C library has its own version ([releases](../releases.md#each-package-has-its-own-version)). |
| Releases | 0.1.0, 0.2.0, 0.3.0, 0.4.0, 1.0.0, 1.1.0, 1.1.1, 1.2.0, 1.3.0 and 1.4.0, tagged `java-v1.4.0`. The release workflow builds each one, with the jar, its sources, its Javadoc and the pom, and publishes those files to Maven Central, signed, as `io.github.kmipkit:kmipkit:X.Y.Z` ([releases](../releases.md#maven-central)). The Javadoc is the `-javadoc.jar` published with it; the project hosts no Javadoc web site. |
| Changelog | [`bindings/java/CHANGELOG.md`](../../bindings/java/CHANGELOG.md): a section per release, and what is not released yet under *Unreleased*. |
| Compatibility promise | Semantic Versioning by compatibility. From 1.0.0 on, only a MAJOR version breaks a program: a MINOR adds, a PATCH fixes, and what is deprecated is said one MINOR before it is removed ([what a version number says](../releases.md#what-a-version-number-says)). 1.5.0 is the one exception ([why](../decisions/0084-one-way-in-the-eight-languages.md), [what to change](../upgrading-to-1.5.0.md)). Between two releases, the interface of `main` can change from one commit to the next. |
| The jar and the native library | Two files, released apart. The jar is generated for one ABI of the C library (`Abi.ABI_VERSION`, `2`) and refuses a library of another when it loads it (`-Dkmipkit.library.checkAbi=false` turns that off). They work together when they have the same ABI and the library is the release the jar was generated against or newer ([the library and the jar](install.md#the-library-and-the-jar)). |

A jar built from a clone says the version of its `pom.xml`, which stays
the last release's until the next release is prepared: a build of `main`
after 1.4.0 also says `1.4.0`. For such a build, the commit it was built
from is what tells it apart from the release:

```bash
git -C KMIPKit rev-parse HEAD          # which commit the jar and the library were built from
```

Write it down where a reviewer reads it (the project's README, the image's
labels), since the jar in the local Maven repository does not carry it.

## What does not change

| What | Why it can be relied on |
|---|---|
| The number of each `ErrorKind` (`kind.number()`) | A number is never changed or used again; a new kind gets the next one ([decision 0018](../decisions/0018-errors-have-a-kind-with-a-number.md)). A test of the library holds the list, and the Java enum is generated from the C header. |
| Which kind comes from where (`origin()`, and whether the exception is a `KmipServerException` or a `KmipLibraryException`) | Part of the interface, as the numbers are ([decision 0032](../decisions/0032-where-an-error-comes-from-and-the-librarys-logs.md)). |
| The constants of `io.github.kmipkit.spec` | Tags, enumerations and masks are generated from the tables of the specification, named as it names them ([codegen.md](../codegen.md)). A value never changes: it is the specification's number. |
| What is sent by default | What KMIP says. What a particular server needs is a setting that is off by default, never a new default ([decision 0013](../decisions/0013-standard-first-flexible-on-request.md)). |
| The oldest Java | 22: the build refuses an older JDK (the enforcer rule of `pom.xml`), and CI runs every test on 22 and on 25 ([where it is tested](install.md#where-it-is-tested)). |
| No dependency that a program gets | The jar uses `java.base`. The only dependency of its `pom.xml` is optional: the OpenTelemetry API, which a program that uses [`Telemetry`](telemetry.md#opentelemetry) adds itself. Another would be a change of `pom.xml` that a reviewer sees. |

## The Maven coordinates

`io.github.kmipkit:kmipkit:<version>`, and the Java package
`io.github.kmipkit` (with `io.github.kmipkit.spec`,
`io.github.kmipkit.types`, `io.github.kmipkit.vendors` and `io.github.kmipkit.telemetry`), which is also the name of the automatic
module.

**They are expected to move.** `io.github.kmipkit` is the namespace that the
GitHub organisation `KMIPKit` gives on Maven Central, without a domain.
When the project has a domain of its own, the group id and the Java package
move to it:

- in a **MAJOR** release of the Java binding (a program has to change its
  imports and its dependency), announced in its
  [changelog](../../bindings/java/CHANGELOG.md) before it is made;
- with a **relocation pom** published under the old coordinates, so that
  Maven and Gradle tell whoever asks for `io.github.kmipkit:kmipkit` where
  the new artifact is.

No domain has been chosen, and there is no date. Until then the
coordinates and the package do not change.

## What can change

Everything public of the jar stays as it is until a MAJOR release: the names
of classes and methods, what a setter takes, what a response gives. A MINOR
release adds to it, in the ways below.

The generated classes follow the C header. A field added to an operation
there is one more setter of its request, which breaks nothing, and one more
component of its response record, which breaks code that calls the
record's constructor or takes it apart with a record pattern
(`if (response instanceof GetResponse(var a, var b, ...))`). Read responses
with their accessors, `response.uniqueIdentifier()`, and such a change
passes unseen. A new KMIP version that adds a field is a MINOR release of the
jar, so this is the one change of a MINOR that such code has to follow. The
records written by hand may grow too, at their end and with the constructor
they had: 1.2.0 adds components to `Event` and, in kmipkit-agility, to
`InventoryKey` and `Inventory`.

KMIP 3.0 is still a draft at OASIS. What the library has of it follows the
draft, and will follow the standard if it changes.

The format of a server profile file is settled: a file with `format: 1`
will be read the same way by every later version
([format](../profiles/format.md)).

`io.github.kmipkit.NativeLibraries` is public only so that the jar of
kmipkit-agility can load its library as the core's does: it is not part of
the interface and may change in any release. What is stable of the library
inside the jar (from 1.1.0 on) is how to choose it: `KMIPKIT_OPENSSL`,
`-Dkmipkit.openssl`, `-Dkmipkit.library.extractDir`, and that a library
named or installed comes first ([installing](install.md#the-library-inside-the-jar));
where in the jar it is, and its file names, are not.

Of what [the probe](probe.md) gives, decide by `ProbeOutcome`, `ProbeRemains`,
`ProbeExit`, and the names in `setting()` and `value()`. Its
texts, its report and what its command prints are for people, and change
between versions ([what can change](../probe.md#what-can-change)).

## How the interface grows without breaking

| What may be added | What a program does about it |
|---|---|
| A value of an enumeration of KMIP, or a vendor's | Nothing: enumerations are `int`, so a value the jar has no constant for is sent and received as it is, and `Kmip.valueName` returns null for it. |
| A kind of error | `ErrorKind` is a Java `enum`. A kind of a newer native library that this jar does not know is read as `INTERNAL`. A `switch` over `kind()` with a `default` keeps compiling when a jar adds a constant; one without needs a new case. |
| The text of an exception | `getMessage()`, `hint()`, `detail()` and the lines of the logs are for people, and change between versions: decide by the class, `kind()` and `resultReason()`. |
| What the probe found (`ProbeOutcome`, `ProbeRemains`, `ProbeExit`) | A number of a newer native library that this jar does not know is kept, in `number()`. They are classes with constants, not `enum`s, so a `switch` is over `number()`. |
| An event of the trace | A kind of a newer native library is `EventKind.OTHER`, with its `text()`. A newer jar adds constants (`CALL` and `POOL_WAITED` in 1.2.0), and a trace receives them: a `switch` over `kind()` needs a `default` that ignores what it does not know. |
| A setting | A new setter of `ClientOptions`. A setting not set is the library's default. |
| A [shortcut](shortcuts.md) or a method of one | Nothing: a start is a new method of `Shortcuts` and `AsyncShortcuts`, which no class outside the binding can implement (they are sealed), and a refinement a new method of its class. |

```java
static String advice(KmipException error) {
    return switch (error.kind()) {
        case CONNECTION, TIMEOUT -> "the server may be down: try later";
        case SERVER -> "the server refused: " + error.resultMessage();
        default -> error.getMessage();
    };
}
```

## The JVM

| | |
|---|---|
| The Foreign Function & Memory API | Final since Java 22 (JEP 454): nothing of the binding uses a preview or incubator API. |
| `--enable-native-access` | Without it, Java 22 to 25 warn. Java has said that a future release will refuse instead (JEP 472); the flag is what keeps a program working then ([native access](install.md#native-access)). |
| Virtual threads | A native call pins its virtual thread in every Java so far ([virtual threads](concurrency.md#virtual-threads)). If a later Java changes that, the binding needs no change to benefit. |
| Raising the minimum | Not decided: there is no policy, such as "the last two long-term-support releases". Raising it changes `maven.compiler.release` and the enforcer rule, so the build says so. |

## Upgrading from one release to another

### From 0.4 to 1.0

Change the version in the `pom.xml` (or the Gradle file), and take the native
library 1.0.0 (`c-v1.0.0`) or newer with it: with an older one the new
features, such as the request hook, fail. Nothing was removed or renamed. One
thing may stop compiling: a `switch` expression over `ErrorKind` without a
`default`, because there is a new kind, `REFUSED`:

```diff
 String advice = switch (error.kind()) {
     case SERVER -> "the server refused";
     // ... a case per kind ...
+    default -> error.getMessage();
 };
```

What compiles and behaves in another way:

- **A server that does not follow KMIP.** Some answers that were taken are
  refused now, such as one of a KMIP 2.x batch without its *Unique Batch Item
  ID*: they are under *Changed* in the changelog of
  [the C library](../../crates/kmipkit-ffi/CHANGELOG.md). For the batch,
  `IdentifierCheck.OFF` takes the answers by their position, as 0.4.0 did.
- **Values that were changed without a word** throw now: a negative size, a
  text with half of a surrogate pair, an identifier with a NUL character.
- **A program that a server sends requests to** (`Client.serve`, `Listener`).
  A batch stops at the first request that fails, unless it says *Continue*,
  and a message with a critical *Message Extension* is refused.
- **The `timeout`** bounds the whole TLS handshake, not each read and write of
  it.

### Any other

The changelog says what each release changed or removed, and how to move.

1. Read the changelog of the Java binding between the two versions, and
   that of the C library if its release changes too.
2. Change the version of the dependency. The compiler finds what was
   renamed. What it cannot find is a change of behaviour, and those are the
   entries to read: a default, what is retried, what is validated.
3. A new jar may need a newer `kmipkit_c`: the release that has the jar has
   that library too, and says its ABI. A newer
   release of `kmipkit_c` of the same ABI can replace the library alone:
   that is how a fix of the library reaches a program
   ([releases](../releases.md#which-packages-a-change-releases)).
4. Run the program against your server before trusting it. The library is
   tested against three real servers
   ([what was tested](../interop.md#servers-tested)); yours may be another.

**A program built from commits of `main`** stays at one commit and writes
down which; to move, it reads
`git log <old>..<new> -- bindings/java crates/kmipkit-ffi crates/kmipkit`,
builds both parts again from the new commit, and deploys the new jar and
the new native library together, never one of them alone
([when native code fails](safety.md#when-native-code-fails)).

A program that keeps the binding behind an interface of its own has one
place to change
([how](../evaluating/adoption.md#keeping-it-behind-an-interface-of-your-own)).

## Known gaps

- A hosted Javadoc web site: the Javadoc is the `-javadoc.jar` on Maven
  Central, or built from a clone.
- A native library inside the jar for a platform the C release has no
  archive for (Linux on musl, 32-bit systems, Windows on arm64): it is
  built from source there ([building from source](install.md#building-from-source)).
- A check, when loading, that the native library is the very build the jar
  was made with: the jar checks the ABI, not the release
  ([the library and the jar](install.md#the-library-and-the-jar)).
- No tool in CI compares the Java interface between commits.
- A long-term-support branch or backports.
- A policy for raising the minimum Java.
- A recipe for publishing the jar to an organisation's repository manager.
