# Stability

What can be relied on today, and what can change. The project's releases
and the promises that hold for every language are in
[releases](../releases.md) and
[governance](../evaluating/governance.md#releases-and-versions); the C
interface the package is built on has its own page,
[C stability](../c/stability.md), and everything said there holds here.

## Current status

| | Today |
|---|---|
| Version | `1.4.0`: `kmipkit.__version__`, and `version` in `pyproject.toml` (`cargo xtask check` fails if they differ). The package's own: the native library has its own version (`kmipkit.library_version()`, `1.4.0` today) and its ABI (`kmipkit.abi_version()`, `2`). |
| Releases | 0.1.0, 0.2.0, 0.3.0, 0.4.0, 1.0.0, 1.1.0, 1.2.0, 1.3.0 and 1.4.0, tagged `python-v1.4.0`. The release workflow builds each one: the sdist, and a wheel per platform with the library inside ([releases](../releases.md#what-a-release-contains)), and publishes them to PyPI, from where `pip install kmipkit` takes them ([install](install.md#from-pypi)). |
| Classifier | `Development Status :: 5 - Production/Stable`. |
| Changelog | [`bindings/python/CHANGELOG.md`](../../bindings/python/CHANGELOG.md): a section per release, and what is not released yet under *Unreleased*. |
| Compatibility promise | Semantic Versioning by compatibility. From 1.0.0 on, only a MAJOR version breaks a program: a MINOR adds, a PATCH fixes, and what is deprecated is said one MINOR before it is removed ([what a version number says](../releases.md#what-a-version-number-says)). 1.5.0 is the one exception ([why](../decisions/0084-one-way-in-the-eight-languages.md)). Between two releases, the names, signatures and behaviour of `main` can change from one commit to the next. |
| Maintainers | One. |

## The package and the library

The package describes every function and structure of the native library
to `ctypes` from a table generated from the C headers
([internals](internals.md#how-it-is-made)), for one binary interface of
the library, its ABI (`kmipkit._ffi.KMIP_ABI_VERSION`, `2`). When it loads
a library, it checks that its ABI (`kmip_abi_version()`) is the package's
and that every function of 1.0.0 is there, and refuses a library of
another ABI or that lacks one (`load_library(check_abi=False)` takes a
library of another ABI anyway). What came after 1.0.0 may be missing: it raises
`NotImplementedError` when it is called
([troubleshooting](troubleshooting.md#the-library-is-not-found)).

A package and a library work together when they have the same ABI and the
library is the release the package was generated against, or a newer one
([releases](../releases.md#the-abi-of-the-c-library)). A wheel of a
release carries such a library inside it. With the sdist, or from a
clone, **install the package and build the library from the same
checkout** (for the sdist of 1.4.0, the tag `c-v1.4.0`), and rebuild both
together. A library that claims
the package's ABI and lays out a structure otherwise (built apart from a
modified source, or loaded with the check turned off) loads and then
reads or writes memory wrongly; nothing can check that.

## What does not change

| What | Why it can be relied on |
|---|---|
| The numbers of `Status` and the exception class of each | The kinds of error of the library, never renumbered ([decision 0018](../decisions/0018-errors-have-a-kind-with-a-number.md)). A test checks that every class is in [the exceptions](errors.md). |
| Which kind comes from where (`error.origin`, and whether the class is under `KmipServerError` or `KmipLibraryError`) | Part of the interface, as the numbers are ([decision 0032](../decisions/0032-where-an-error-comes-from-and-the-librarys-logs.md)). |
| The names and numbers of `kmipkit.constants` | KMIP's, generated from the tables of the specification and named as it names them. They change only if the specification does (KMIP 3.0 is still a draft at OASIS). |
| The names of the operations and fields | The specification's, in snake case; the methods are those of the Rust library. |
| What is sent by default | What KMIP says. What a particular server needs is a setting, off by default ([decision 0013](../decisions/0013-standard-first-flexible-on-request.md)). |
| The generated modules match the headers | `cargo xtask python --check` fails in CI if they do not. |

## The public interface

The public interface is what `kmipkit`, `kmipkit.constants`,
`kmipkit.operations`, `kmipkit.structures`, `kmipkit.vendors`,
`kmipkit.errors`, `kmipkit.aio`, `kmipkit.probe`, `kmipkit.envelope`,
`kmipkit.blind_index`, `kmipkit.byok`, `kmipkit.transfer`, `kmipkit.jws`,
`kmipkit.cryptography`, `kmipkit.sqlalchemy` and `kmipkit.telemetry` export
(their `__all__`), and what this guide describes. `kmipkit.client`,
`kmipkit.item`, `kmipkit.attributes`, `kmipkit.batch` and `kmipkit.serve`
export nothing that `kmipkit` does not: import their names from `kmipkit`.
The modules whose
name starts with `_` (`_ffi`, `_library`, `_convert`, `_values`, `_life`,
`_names`, `_core`, `_logs`, `_shortcuts`, `_vendor_cosmian`) are not part of it, nor is anything else with a leading
`_`.

## What can change

[The public interface](#the-public-interface) stays as it is until a MAJOR
release: the names of classes, methods and keyword arguments, what an argument
takes, the fields of a response, the exception classes. A MINOR release adds to
it, in the ways below.

The generated classes follow the C header. A field added to an operation
there is one more keyword argument of its method and its request class,
which breaks nothing for a program that passes them by keyword, and one
more field of its response, which breaks only code that builds a response
itself with positional arguments or unpacks it with `dataclasses.astuple`.
Read responses by their fields, `response.unique_identifier`, and such a
change passes unseen.

KMIP 3.0 is still a draft at OASIS. What the library has of it follows the
draft, and will follow the standard if it changes.

The format of a server profile file is settled: a file with `format: 1`
will be read the same way by every later version
([format](../profiles/format.md)).

Of what [the probe](probe.md) gives, decide by `ProbeOutcome`, `ProbeRemains`,
`ProbeExit`, and the names in `setting` and `value`. Its
texts, its report and what its command prints are for people, and change
between versions ([what can change](../probe.md#what-can-change)).

## How the interface grows without breaking

| What may be added | What a program does about it |
|---|---|
| A value of an enumeration of KMIP, or a vendor's | Nothing: a response gives plain `int`s, so a number with no member yet is received as it is, and `value_name` returns `None` for it. |
| A field of a request or a response | Pass fields by keyword: the methods of operations take only keywords, but for the arguments of the Rust call that the 24 shortcuts take first, by position or by name, in Rust's order ([shortcuts](shortcuts.md#starting-calls)). New fields come with a default. |
| A kind of error (`Status`) | A kind of a newer native library that this package does not know is raised as an `InternalError`, of kind `Status.INTERNAL`. Catch `KmipError` last, as [what to catch](errors.md#what-to-catch) does, and a new subclass is caught too. |
| The text of an error | `message`, `hint`, `detail` and the lines of the logs are for people, and change between versions: decide by the class, `kind`, `origin` and `result_reason`. |
| A kind of event of the trace | `Event.kind` is a plain `int` for a kind this package has no `EventKind` member for: ignore what you do not know. |
| A setting | A new field of `Options`, `Call`, `Batch` and `Settings`, with a default that keeps today's behaviour. |
| A [shortcut](shortcuts.md), or a keyword of one | A new method or keyword argument; nothing changes for what exists. |

```python
from kmipkit import KmipError, KmipServerError, TimeoutFailure


def advice(error: KmipError) -> str:
    if isinstance(error, TimeoutFailure) or error.is_connection_failure:
        return "the server may be down: try later"
    if isinstance(error, KmipServerError):
        return f"the server refused: {error.result_message}"
    return error.message
```

## Upgrading from one release to another

### From 0.4 to 1.0

`pip install --upgrade kmipkit`. A wheel carries the library it needs; with
the sdist, build the library 1.0.0 (`c-v1.0.0`) or newer, as the package
refuses a library that lacks a function of 1.0.0, and best the one of the
same release, which has all that the package can call. No class, method or
argument was removed or renamed. What some programs have to change:

| What changed | What to do |
|---|---|
| `batch.requests` is a tuple, read-only | Add with `batch.add`, in the order the requests go |
| A client, a pool, a listener or a connection cannot be copied nor pickled | Give each process the `Options`, and let it make its own |
| A `Handler` whose methods are coroutines is a `TypeError` | Write them as plain functions: a *Put* given to a coroutine was never read |
| A receipt of another batch is a `ValueError` | Ask each `BatchResults` with the receipts of its own batch |

```diff
 batch = client.batch()
-batch.requests.append(GetRequest(unique_identifier=key))
+receipt = batch.add(GetRequest(unique_identifier=key))
```

```diff
 class Keys(Handler):
-    async def on_put(self, request: PutRequest) -> None:
+    def on_put(self, request: PutRequest) -> None:
         self.received.append(request)
```

What behaves in another way:

- **A server that does not follow KMIP.** Some answers that were taken are
  refused now, such as one of a KMIP 2.x batch without its *Unique Batch Item
  ID*: they are under *Changed* in the changelog of
  [the C library](../../crates/kmipkit-ffi/CHANGELOG.md). For the batch,
  `IdentifierCheck.OFF` takes the answers by their position, as 0.4.0 did.
- **A program that a server sends requests to** (`Client.serve`, `Listener`).
  A batch stops at the first request that fails, unless it says *Continue*,
  and a message with a critical *Message Extension* is refused.
- **`timeout_ms`** bounds the whole TLS handshake, not each read and write of
  it.

### Any other

The changelog says what each release changed or removed, and how to move.

1. Read the changelog of the package between the two versions.
2. Install the new version (`pip install kmipkit==X.Y.Z`, or the new pin in
   the project's requirements). mypy (`--strict` finds the most) finds
   what was renamed. What it cannot find is a change of behaviour, and
   those are the entries to read: a default, what is retried, what is
   validated.
3. A wheel carries its library: a fix of the library reaches a program as
   a new release of the package, whose wheels carry the fixed library
   ([releases](../releases.md#which-packages-a-change-releases)). With the
   sdist, the library is built again from the `kmipkit_c` of the same GitHub
   release, or a newer one of the same ABI.
4. Run the program against your server before trusting it. The library is
   tested against three real servers
   ([what was tested](../interop.md#servers-tested)); yours may be another.

**A program that installs commits of `main`** stays at one commit and
writes down which (`git rev-parse HEAD`, or the commit in the Git address:
[install](install.md#installing-the-package)); to move, it reads
`git log <old>..<new> -- bindings/python crates/kmipkit-ffi crates/kmipkit`,
installs the package and builds the library again, both from the new
commit, and deploys them together, never one of them alone
([the package and the library](#the-package-and-the-library)).

A program that keeps the package behind an interface of its own has one
place to change
([how](../evaluating/adoption.md#keeping-it-behind-an-interface-of-your-own)).

## Python versions

Python 3.10 and later, as `requires-python` says; CI tests the oldest and
the newest, 3.10 and 3.15 ([install](install.md#where-it-is-tested)). There
is no policy yet for when a version stops being supported. The
free-threaded build is not tested.

## Known gaps

Said here so that nobody looks for it:

- A wheel for a system other than the five of the release (Linux on
  musl, a glibc older than 2.34, Windows on arm64): there pip takes the
  sdist, and the library is built from source
  ([from PyPI](install.md#from-pypi)).
- A list of what changed between two commits other than the commit log; the
  changelog lists what changes between releases.
- A pure-Python implementation, or one that does not need the native
  library.
