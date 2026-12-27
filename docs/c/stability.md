# Stability of the C ABI

Part of the [C guide](../c-abi.md). What can be relied on today, what can
change, and how the header was written to grow. The project's releases
and the promises that hold for every language are in
[governance](../evaluating/governance.md#releases-and-versions).

## Current status

| | Today |
|---|---|
| Version | `1.4.0`: `kmip_library_version()`, and `Version` in `kmipkit.pc`. Its own line, released as `c-vX.Y.Z` ([releases](../releases.md)). |
| ABI | `2` from 1.5.0 on, `1` before: `KMIP_ABI_VERSION` in `kmipkit.h`, `kmip_abi_version()` in the library. |
| Releases | 0.1.0, 0.2.0, 0.3.0, 0.4.0, 1.0.0, 1.1.0, 1.2.0, 1.3.0 and 1.4.0, [`v1.4.0`](https://github.com/garaguv/KMIPKit/releases/tag/v1.4.0), all of ABI 1. Built by CI: an archive per platform with the headers, the shared and the static library and `kmipkit.pc`, with checksums, SBOM and provenance ([what a release contains](../releases.md#what-a-release-contains)). The library can also be built from a clone ([building](building.md)). No package for a system. |
| Changelog | [`crates/kmipkit-ffi/CHANGELOG.md`](../../crates/kmipkit-ffi/CHANGELOG.md): a section per release; what is on `main` and not released yet is under *Unreleased*. |
| Compatibility promise | The ABI number, below, and Semantic Versioning: from 1.0.0 on, only a MAJOR version breaks a program, in its API (names, what a function does) or in its ABI ([what a version number says](../releases.md#what-a-version-number-says)). What is deprecated is said one MINOR before it is removed. 1.5.0 is the one exception ([why](../decisions/0084-one-way-in-the-eight-languages.md)). |

## The ABI number

`KMIP_ABI_VERSION` is the version of the binary interface the header
describes, and `kmip_abi_version()` that of the library that runs. They
are integers, and **the number changes only when a program compiled
against the older header could misbehave with the newer library**: a
function removed or with another signature, a structure changed other
than by a field added at the end of one that starts with `size` (every
structure a pointer is passed to does, but `kmip_sealed_info`), a number of `kmipkit.h`
changed. Adding a function, a status, a
constant or such a field keeps it. The rule in full is in
[releases](../releases.md#the-abi-of-the-c-library), and the reasons in
[decision 0021](../decisions/0021-versions-and-releases.md).

A program can check it before anything else:

```c
if (kmip_abi_version() != KMIP_ABI_VERSION) {
    fprintf(stderr, "kmipkit_c has ABI %u, this program was built for %u\n",
            (unsigned)kmip_abi_version(), (unsigned)KMIP_ABI_VERSION);
    exit(1);
}
```

A program of ABI *N* runs with a library of ABI *N* that is the release
its header came from or newer. On a 32-bit system, which the library is
not released for, only with the library of the same release
([why](../platforms.md#what-is-not-tested)). An older library of the same
ABI may lack
a function the program calls (the loader refuses to start it) or not know a
field it sets ([what it does then](#how-the-interface-grows-without-breaking)).

The installed shared library is named for the ABI: `make install` puts
the library in `libkmipkit_c.so.2`, which is also its soname, with
`libkmipkit_c.so` as a link to it (on macOS, `libkmipkit_c.2.dylib`). A
program linked against it asks the system's loader for
`libkmipkit_c.so.2`, so it never gets a library of another ABI; two
releases of one ABI replace each other.

What holds the number: `cargo xtask ffi` writes the interface as a list
to `crates/kmipkit-ffi/abi.txt` (CI fails if it is not current, so every
change of the ABI shows in review), and the release of the C library
fails if that list breaks the one of the last release under the same
number (`cargo xtask ffi --since`). The Java, C#, C++, Python, Go and Node.js bindings
refuse a library of another ABI ([configuration](../configuration.md#loading-the-library-bindings)).

## What does not change

These are fixed, and a test or a generator holds each:

| What | Why it can be relied on |
|---|---|
| The numbers of the statuses 1 to 15 | They are the numbers of the kinds of error of the library: never changed, never used again; a new kind gets the next number ([decision 0018](../decisions/0018-errors-have-a-kind-with-a-number.md)). A test holds the list. |
| Which status comes from where (`kmip_status_origin`) | Part of the interface, as the numbers are ([decision 0032](../decisions/0032-where-an-error-comes-from-and-the-librarys-logs.md)). The words of a message, a hint, a detail or a line of the logs are not: they change between versions. Decide by the status and the result reason. |
| The numbers and names of the constants of `kmipkit_constants.h` | They are KMIP's: generated from the tables of the specification, and named as it names them ([codegen.md](../codegen.md)). They change only if the specification does. |
| What is sent by default | What KMIP says. What a particular server needs is a setting that is off by default, never a new default ([decision 0013](../decisions/0013-standard-first-flexible-on-request.md)). |
| The header and the library agree | Both are generated from the same Rust source by `cargo xtask ffi`, and CI fails if the committed headers are not what it generates. |
| The header is valid C99 and C++11 | The tests compile it as C11, C++11 and C++17, with every warning an error. As C99 it was compiled by hand (`-std=c99 -Wpedantic`); no test does it. |

## What holds from the first release

What [decision 0019](../decisions/0019-the-c-abi.md) planned, kept by the
ABI number: within one ABI,

- the numbers of the statuses and of the constants never change;
- a function keeps its name and its signature;
- a structure only grows at its end, past the padding it had there, and only one that starts with `size`
  (every structure a pointer is passed to but `kmip_sealed_info`; that one and
  the values inside a structure, `kmip_bytes`, `kmip_id`, `kmip_data` and the
  lists, never change).

## How the interface grows without breaking

**Functions are added, not changed.** A new function is a MINOR release
of the same ABI, as `kmip_openssl_version()` in 1.1.0: a program that calls
it needs that release or a newer one, and the bindings look such functions
up or treat them as optional, so that they still load an older library.

**Structures start with their size.** Every request, `kmip_options`,
`kmip_listener_options`, `kmip_call`, `kmip_naming`, `kmip_settings`,
`kmip_retry`, `kmip_vendor` (each element of a list of them too),
`kmip_cryptographic_parameters`, `kmip_cosmian_certificate_attributes`,
`kmip_transfer_options`, `kmip_probe_options` and the
structures of functions, `kmip_transport`, `kmip_async_transport` and
`kmip_handler`, has `size`
as its first field, set by its `_INIT` macro. The library
reads only as many bytes as `size` says and takes the rest as zero, and
zero always means "not given". So a field added at the end of one of
these structures does not break a program compiled before it existed.

The other way round, a program built with a newer header than the library
that runs: from `kmipkit_c` 1.2.0 and `kmipkit_agility_c` 1.1.0 on, a field the library does not know and the program
set is refused (`KMIP_STATUS_INVALID_ARGUMENT`, "... sets a field this library does
not know"), and one left at zero costs nothing.
**Older ones ignore it and say nothing**: a program that sets
`minimum_tls_version`, `cipher_list`, `cipher_suites` or `message_timeout_ms`
of a listener (`kmipkit_c` 1.2.0) or of a central server (`kmipkit_agility_c`
1.1.0) checks first `kmip_library_version()`, or that the library has
`kmip_agility_inventory_export` (`dlsym`), if it may be given such a library. The other
languages' packages check it and refuse.

**So do the structures the library writes into.** Every response
(`size`, then `owner`) and `kmip_buffer` start from their `_INIT` macro
too (`KMIP_GET_RESPONSE_INIT`, `KMIP_BUFFER_INIT`). The library writes
only the fields that fit in `size` and leaves every byte past it alone,
so a response that gains a field, as responses do when KMIP adds one,
does not write past the end of the shorter structure of a program
compiled before. A `size` of 0 (what `= {0}` leaves) or one too small for
what must be written is refused with `KMIP_STATUS_INVALID_ARGUMENT`, and
nothing is written; for a response, nothing is sent either. The structures the library makes and lends,
`kmip_event`, `kmip_error_values`, `kmip_profile_entry`, `kmip_vendor_entry`,
`kmip_transferred_object`, `kmip_probe_finding`, `kmip_probe_observation`,
`kmip_probe_object` and `kmip_probe_lost` (and a response given to a
completion), have their `size` set by the library (and `kmip_profile_identity`,
which the program starts from `KMIP_PROFILE_IDENTITY_INIT` and the library
fills as a response): a program reads a
field added later only if `size` reaches it
([decision 0023](../decisions/0023-listener-close-sized-outputs-non-exhaustive.md)).

**Statuses can be added.** A program should treat a status it does not
know as a failure about which nothing is known
([errors](errors.md#every-status)).

**Constants can be added**, as KMIP adds tags and values. A field of a
response can hold a number the header the program was compiled with has
no name for.

**Events can be added.** A trace function should ignore a `kind` it does
not know.

**The asynchronous pool and the probe are optional.** A library built
without the first has none of the `kmip_async_*` functions, and a program
that includes the header then defines `KMIP_NO_ASYNC`; without the second,
none of `kmip_probe_*`, and the program defines `KMIP_NO_PROBE`
([building](building.md#without-the-asynchronous-pool-or-the-probe)).

**The format of a server profile file is settled**: a file with `format: 1`
will be read the same way by every later version
([format](../profiles/format.md)). A new format would not be a change of
the ABI number: the functions stay.

**The texts of the probe are for people.** Of what [the probe](probe.md)
gives, decide by the numbers of an outcome, of what remains and of the
exit, and by the names in `setting` and `value`. Its texts, its report and
what its command prints change between versions
([what can change](../probe.md#what-can-change)).

## What is not protected today

Two things do not have what the structures above have:

- **The values inside a structure** (`kmip_bytes`, `kmip_id`,
  `kmip_data`, `kmip_u32_list` and the other lists) have no `size`. They
  are held by value inside a structure that has one, so a field added to
  one would move every field after it: a size of their own would not
  help. They are fixed; a change to one is a change of the ABI number.
- **The `static inline` functions of `kmipkit_operations.h`** are
  compiled into the program. They only call `kmip_send`, `kmip_batch_add`,
  `kmip_batch_get` and `kmip_async_send` with the number of the
  operation, so they do not add to what can break.

Between two commits of `main` the ABI may break more than once before
the number moves (it moves once per release). A program built from a
clone is still best compiled against the headers of the same commit as
the library it runs with.

## Upgrading from one version to another

### From 0.4 to 1.0

Nothing was removed or renamed, and the ABI stayed 1: a program built against
the headers of 0.4.0 (or an older one) runs with the library of 1.0.0 as it
is, and builds with its headers without a change. What behaves in another way:

- **A server that does not follow KMIP.** Some answers the library took are
  refused now, such as one of a KMIP 2.x batch without its *Unique Batch Item
  ID*. The [changelog](../../crates/kmipkit-ffi/CHANGELOG.md) lists them under
  *Changed*. For the batch, the old behaviour is a setting:

```diff
 kmip_options options = KMIP_OPTIONS_INIT;
+options.identifier_check = KMIP_IDENTIFIER_CHECK_OFF;
```

- **A program that looks at a status.** `kmip_async_pool_new` gives
  `KMIP_STATUS_INTERNAL` when the system gives no thread, an answer that
  cannot be given to C in an asynchronous call is
  `KMIP_STATUS_INVALID_RESPONSE`, and `kmip_error_result_status` of a
  `KMIP_STATUS_PENDING` is `KMIP_RESULT_STATUS_OPERATION_PENDING`, not 0.
- **A program that a server sends requests to** (`kmip_client_serve`,
  `kmip_listener`). A batch stops at the first request that fails, unless it
  says *Continue*, and a message with a critical *Message Extension* is
  refused.
- **`timeout_ms`** bounds the whole TLS handshake, not each read and write of
  it.

### Any other

From one release to the next:

1. Write down the version you have (`kmip_library_version()`), or, for a
   build from a clone, the commit (`git rev-parse HEAD`).
2. To move, read what changed: the sections of
   [`CHANGELOG.md`](../../crates/kmipkit-ffi/CHANGELOG.md) between the two
   versions, which say what breaks a program under *Changed* and
   *Removed*, and whether the ABI number moved. Between two commits of
   `main`, its **Unreleased** section and
   `git log <old>..<new> -- crates/kmipkit-ffi crates/kmipkit` in the clone.
3. See whether the binary interface broke: the release's `KMIP_ABI_VERSION`
   says it. Between two commits, keep the `abi.txt` of the old one and run
   `cargo xtask ffi --since <that abi.txt>` in the new one; it names every
   function and structure that changed in a way an older program would
   notice.
4. Build the program again, against the headers of the library it runs
   with: the same release's archive, or the same commit. The
   compiler finds what was renamed or changed its signature. What it
   cannot find is a change of behaviour, and those are the entries to
   read: a default, what is retried, what is validated.
5. Run the program against your server before trusting it. The library is
   tested against three real servers
   ([what was tested](../interop.md#servers-tested)); yours may be
   another.

A program that keeps the library behind a few functions of its own has one
place to change ([leaving](../c-abi.md#switching-to-another-library)).

## KMIP versions

The header has every operation, field, tag and value of KMIP 2.0, 2.1 and
3.0. KMIP 3.0 is still a draft at OASIS: what the library has of it
follows the draft, and will follow the standard if it changes, which can
change names and numbers of what only 3.0 has.

## Platforms and compilers

What is built and tested, and where, is in
[platforms](../platforms.md); what a program needs is in
[building](building.md#requirements).

## Known gaps

Said here so that nobody looks for it:

- A package for a system or for a C package manager (vcpkg, Conan); a
  CMake package to find the library with (`pkg-config` is what there
  is).
- A symbol version script, or a way to have two versions of the library
  in one process.
