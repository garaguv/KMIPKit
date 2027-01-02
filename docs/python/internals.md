# How the package is made and tested

For reviewers, and for contributors who change the package. Using it needs none of
this.

## How it is made

The package is pure Python: `ctypes` calls the C interface of the Rust
library ([the C guide](../c-abi.md)), and has no dependency outside the
standard library. Nothing of KMIP is written by hand in it: `cargo xtask
python` generates five modules of `bindings/python/src/kmipkit` from the C
headers (which are generated themselves) and the tables of the
specification.

| Module | What it has | From |
|---|---|---|
| `_ffi.py` | The structures, the types of the functions and the signature of every exported function, for `ctypes`. | `crates/kmipkit-ffi/include/*.h` |
| `constants.py` | `Tag`, every enumeration and mask, and the library's numbers (`Status`, `Encoding`, `Version`...). | `spec/`, `kmipkit.h` |
| `structures.py` | A data class for each structure of KMIP. What they do is in `Structure` of `_convert.py`. | the types of Rust in `crates/kmipkit/src`, as `cargo xtask ffi` reads them |
| `vendors.py` | A class per vendor; the structures a vendor adds (`Cosmian.CertificateAttributes`) are the names of `__all__` of `_vendor_<vendor>.py`, written by hand. | `vendors/`, `_vendor_*.py` |
| `operations.py` | The request and response dataclasses of every operation, and the methods of the client, the asynchronous pool and the batch. | the headers and `crates/kmipkit-ffi/src/generated.rs` |
| `_names.py` | What Python calls each function, structure, field and constant of the headers, for the messages and hints of the library. | the headers and the modules written by hand |

The generator is `crates/xtask/src/python.rs` and `python_c.rs`;
`cargo xtask python --check` fails if a generated module is out of date,
and CI runs it. The rest is written by hand, once for every operation,
driven by the kind of each field the generated modules declare:

| Module | Does |
|---|---|
| `_library.py` | Finds and loads the native library, declares every function from `_ffi.FUNCTIONS`, refuses a library that lacks one of 1.0.0. Those in `_ffi.OPTIONAL` (what came later, the asynchronous pool, the probe) may be missing: what needs one raises when it is called. |
| `_values.py` | Checks each value against its C type before it crosses ([values](safety.md#values)); copies bytes into C buffers and erases them. |
| `_convert.py` | Converts a request into its C structure and a C response into its dataclass, field by field, from the kind the generated table gives. |
| `_life.py` | When a native object may be freed: calls in progress counted per thread, closing waits for them, a call from a callback into its own caller refused. |
| `_core.py` | `Request`, `Response`, `Id`, `DataSource`, `Call`, `Settings`, `Receipt`. |
| `client.py`, `aio.py`, `batch.py`, `serve.py` | `Client` and `Pool`; `AsyncPool`; `Batch`; `Handler`, `Listener`, `respond`. |
| `item.py`, `attributes.py` | `Item` and the name functions; `Attributes`. |
| `_vendor_cosmian.py` | `CertificateAttributes`, of Eviden KMS (formerly Cosmian KMS): it fills its C structure and calls the C function that builds the item. |
| `errors.py` | `KmipError`, its two sorts (`KmipServerError`, `KmipLibraryError`) and a subclass per kind, from the library's error; the C names in messages replaced with Python's. |
| `probe.py` | The profile probe: `run`, `cleanup` and the command `kmipkit-probe` ([the probe](probe.md)). |
| `_logs.py` | The library's logs, through one function of C's to the loggers under `kmipkit`; off before the interpreter ends. |
| `_shortcuts.py` | What the [shortcuts](shortcuts.md) of the Rust client fill, for the methods of `operations.py`. |
| `envelope.py`, `blind_index.py` | `Envelope`, and `BlindIndex` ([envelope encryption](envelope.md)). |
| `jws.py`, `byok.py`, `tape.py`, `transfer.py` | [Signing tokens](jwt.md), [taking a key to a cloud](byok.md), [the keys of tapes](tape.md), [moving keys to another server](transfer.md). |
| `cryptography.py`, `sqlalchemy.py`, `telemetry.py` | The adapters for [cryptography](platform-keys.md), [SQLAlchemy](field-encryption.md) and [OpenTelemetry](telemetry.md). Each needs its extra of the package, and `import kmipkit` loads none. |

**How a call goes.** `client.get(unique_identifier=key)` builds a
`GetRequest`; `_convert` fills a `kmip_get_request` (copying and checking
every value, the bytes into C buffers kept alive for the call); the call
releases the GIL while the library sends and waits; the response structure
is converted into a frozen `GetResponse` (bytes copied into Python, items
kept as native handles owned by Python), the C response freed (the library
erases its secrets), and the request's secret buffers zeroed.

**How the asynchronous pool goes.** `await pool.get(...)` hands the C
request to the library's own thread with a completion function and a
`Future`; the completion function runs on that thread, converts the
response, and resolves the future with `loop.call_soon_threadsafe`
([concurrency](concurrency.md#asyncio-the-asynchronous-pool)). The future
waits in `aio._pending` under a number, which is what C is given as
`user`; the entry also holds the pool, so that a pool is not collected
while C runs its requests. The pool's finalizer (`aio._finalize`) frees it
on a `kmipkit-free` thread that holds the functions C calls until
`kmip_async_pool_free` returns. A trace or a request hook (`aio._Given`) is kept by the pool
that has it and by the entry of each request sent while it did, so that one
that was replaced goes when the last of those ends; C refers to it, and to a
transport (`aio._Carrier`), through functions that hold them only weakly. The
`exchange` of a transport is a task on the event loop that awaited `over`,
and `aio._Reply` gives its answer to the library exactly once, also when the
task is cancelled or lost.

## The tests

```bash
cd bindings/python
uv venv && uv pip install -r requirements-dev.txt -e .
.venv/bin/pytest -q          # builds the library and kmipkit-test-server with cargo if needed
.venv/bin/ruff check . && .venv/bin/ruff format --check . && .venv/bin/mypy
```

With both already built, `KMIPKIT_LIBRARY` and `KMIPKIT_TEST_SERVER` name
them and the tests do not call cargo; without cargo and without them, the
tests that need them are skipped.

| File | Tests |
|---|---|
| `tests/test_offline.py` | Every function of the C header is used by the package (or listed with the reason it needs no wrapper); the generated operations match the C structures; items in every type and encoding; attributes, vendors, names; secrets not printed; hints that name what Python has. |
| `tests/test_server.py` | Against `kmipkit-test-server`, the fake servers the tests of every binding share (`crates/kmipkit-test-server`), over TLS and HTTPS, TTLV and JSON, KMIP 2.1 and 3.0: operations, refusals, batches, the pool from threads, the asynchronous pool, a transport and a handler of Python, a listener. |
| `tests/test_async_client.py` | `AsyncClient`: several requests over one connection, one cancelled on its way or lost goes back, closing it in a function of the library, with its pool and at the exit. A message already encoded, a payload of the program for an operation of KMIP, and the payload of every answer of a batch. |
| `tests/test_async_changes.py` | What changes on an `AsyncPool` while it is used, read back from the echo server; a trace and a request hook replaced while requests run, called by those that had them and let go after; `AsyncPool.over` with a transport that answers at once, later, too late, never, or fails, and whose loop is gone: closed once, and each answer given to the library once. |
| `tests/test_safety.py` | What must never happen: an item or attribute read before its parent grows, a borrower's trace after the loan, closing under a call in progress (pools, listeners, at the exit of the interpreter), callbacks that use or close their caller, handlers and transports that fail in any way, numbers out of range, secrets printed or left unerased. What could crash runs in a new interpreter. Warnings fail the suite. |
| `tests/test_hints.py` | Every hint of the library (`crates/kmipkit-ffi/tests/hints.txt`, the golden file of the C library) read in Python: no name of C or Rust, no name the package does not have, no setting `Options` or `Call` does not have; the hint of an unknown enumeration value over TLS in TTLV with a profile; a missing field refused before sending. |
| `tests/test_types.py` | Every class of `kmipkit.structures` is built from `crates/kmipkit-ffi/tests/types.txt`, gives the bytes Rust writes and is read back field by field; what has no place is an error that names it; a password is not shown. |
| `tests/test_operations.py` | Every operation with every field, from `crates/kmipkit-ffi/tests/operations.txt`, in every form of a call ([testing](../testing.md#every-operation-with-every-field)). |
| `tests/test_structures.py` | The structures from named fields and `Cosmian.CertificateAttributes` give the items built by hand; `Version` as text; `Item.bytes`. |
| `tests/test_shortcuts.py` | The starts of the Rust client's shortcuts on `Client`, `AsyncPool` and `Batch`, with Rust's arguments in Rust's order, required, and the `_request` function of each: the request each builds compared with the request form's, and round trips with the test server and with a server in memory ([shortcuts](shortcuts.md#where-they-are-tested)). |
| `tests/test_request_hook.py` | The request hook, against the test server: what it is given, `Send`, `Refuse` and `Fill`, a hook that raises or returns something else, on a `Client`, a `Pool` and an `AsyncPool`, and a hook replaced, which is not kept. |
| `tests/test_detect_profile.py` | Which profile a server needs and profiles loaded at run time: `Client.detect_profile`, `AsyncPool.detect_profile` and `Profile.identify` against the test server's `--identity` servers (a known product at a known version, another version, an unknown product, the product of the example profile, and the main server, which says nothing of itself); `Profile.identify` reading only *Vendor Identification* and *Server Information*; a `version_from` this package does not name, as its number; `Profile.from_file`, `load`, `load_text`, `validate`, refusals with the line and the key. What `crates/kmipkit/tests/profile_files.rs` and `profile_identify.rs` do in Rust. |
| `tests/test_origin_and_logs.py` | Where each kind of error comes from, the messages and the detail; the library's logs: off by default, on from the program and from the environment, each level, a handler that raises, the end of the interpreter with them on, and no secret in them at `TRACE`. |
| `tests/test_probe.py` | The probe against servers that depart from KMIP: each [scenario](../testing.md#the-profile-probe) gives what every language gives; whatever ends the run (its end, `ProbeStop`, Ctrl-C, SIGTERM, `kill -9` and then `--cleanup`), the server is as it was; the command writes byte for byte the files of the Rust library. |
| `tests/test_profiles.py` | Server profiles and the settings of a connection, a call and a batch: what reaches the wire for each setting, in both its forms, and which level decides, against the test server's `--echo` server. What `crates/kmipkit/tests/profiles.rs` does in Rust. |
| `tests/test_unread_answer.py` | `keep_unread_answer`: the start of an answer that cannot be read kept in the error, against the test server's `--unreadable` server. |
| `tests/test_identifier_check.py` | `identifier_check`: a response about another object than its request named refused, and the setting on `Options`, `Call`, `Batch`, `Settings` and the asynchronous pool, against the test server's `--other-identifier` server. |
| `tests/test_exchange.py` | One exchange, through a relay that holds the server's answers back or passes them a byte at a time: `exchange_timeout`; the asynchronous pool validating and previewing while its only connection is busy; a transport of Python closed after a failed exchange, and nothing sent after it. |
| `tests/test_envelope.py`, `tests/test_blind_index.py` | [Envelope encryption](envelope.md) and the blind index: the vectors every language has, every size and every change of the sealed data, streams and files, the keys accepted, the rewrap of many files after a stop, the data keys kept and cleared, threads, a forked process. |
| `tests/test_sqlalchemy.py` | [Encrypted columns](field-encryption.md) on SQLite in memory: sealed on write and opened on read, a row found by its fingerprint, no value in an error or in a statement. |
| `tests/test_telemetry.py` | Every call is an event, a measure and a span of [OpenTelemetry](telemetry.md), read back from its SDK. |
| `tests/test_jws.py`, `tests/test_cryptography.py` | PyJWT verifies the [tokens](jwt.md), and `cryptography` what its [keys of the KMS](platform-keys.md) sign; what would not verify is refused. |
| `tests/test_byok.py`, `tests/test_transfer.py` | A key [wrapped for each cloud](byok.md) opens; objects [moved](transfer.md) between two servers, both ways at once and from a function the library calls. |
| `tests/test_tape.py` | The example that makes the [key of a tape](tape.md) and finds it. |
| `tests/test_post_quantum.py` | The example of [post-quantum keys](post-quantum.md), if OpenSSL has ML-DSA and ML-KEM. |
| `tests/test_docs.py` | This guide: [below](#how-the-guide-is-checked). |

The battery [`verifications/runners/python`](../../verifications/runners/python/README.md)
runs the checks of the Rust battery against a real server, with this
package: all but those of [the suites that only Rust has](../../verifications/README.md#the-suites).

## How the guide is checked

Every block of Python in `docs/python.md`, in `docs/python/` (the pages of
each operation too), in the package's README, the examples' README and the
battery's README is checked by `tests/test_docs.py`:

| What | How |
|---|---|
| A fragment (a ```` ```python ```` block without a marker) | Compiled, then type-checked by mypy (`--check-untyped-defs`, Python 3.11), with the names a page takes as given (`client`, `pool`, `key`, `data`...) declared with their types first. |
| A block marked `<!-- python-example: path#part -->` | Must be the text of that file, or of the part of it between `# [part]` and `# [/part]`, dedented. The file is a program the tests run, so the code shown has run. |
| A block marked `<!-- python-output: program#part -->` | Must be what that program printed in the tests (the examples `quickstart`, `batch`, `reencrypt`, `listener` and `profiles`, and `tests/guide.py`, which has the parts of this guide), against the test server. The tests of `signing_key`, `jwt_tokens` and `post_quantum` compare them with the block marked `<!-- output: name -->` of their page. Compared on Linux, with OpenSSL's file names and line numbers, durations and long numbers left out. |
| A command in a `bash` block | Every path it names exists. |
| The public names | Every name the package exports, every member of a class, every enumeration and every member of the library's own enumerations appears in the guide. Every operation has its method in [the reference](operations.md), and its request and response in its own page; every exception and its `Status` in [the exceptions](errors.md). |

`KMIPKIT_WRITE_DOCS=1 pytest tests/test_docs.py` writes the marked blocks
from the files and the outputs instead of comparing them; the diff is then
what to review. Windows line endings and paths are normalised before any
comparison.

## Continuous integration

[`python.yml`](../../.github/workflows/python.yml), on every push to
`main` (and to `release/*` and `hotfix/*`), every pull request, and every
Monday:
[install](install.md#where-it-is-tested) has the jobs and systems.
