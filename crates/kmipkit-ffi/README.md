# kmipkit-ffi: KMIPKit for C

The C ABI of KMIPKit: the whole Rust library behind one C header and a
shared or static library, `kmipkit_c`. A C or C++ program uses it to have a
KMIP server create, store, hand out and use keys, certificates and secrets;
the Java, C#, C++, Python, Go and Node.js bindings of this repository are built on it.

```c
kmip_get_request request = KMIP_GET_REQUEST_INIT;   /* a request starts from its macro, */
request.unique_identifier.text = key;
kmip_get_response response = KMIP_GET_RESPONSE_INIT; /* a response too */
if (kmip_get(client, &request, &response, &error) == KMIP_STATUS_OK) {
    printf("%s\n", kmip_value_name(KMIP_TAG_OBJECT_TYPE, response.object_type));
} else {
    fprintf(stderr, "%s\n", kmip_error_message(error));
}
kmip_response_free(&response);                      /* frees what its fields point to */
kmip_error_free(error);
```

Every operation of KMIP 2.0, 2.1 and 3.0 is a function of that shape: a
request structure in, a response structure out, a `kmip_status` back.

## Status

Version 1.6.1 (the first stable release was 1.0.0), ABI 3 from 2.0.0 on, 2 from 1.5.0 on and 1 before (`KMIP_ABI_VERSION`,
`kmip_abi_version()`). Releases are tagged `c-vX.Y.Z` and carry an archive
per platform, built by CI, on GitHub
([releases](../../docs/releases.md)); no system package has it. What each
changes is in the [changelog](CHANGELOG.md). The ABI number changes only when a program built
against an older header could no longer use the library
([stability](../../docs/c/stability.md)). Tested against five servers so
far, Eviden KMS (formerly Cosmian KMS) 5.31.0, Utimaco ESKM 8.54.9, the PQCToday KMIP
server 0.17.0, PyKMIP 0.11.0 and keytend-kmip-server 0.10.0-rc.1 ([interop](../../docs/interop.md)). It has one maintainer.

## Features

| | |
|---|---|
| KMIP | 2.0, 2.1 and 3.0 (3.0 is a draft at OASIS). The client speaks the first version of the server's list, its order of preference, that it also has. |
| Operations | A function for every operation a client sends; a listener and a handler for the five a server sends. |
| On the wire | TTLV, JSON or XML, straight over TLS (port 5696) or as HTTPS requests. TLS 1.2 and 1.3 by OpenSSL. |
| Connections | A client per connection; a pool for threads; an asynchronous pool whose answers come to a function of the program. |
| Servers that differ | Pure KMIP by default; a server profile per connection (those of Eviden KMS, keytend-kmip-server, PyKMIP and Utimaco ESKM built in, or one loaded from a file), the server asked which one it needs (`kmip_profile_detect`), and settings of a connection and of a single request ([profiles](../../docs/profiles.md), [in C](../../docs/c/connecting.md#a-servers-profile)). |
| A server with no profile | The probe (`kmip_probe_run`, or the whole command `kmip_probe_command`) measures what it needs and writes its profile ([the probe](../../docs/c/probe.md)). In every release from 0.3.0 on. |
| When it fails | Whether the server refused or the library had no answer to act on (`kmip_error_origin`), a status, a message, a hint, and a technical detail apart; the library's logs, to a function of the program (`kmip_log_set`) or without changing it (`KMIPKIT_LOG=debug`) ([diagnostics](../../docs/c/diagnostics.md)). |
| Envelope encryption | `kmip_envelope_*`: data sealed in the program with a key of its own that a KMS key protects; bytes, streams by callbacks and files by path; rewrap for another KMS key ([in C](../../docs/c/envelope.md)). From 1.1.0 on. |
| Everything else | Batches, traces, previews of a request, vendors' extensions, a transport of the program's own, a listener that can be closed from another thread. |
| Headers | `include/kmipkit.h`, which includes `kmipkit_operations.h` and `kmipkit_constants.h`. C99 and C++11. Generated from the Rust source by `cargo xtask ffi`: never edited by hand. |

## Installing

The GitHub release
[`v1.6.1`](https://github.com/garaguv/KMIPKit/releases/tag/v1.6.1)
has a prebuilt archive for `linux-x86_64`, `linux-aarch64`, `macos-arm64`,
`macos-x86_64` (`kmipkit_c-1.6.1-<platform>.tar.gz`) and `windows-x86_64`
(`kmipkit_c-1.6.1-windows-x86_64.zip`): the headers, the shared and the
static library and, but on Windows, a `kmipkit.pc` that works wherever the
archive is unpacked. The Linux ones use the system's OpenSSL 3; the
others have it built in. No Rust is needed
([from a release archive](../../docs/c/building.md#from-a-release-archive)):

```bash
tar -xzf kmipkit_c-1.6.1-linux-x86_64.tar.gz
export PKG_CONFIG_PATH=$PWD/kmipkit_c-1.6.1-linux-x86_64/lib/pkgconfig
cc -std=c11 program.c $(pkg-config --cflags --libs kmipkit) -Wl,-rpath,$PWD/kmipkit_c-1.6.1-linux-x86_64/lib
```

## Building

From source, it needs Rust 1.94 or later, OpenSSL 3.0 or later with its
headers, and a C compiler. On Linux and macOS:

```bash
git clone https://github.com/garaguv/KMIPKit
cd KMIPKit
make -C crates/kmipkit-ffi install PREFIX=$HOME/.local
export PKG_CONFIG_PATH=$HOME/.local/lib/pkgconfig
cc -std=c11 program.c $(pkg-config --cflags --libs kmipkit) -Wl,-rpath,$HOME/.local/lib
```

The `Makefile` of this directory builds the library for release with cargo
and installs the headers, `libkmipkit_c.so.3` (named for the ABI;
`libkmipkit_c.3.dylib` on macOS) with the link `libkmipkit_c.so`,
`libkmipkit_c.a` and `kmipkit.pc`; `make dist` makes the same as a tree
that can be moved, and `FEATURES="async probe vendored-openssl"` builds OpenSSL
into the library. Its variables, static linking,
Windows (where `cargo build` and CMake are the way) and building without
the asynchronous pool or the probe: [building, installing and
linking](../../docs/c/building.md).

## Where to go next

| | |
|---|---|
| The guide: a first request, tasks, every option, errors, memory, threads | [`docs/c-abi.md`](../../docs/c-abi.md) |
| One program per task, against any KMIP server | [`examples/`](examples/README.md) |
| Every function, structure and field | The headers in [`include/`](include/kmipkit.h) |
| Writing a binding for another language over this ABI | [`docs/c/bindings.md`](../../docs/c/bindings.md) |
| Verifying a server, in C | [`verifications/runners/c`](../../verifications/runners/c/README.md) |

## Developing

| File | What it has |
|---|---|
| `src/*.rs` | The functions of the ABI: each converts what C gives into the types of `kmipkit`, calls it and converts the answer back. With `kmipkit-agility-ffi` and `kmipkit-pkcs11`, the only crates of the workspace that allow `unsafe`, but for one file of `kmipkit`, `src/fips.rs`. |
| `src/generated.rs`, `include/*.h` | Generated by `cargo xtask ffi`; CI runs it with `--check`. |
| `build.rs`, `Makefile`, `kmipkit.pc.in` | The name of the shared library when it is installed; `make install`. |
| `tests/c.rs`, `tests/c/abi.c`, `tests/c/guide.c` | The C tests: a C program against the fake server, under the sanitizers, and the C of the guide kept true. |

```bash
cargo xtask ffi                 # after changing anything extern "C", or a payload
cargo test -p kmipkit-ffi       # needs a C compiler; Unix only
```

How it is made and tested: [the guide](../../docs/c-abi.md#how-it-is-made).
Apache-2.0, like the rest of the repository.
