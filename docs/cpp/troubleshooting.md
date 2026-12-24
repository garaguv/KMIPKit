# Troubleshooting

Part of the [C++ guide](../cpp.md). The messages of the errors are those of
the C library, with the names of C++ in their hints:
[the C page](../c/troubleshooting.md) lists them by message, with the cause of
each. Print `message()` and `hint()`: the hint is often the answer.

| What is seen | Go to |
|---|---|
| CMake: `Could not find kmipkit_c library` | [Not found at configure time](#kmipkit_c-not-found-at-configure-or-link-time) |
| `error while loading shared libraries`, `Library not loaded`, `0xc0000135` | [Not found at runtime](#shared-library-not-found-at-runtime) |
| `LibraryError`: `ABI version mismatch` | [ABI version mismatch](#abi-version-mismatch) |
| `LibraryError`: `the kmipkit_c library has no ...` | [A library that is older, or static](#a-library-that-is-older-or-static) |
| `TlsError` | [TLS handshake failures](#tls-handshake-failures) |
| `ConfigurationError`: `cannot read the file ...`, `the private key cannot be read as PEM` | [The files cannot be read](../c/troubleshooting.md#the-certificate-or-key-files-cannot-be-read) |
| `ConfigurationError`: `is not a host name` (a host with its port, an IPv6 address in brackets) | [The host is refused](../c/troubleshooting.md#the-host-is-refused) |
| `ConnectionError`: `could not connect to ...`, `could not find the address of` | [Nothing answers](../c/troubleshooting.md#nothing-answers) |
| The first request hangs, or `HttpError` with `404 Not Found` | [The port or the path is another](../c/troubleshooting.md#the-first-request-hangs-or-the-server-closes-the-connection) |
| `NoCommonVersionError` | [No KMIP version in common](../c/troubleshooting.md#no-kmip-version-in-common) |
| `InvalidRequestError`: `... does not exist in KMIP 2.1` | [Not of the version of the connection](../c/troubleshooting.md#the-request-is-not-of-the-connections-version) |
| `ServerError` | [The server refuses](../c/troubleshooting.md#the-server-refuses), [decide by its reason](errors.md#what-the-server-said) |
| `InvalidResponseError` | [The library does not read the answer](../c/troubleshooting.md#the-server-answers-something-the-library-does-not-read), [the answer is about another object](../c/troubleshooting.md#the-response-is-about-another-object) |
| `PoolTimeoutError` | [The pool has no free connection](../c/troubleshooting.md#the-pool-has-no-free-connection) |
| A call that does not return | [A thread waits forever](../c/troubleshooting.md#a-thread-waits-forever) |

## `kmipkit_c` not found at configure or link time

Pass `-DKMIPKIT_C_INCLUDE_DIR=...` and `-DKMIPKIT_C_LIBRARY=...` explicitly to
CMake, or run `cargo build -p kmipkit-ffi --release --locked` first when
building inside the KMIPKit repository. From 1.1.0 on,
`-DKMIPKIT_CPP_FETCH_C=ON` downloads the release archive instead
([install](install.md#fetching-the-c-library-with-cmake)).

## Downloading the C library fails

With `KMIPKIT_CPP_FETCH_C`, CMake stops at configure time and says why:
`SHA256SUMS: ... (is there such a release?)` when GitHub cannot be reached
or the release does not exist; `HASH mismatch` when the archive is not the
one the release's `SHA256SUMS` lists (a proxy that rewrites downloads, or a
damaged file: nothing is unpacked); `outside the archive's directory:
refused` for an archive that is not one of a release. Behind a proxy,
CMake reads `https_proxy`. Or download and check the archive yourself
([from a release archive](install.md#from-a-release-archive)).

## Shared library not found at runtime

- **Linux**: `error while loading shared libraries: libkmipkit_c.so: cannot open shared object file`: set `LD_LIBRARY_PATH` to the directory containing `libkmipkit_c.so`, install it under `/usr/local/lib` and run `ldconfig`, or link with `-Wl,-rpath,<dir>`.
- **macOS**: `dyld: Library not loaded`: set `DYLD_LIBRARY_PATH` or embed `@rpath`.
- **Windows**: exit code `0xc0000135`: ensure `kmipkit_c.dll` and OpenSSL DLLs are in the executable directory or on `PATH`.

## ABI version mismatch

`kmipkit::check_abi()` throws `LibraryError` if the loaded `kmipkit_c` library
reports a different ABI version than `kmipkit::kExpectedAbiVersion`. Upgrade
or rebuild `kmipkit_c` and `kmipkit::cpp` from matching releases.

## A library that is older, or static

`LibraryError` with `the kmipkit_c library has no kmip_..., which this call needs`:
the program runs with a `kmipkit_c` older than the one that brought the function, or
is linked with it statically, where it cannot be looked up. Use the shared library
of a newer release
([what each release brought](stability.md#c-abi-compatibility)).
`kmipkit::library_version()` says which one the program runs with.

## TLS handshake failures

Check `err.hint()` on the caught `kmipkit::Error`:

- Self-signed / unknown CA: set `opts.ca_file` (or `opts.ca_pem`) to the CA that signed the server certificate.
- Hostname mismatch: set `opts.server_name` to a DNS SAN present in the server certificate.
- Mutual TLS rejection: provide both `opts.certificate_file` and `opts.key_file` (plus `opts.key_passphrase` if the private key is encrypted).

## Server refuses standard KMIP encodings

Some KMS products require non-standard attribute encodings or version quirks.
Check `client.detect_profile()` or apply a built-in profile with
`opts.with_profile(kmipkit::Profile::find(product, version))`. If the server is
not listed yet, run `kmipkit::Probe::run` ([probe](probe.md)) to measure it.

## Debugging wire traffic

Enable structured logs via `kmipkit::ScopedLogger` / `kmipkit::set_logger`,
attach `ClientOptions::trace`, or preview requests with
`client.preview_request(req)` ([diagnostics](diagnostics.md)).

## Still stuck

Open an issue with
[what the C page asks for](../c/troubleshooting.md#still-stuck). In C++ the versions
are `kmipkit::kBindingVersion`, `kmipkit::library_version()`, `kmipkit::abi_version()`
and `kmipkit::openssl_version()` (from 1.1.0 on).
