# Troubleshooting

Part of the [C++ guide](../cpp.md). The things that go wrong first, in the
order they tend to: building, starting, connecting, the requests. Each entry
has what is seen and what to do.

Catch `kmipkit::Error` and print its `message()` and its `hint()`: the hint is
often the answer ([errors](errors.md)). `detail()` has what OpenSSL or the
system said. To see what the library did before it failed, run the program
again with `KMIPKIT_LOG=debug`
([the library's logs](diagnostics.md#the-librarys-logs)).

What fails when connecting, or in a request, fails in the C library, under
the binding: the messages are the same in C and in C++, and
[the C page](../c/troubleshooting.md) has each with its cause. This page has
what is of C++, and for the rest says where to go there
([reading the C page](#reading-the-c-page)).

| What is seen | Go to |
|---|---|
| CMake: `Could not find kmipkit.h`, `Could not find kmipkit_c library` | [CMake does not find the C library](#cmake-does-not-find-the-c-library) |
| CMake: `SHA256SUMS...: ... (is there such a release?)`, `HASH mismatch`, `refused` | [Downloading the C library fails](#downloading-the-c-library-fails) |
| CMake: `Could not find a package configuration file provided by "kmipkit-cpp"` | [CMake does not find the binding](#cmake-does-not-find-the-binding) |
| CMake: `the library kmipkit_c was not found; set -DKMIPKIT_C_LIBRARY=...` | The binding is installed and the C library is not next to it: [copy it, or name it](install.md#fetching-the-c-library-with-cmake) |
| The compiler refuses `std::span` or `std::stop_token` in the headers | [The program is not compiled as C++20](#the-program-is-not-compiled-as-c20) |
| `error while loading shared libraries`, `Library not loaded`, `0xc0000135` | [The program does not find the library when it starts](#the-program-does-not-find-the-library-when-it-starts) |
| `LibraryError`: `kmipkit_c ABI version mismatch` | [Another ABI](#another-abi) |
| `LibraryError`: `the kmipkit_c library has no ...`, `is older than ...` | [A library that is older, or static](#a-library-that-is-older-or-static) |
| `InvalidArgumentError`: `the structure sets a field this library does not know` | [A library that is older, or static](#a-library-that-is-older-or-static) |
| `LibraryError`: `kmipkit_c was built without ...` | [A library without the asynchronous pool or the probe](#a-library-without-the-asynchronous-pool-or-the-probe) |
| `TlsError` | [The server's certificate is not trusted](../c/troubleshooting.md#the-servers-certificate-is-not-trusted), [the name in the certificate is not the host](../c/troubleshooting.md#the-name-in-the-certificate-is-not-the-host) |
| `ConnectionError`: `the other end closed the connection`, or `TlsError` with an alert, right after connecting | [The server does not accept the client](../c/troubleshooting.md#the-server-does-not-accept-the-client) |
| `ConfigurationError`: `cannot read the file ...`, `the private key cannot be read as PEM`, `is protected with an algorithm that the OpenSSL in use does not have` | [The files cannot be read](../c/troubleshooting.md#the-certificate-or-key-files-cannot-be-read) |
| `ConfigurationError`: `is not a host name` | [The host is refused](../c/troubleshooting.md#the-host-is-refused) |
| `ConnectionError`: `could not connect to ...`, `could not find the address of` | [Nothing answers](../c/troubleshooting.md#nothing-answers) |
| `TimeoutError` in the first request, or `HttpError` with `404 Not Found` | [The port or the path is another](../c/troubleshooting.md#the-first-request-hangs-or-the-server-closes-the-connection) |
| `NoCommonVersionError` | [No KMIP version in common](../c/troubleshooting.md#no-kmip-version-in-common) |
| `InvalidRequestError`: `... does not exist in KMIP 2.1` | [Not of the version of the connection](../c/troubleshooting.md#the-request-is-not-of-the-connections-version) |
| `ServerError` | [The server refuses](../c/troubleshooting.md#the-server-refuses); decide [by its reason](errors.md#what-the-server-said) |
| `InvalidResponseError` | [The library does not read the answer](../c/troubleshooting.md#the-server-answers-something-the-library-does-not-read), [the answer is about another object](../c/troubleshooting.md#the-response-is-about-another-object), [a server that is not as the standard](#a-server-that-is-not-as-the-standard) |
| `PoolTimeoutError` | [The pool has no free connection](../c/troubleshooting.md#the-pool-has-no-free-connection) |
| `LibraryError`: `Client is closed`, `Pool is closed`... | [An object that is closed, or moved from](#an-object-that-is-closed-or-moved-from) |
| `LibraryError`: `... is in a call on this thread` | [A function of yours uses what called it](#a-function-of-yours-uses-what-called-it) |
| `LibraryError`: `Batch has already been sent or closed`, `this Batch belongs to ...` | [A batch sent twice, or the wrong way](#a-batch-sent-twice-or-the-wrong-way) |
| Nothing is thrown where the request is made | [The error of an asynchronous request](#the-error-of-an-asynchronous-request) |
| `std::bad_optional_access`, or an exception that `catch (const kmipkit::Error&)` does not catch | [An exception that is not a kmipkit::Error](#an-exception-that-is-not-a-kmipkiterror) |
| A call that does not return | [A thread waits forever](../c/troubleshooting.md#a-thread-waits-forever) |

## Building

### CMake does not find the C library

```text
Could not find kmipkit_c library; build `cargo build -p kmipkit-ffi`, set -DKMIPKIT_C_LIBRARY=..., or -DKMIPKIT_CPP_FETCH_C=ON to download its release
```

The binding is built against the C library, `kmipkit_c`, and CMake looks for
it in the repository and then in the system. One of three:

- with the archive of a release of the C library, pass
  `-DKMIPKIT_C_INCLUDE_DIR=<archive>/include` and
  `-DKMIPKIT_C_LIBRARY=<archive>/lib/libkmipkit_c.so`
  ([from a release archive](install.md#from-a-release-archive));
- from 1.1.0 on, `-DKMIPKIT_CPP_FETCH_C=ON` downloads that archive
  ([how](install.md#fetching-the-c-library-with-cmake));
- inside the repository, build it first: `cargo build -p kmipkit-ffi`
  ([from a clone](install.md#from-a-repository-clone)).

`Could not find kmipkit.h` is the same for its header, and
`-DKMIPKIT_C_INCLUDE_DIR`.

### Downloading the C library fails

With `KMIPKIT_CPP_FETCH_C`, CMake stops when it configures and says why:

| The message has | What happened |
|---|---|
| `SHA256SUMS...: ... (is there such a release?)` | GitHub cannot be reached, or the release does not exist. Behind a proxy, CMake reads `https_proxy`. |
| `HASH mismatch` | The archive is not the one that the checksums of the release list: a proxy that rewrites downloads, or a damaged file. Nothing is unpacked. |
| `outside the archive's directory: refused`, `outside its directory: refused` | The archive is not one of a release. Nothing is unpacked. |
| `No release of kmipkit_c for ...` | No archive is released for this system: [build the C library](../c/building.md). |

Or download and check the archive yourself
([from a release archive](install.md#from-a-release-archive)).

### CMake does not find the binding

`find_package(kmipkit-cpp CONFIG REQUIRED)` fails with `Could not find a
package configuration file provided by "kmipkit-cpp"` when the binding was
installed to a prefix that CMake does not look in: pass
`-DCMAKE_PREFIX_PATH=<prefix>`
([using it in your project](install.md#using-kmipkitcpp-in-your-project)).

### The program is not compiled as C++20

The headers need C++20: they use `std::span` and `std::stop_token`. A target
that links `kmipkit::cpp` with CMake is compiled as C++20 without asking. With
`pkg-config`, or a compiler called by hand, say it: `-std=c++20` (`/std:c++20`
with MSVC). A compiler whose standard library lacks them is too old
([which are tested](stability.md#supported-compilers-and-platforms)).

## Starting

### The program does not find the library when it starts

```text
./program: error while loading shared libraries: libkmipkit_c.so.1: cannot open shared object file: No such file or directory
```

`kmipkit::cpp` is inside the program, and `kmipkit_c` is a shared library
that the system looks for when the program starts:

| System | What is seen | What to do |
|---|---|---|
| Linux | `error while loading shared libraries` | Install the library in a folder of the system and run `ldconfig`, link with `-Wl,-rpath,<folder>`, or set `LD_LIBRARY_PATH`. |
| macOS | `Library not loaded` | Link with `-Wl,-rpath,<folder>`, or set `DYLD_LIBRARY_PATH`. |
| Windows | The program ends with `0xc0000135` | Put `kmipkit_c.dll`, and the DLLs of OpenSSL if it uses them, next to the program or in `PATH`. |

[The C page](../c/troubleshooting.md#the-program-does-not-find-the-library-when-it-starts)
has more.

### Another ABI

`LibraryError` with `kmipkit_c ABI version mismatch: expected 1, loaded 2`,
when the program connects, opens a pool, sets the logger or runs the probe:
the `kmipkit_c` it found is of another ABI than the one the binding was built
for (`kmipkit::kExpectedAbiVersion`). Install the `kmipkit_c` of that ABI, or
build the binding and the program again with the headers of the library in
use ([C ABI compatibility](stability.md#c-abi-compatibility)).

### A library that is older, or static

The binding runs with a `kmipkit_c` older than the one it was built with, of
the same ABI. What that library lacks fails when it is used:

| What is seen | What it is |
|---|---|
| `LibraryError`: `the kmipkit_c library has no kmip_..., which this call needs` | The library is older than the release that brought the function, or is linked statically, where it cannot be looked up. |
| `LibraryError`: `the kmipkit_c library is older than message_timeout, ...` | `Listener::bind` with a setting of 1.2.0, and an older library. |
| `InvalidArgumentError`: `the structure sets a field this library does not know` | An option that the library, 1.2.0 or later, does not have yet. The message says its version. |

Use the shared library of a newer release
([what each brought](stability.md#c-abi-compatibility)).
`kmipkit::library_version()` says which one the program runs with.

### A library without the asynchronous pool or the probe

`LibraryError` with `kmipkit_c was built without asynchronous pool support
(KMIP_NO_ASYNC)`, or `without probe support (KMIP_NO_PROBE)`: the binding was
compiled for a `kmipkit_c`
[built without them](../c/building.md#without-the-asynchronous-pool-or-the-probe).
`kmipkit::has_async()` and `kmipkit::has_probe()` say it before. The releases
have both.

## Connecting, and the requests

Go by the table at the top to the entry of the C page.

### Reading the C page

| The C page says | In C++ |
|---|---|
| `KMIP_STATUS_TLS`, `KMIP_STATUS_SERVER`... | The class of the exception, `TlsError`, `ServerError`..., or its `kind()`, `ErrorKind::Tls` ([all of them](errors.md)) |
| `kmip_error_message`, `kmip_error_hint`, `kmip_error_detail` | `message()`, `hint()`, `detail()` |
| `kmip_error_nothing_was_sent` | `nothing_was_sent()` |
| A field of `kmip_options`, such as `ca_file` or `server_name` | The field of the same name of `ClientOptions` ([settings](settings.md)) |
| `kmip_connect`, `kmip_send` | `Client::connect`, and the method of each operation |

The hints already have the names of C++.

### A server that is not as the standard

A request that the server refuses or does not understand, or an answer that
the library does not read (`InvalidResponseError`), with a product that
writes some part of KMIP in its own way. `client.detect_profile()` says
whether the library has a [profile](../profiles.md) of the product, and
`opts.with_profile(kmipkit::Profile::find(product, version))` connects with
it. For a product it does not have, [the probe](probe.md) measures the server
and writes its profile.

## What is of C++

### An object that is closed, or moved from

`ClosedError`, a `LibraryError` of kind `InvalidArgument`, with `Client is closed` (or `Pool`,
`AsyncPool`, `Connection`): the object was closed with `close()`, or moved to
another with `std::move`, and then used. A `Client` that a `Pool` lent is
closed too when its pool is. `is_open()` says it without throwing
([what is safe](safety.md#raii-and-ownership)).

### A function of yours uses what called it

`LibraryError` of kind `InvalidArgument`, with `Client is in a call on this
thread: a function the library calls (trace, request hook, transport, handler,
stream, logger) cannot use or close what it runs under`. The trace, the
request hook, a transport or a handler runs inside a call of its client or
connection, and asked the same one for something: it would wait for itself.
Give the function another client, or have it leave the work for after the
call ([what each may do](safety.md#raii-and-ownership)).

### A batch sent twice, or the wrong way

| Message | What it is |
|---|---|
| `Batch has already been sent or closed` | A `Batch` is sent once: make another. |
| `this Batch belongs to an AsyncPool; call send_async() instead` | A batch made by an `AsyncPool` is sent with `send_async()`. |
| `this Batch belongs to a synchronous Client; call send() instead` | A batch made by a `Client` is sent with `send()`. |
| `batch receipt index out of range`, `batch receipt type does not match operation` | The receipt given to `results.get` is of another batch. |

[Batches](batches.md) has how each is sent.

### The error of an asynchronous request

A method of an `AsyncPool` returns a `std::future` and throws nothing for
what goes wrong with the request: its error is thrown by the `get()` of the
future ([from an `AsyncPool`](errors.md#from-an-asyncpool)). A future that
nobody asks hides its error.

### An exception that is not a kmipkit::Error

| Exception | Where it comes from |
|---|---|
| `std::bad_optional_access` | `.value()` of a field that the answer did not have. What an answer may leave out is a `std::optional`: look before, or catch it. |
| `kmipkit::agility::AgilityError` | The package of crypto-agility. It derives from `std::runtime_error`, not from `kmipkit::Error` ([its guide](agility.md#the-pieces)). |
| What a stream threw | `Envelope::seal_stream` and `open_stream` throw what their streams throw ([streams](envelope.md#streams)). |

## Seeing what happens

| To see | Use |
|---|---|
| The message a request would send, without sending it | `client.preview_request(req)`, or `.preview()` of a shortcut ([checking and previewing](diagnostics.md#checking-and-previewing-a-request)) |
| Every message sent and received, secrets hidden | `ClientOptions::trace` ([tracing](diagnostics.md#tracing-exchanges)) |
| What the library does, line by line | `KMIPKIT_LOG=debug`, or `kmipkit::set_logger` ([the logs](diagnostics.md#the-librarys-logs)) |
| The bytes of an answer the library could not read | `opts.keep_unread_answer` ([keeping them](diagnostics.md#keeping-unreadable-responses)) |

## Still stuck

Open an issue with
[what the C page asks for](../c/troubleshooting.md#still-stuck). In C++ the
versions are `kmipkit::kBindingVersion`, `kmipkit::library_version()`,
`kmipkit::abi_version()` and `kmipkit::openssl_version()` (from 1.1.0 on).
