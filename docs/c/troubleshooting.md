# Troubleshooting

Part of the [C guide](../c-abi.md). The things that go wrong first, in the
order they tend to: building, linking, starting, connecting, the first
request, the requests after it. Each entry has what is seen and what to do.

The outputs of the library on this page are what
[`tests/c/guide.c`](../../crates/kmipkit-ffi/tests/c/guide.c) prints against
the test server of this repository; `cargo test -p kmipkit-ffi` fails if
they change. Where the message of an error is the system's or OpenSSL's,
which differ from one machine to the next, only the status and the hint are
shown. The messages of the compiler and the linker are GCC 15's and GNU
ld's on Linux, reproduced by hand.

Print the status, the message and the hint, as
[`quickstart.c`](../../crates/kmipkit-ffi/examples/quickstart.c) does. The
hint is often the answer ([what an error says](errors.md#what-an-error-says)).
A message that starts with `KMIP server: ` is the server's refusal; one
that starts with `KMIPKit: ` had no KMIP answer behind it
([where an error comes from](errors.md#where-an-error-comes-from)), and
`kmip_error_detail` has what OpenSSL or the system said. To see what the
library did before it failed, run the program again with `KMIPKIT_LOG=debug`
([the library's logs](diagnostics.md#the-librarys-logs)).

| What is seen | Go to |
|---|---|
| `Could not find directory of OpenSSL installation` when cargo builds | [The build does not find OpenSSL](#the-build-does-not-find-openssl) |
| `kmipkit.h: No such file or directory` | [The compiler does not find the header](#the-compiler-does-not-find-the-header) |
| `implicit declaration of function 'strdup'` | [strdup is not declared](#strdup-is-not-declared) |
| `cannot find -lkmipkit_c`, `undefined reference to 'kmip_send'` | [The linker does not find the library](#the-linker-does-not-find-the-library) |
| `undefined reference to 'kmip_async_...'` or `'kmip_probe_...'` | [A library without the asynchronous pool or the probe](#a-library-without-the-asynchronous-pool-or-the-probe) |
| `undefined reference to 'BIO_meth_new'`, `SSL_...`, `pthread_...` | [Linking the static library](#linking-the-static-library) |
| `error while loading shared libraries: libkmipkit_c.so.3`, `Library not loaded`, `kmipkit_c.dll was not found` | [The program does not find the library when it starts](#the-program-does-not-find-the-library-when-it-starts) |
| `KMIP_STATUS_TLS`: `the certificate of the other end was not accepted` | [The server's certificate is not trusted](#the-servers-certificate-is-not-trusted), [The name in the certificate is not the host](#the-name-in-the-certificate-is-not-the-host) |
| `KMIP_STATUS_CONNECTION`: `the other end closed the connection`, or `KMIP_STATUS_TLS` with an alert, right after connecting | [The server does not accept the client](#the-server-does-not-accept-the-client) |
| `KMIP_STATUS_CONFIGURATION`: `cannot read the file ...`, `the private key cannot be read as PEM` | [The certificate or key files cannot be read](#the-certificate-or-key-files-cannot-be-read) |
| `KMIP_STATUS_CONFIGURATION`: `is not a host name` | [The host is refused](#the-host-is-refused) |
| `KMIP_STATUS_CONNECTION`: `could not connect to ... (connection refused)`, `could not find the address of` | [Nothing answers](#nothing-answers) |
| `KMIP_STATUS_TIMEOUT`, `the other end closed the connection`, `KMIP_STATUS_HTTP` with `404 Not Found` | [The first request hangs, or the server closes the connection](#the-first-request-hangs-or-the-server-closes-the-connection) |
| `KMIP_STATUS_NO_COMMON_VERSION`, or *Invalid Message* when connecting | [No KMIP version in common](#no-kmip-version-in-common) |
| `KMIP_STATUS_INVALID_ARGUMENT`: `the size field of the structure is not set` | [A structure that did not start from its macro](#a-structure-that-did-not-start-from-its-macro) |
| `KMIP_STATUS_INVALID_REQUEST`: `... does not exist in KMIP 2.1` | [The request is not of the connection's version](#the-request-is-not-of-the-connections-version) |
| `KMIP_STATUS_SERVER`: *Operation Not Supported*, *Item Not Found*, *Permission Denied* | [The server refuses](#the-server-refuses) |
| `KMIP_STATUS_INVALID_RESPONSE` | [The server answers something the library does not read](#the-server-answers-something-the-library-does-not-read) |
| `KMIP_STATUS_INVALID_RESPONSE`: `the server's answer is about the object ...` | [The response is about another object](#the-response-is-about-another-object) |
| `KMIP_STATUS_POOL_TIMEOUT` | [The pool has no free connection](#the-pool-has-no-free-connection) |
| A call that does not return, a thread that waits forever | [A thread waits forever](#a-thread-waits-forever) |
| A crash, or the sanitizer reports a use after free, a double free or a leak | [The program crashes or leaks](#the-program-crashes-or-leaks) |

## Building and linking

### The build does not find OpenSSL

`cargo build` stops in the crate `openssl-sys`, with a message that starts
`Could not find directory of OpenSSL installation`. The library links to
the system's OpenSSL and needs its headers to be built. What to install on
each system, and the variables that point the build at an OpenSSL in an
unusual place, are the same as for the Rust library:
[the build does not find OpenSSL](../rust/troubleshooting.md#the-build-does-not-find-openssl).
On Windows, the variables CI sets are in [building](building.md#windows).

### The compiler does not find the header

```text
q.c:19:10: fatal error: kmipkit.h: No such file or directory
```

The headers are in `include/` of the prefix it was installed to, or in
`crates/kmipkit-ffi/include` of the repository: give that directory with
`-I`, or let pkg-config say it (`pkg-config --cflags kmipkit`). If
pkg-config does not know `kmipkit`, set `PKG_CONFIG_PATH` to the
`lib/pkgconfig` of the prefix ([building](building.md#installed-with-pkg-config)).

### strdup is not declared

```text
error: implicit declaration of function 'strdup'; did you mean 'strcmp'? [-Wimplicit-function-declaration]
```

Not the library's: with `-std=c11`, the C library declares only what C11
has, and `strdup` is POSIX. Define `_POSIX_C_SOURCE` as 200809L before the
first `#include` (as [`tests/c/guide.c`](../../crates/kmipkit-ffi/tests/c/guide.c)
does), compile with `-std=gnu11`, or copy with `snprintf` into a buffer of
your own. The examples define it in `portable.h`, which `common.h` includes.

### The linker does not find the library

```text
/usr/bin/ld: cannot find -lkmipkit_c: No such file or directory
```

The directory of the library is missing: add `-L` and that directory, or
use `pkg-config --libs kmipkit`.

```text
q.c:(.text+0x34): undefined reference to `kmip_send'
```

`-lkmipkit_c` is missing, or comes before the file that uses it. Every
function of an operation (`kmip_create`, `kmip_get`) is written in the
header and calls `kmip_send`, so that is the name the linker misses first.

### A library without the asynchronous pool or the probe

`undefined reference to 'kmip_async_pool_new'` and the like, with a
library built with `--no-default-features` or `make FEATURES=""`: that
library has none of the `kmip_async_*` functions. The same with
`kmip_probe_run` and a library built without its feature `probe`. Define
`KMIP_NO_ASYNC` or `KMIP_NO_PROBE` before including the header, so that a call to one of them fails when
compiling instead of when linking, or build the library with the default
features ([building](building.md#without-the-asynchronous-pool-or-the-probe)).

### Linking the static library

```text
undefined reference to `BIO_meth_new'
```

`libkmipkit_c.a` holds KMIPKit, not OpenSSL or the system's libraries:
they come after it on the command line. On Linux,
`-lssl -lcrypto -lpthread -ldl -lm`; `pkg-config --static --libs kmipkit`
lists them for the system it was installed on
([static](building.md#static-linking)).

### The program does not find the library when it starts

```text
./program: error while loading shared libraries: libkmipkit_c.so.3: cannot open shared object file: No such file or directory
```

The `2` is the ABI the program was built for. The program was linked, and
the system's loader does not look where the library is. `-Wl,-rpath,<directory>` when linking, `sudo ldconfig` after
installing into a system prefix, or `LD_LIBRARY_PATH` when running; on
macOS the message is `Library not loaded` and the variable is
`DYLD_LIBRARY_PATH`; on Windows `kmipkit_c.dll` goes next to the program or
on `PATH` ([finding the shared library](building.md#finding-the-shared-library-when-the-program-runs)).

A program linked to a library that `make` built, used where it was built
(in `target/release`), has the same message: that library is named to be
installed. Use the installed one, or build with `cargo build` for a program
that uses `target/` ([from the repository](building.md#from-the-repository-without-installing)).

## Connecting

### The server's certificate is not trusted

`kmip_connect` fails with `KMIP_STATUS_TLS`, and the message says that
the certificate of the other end was not accepted, with OpenSSL's reason
(`self-signed certificate in certificate chain`, `unable to get local
issuer certificate`); `kmip_error_detail` has OpenSSL's errors
(`certificate verify failed`). Without
`ca_file`, against the test server:

<!-- c-output: guide#errors-tls -->
```text
status: TLS
origin: library
hint: check `kmip_options`: `ca_file` must be the authority that signed the server's certificate, `server_name` the name in it if that is not the host, and `certificate_file` and `key_file` the certificate the server expects from this client.
```

`ca_file` (or `ca_pem`) is the authority that signed the server's
certificate, in PEM. A KMIP server almost always has a certificate of a
private authority, which the system's authorities do not have: ask the
server's administrator for it. `kmip_error_nothing_was_sent` is true for
this failure: the server received no request.

### The name in the certificate is not the host

`KMIP_STATUS_TLS`: the certificate of the other end was not accepted
(`hostname mismatch`). The certificate is trusted, but it is not for the name
connected to. With `server_name` set to a name the test server's
certificate does not have:

<!-- c-output: guide#trouble-name -->
```text
status: TLS
hint: check `kmip_options`: `ca_file` must be the authority that signed the server's certificate, `server_name` the name in it if that is not the host, and `certificate_file` and `key_file` the certificate the server expects from this client.
nothing was sent: true
```

Connect with the name that is in the certificate, or, when connecting by
IP address or through a tunnel, set `server_name` to it.
`insecure_skip_verification` makes the error go away by not checking the
server at all: for a test with throwaway certificates, not for this
([connecting](connecting.md#the-servers-certificate)).

### The server does not accept the client

Most KMIP servers want a client certificate. A server that does not get
one it accepts ends the connection during or right after the TLS
handshake. With TLS 1.3 the client learns it only when it reads, so
`kmip_connect` fails with `KMIP_STATUS_CONNECTION` and the message
`KMIPKit: the other end closed the connection` (seen against the test
server on Linux) or, if it reads the server's alert first, `KMIPKit: the
other end ended the TLS connection (tlsv13 alert certificate
required)`. With TLS 1.2 it fails with `KMIP_STATUS_TLS`, and the alert
after `the other end refused it`.

| Check | |
|---|---|
| A certificate is given | `certificate_file` and `key_file`, `certificate_pem` and `key_pem`, or `pkcs12` and `pkcs12_password` ([who the client is](connecting.md#client-certificates-mutual-tls)). |
| It is the one the server knows | Signed by an authority the server trusts, and registered with the server as a user if it asks for that. |
| The chain is complete | The certificate file has the intermediate certificates after the client's own. |

### The certificate or key files cannot be read

`KMIP_STATUS_CONFIGURATION`, before anything is sent. A file that is not
there:

<!-- c-output: guide#trouble-files -->
```text
status: CONFIGURATION
message: KMIPKit: a setting cannot be used: cannot read the file missing.key (it does not exist)
from the library
hint: check the files given to `kmip_options`: PEM certificates and keys, or a PKCS#12 archive with its password.
detail: No such file or directory (os error 2)
nothing was sent: true
```

| Message | Cause |
|---|---|
| `cannot read the file <file>` | The path is wrong, or the program may not read the file. A relative path is relative to where the program runs. |
| `the private key cannot be read as PEM`, `the client certificate cannot be read as PEM`, `the certificate file has no certificate in PEM` | The file is not what the field wants: a key in DER (convert it with `openssl pkey -inform DER -in key.der -out key.pem`), a PKCS #12 archive (give its bytes to `pkcs12` instead), or the certificate given twice. |
| `the private key is encrypted and no passphrase was given for it` | The PEM key is encrypted: give its passphrase in `key_passphrase` ([connecting](connecting.md)). Nothing is asked on the terminal. |
| `cannot decrypt the private key with the passphrase` | `key_passphrase` is not the key's, or the key file is not the one meant. |
| `the PKCS#12 archive is protected with an algorithm that the OpenSSL in use does not have`, or `the encrypted private key is ...` | With OpenSSL's FIPS provider: an archive without PBMAC1, or a key with `Proc-Type: 4,ENCRYPTED`. Without it: an old archive or key, with RC2 or DES. [How to write them again](../fips.md#keys-and-archives-that-cannot-be-read). |
| `the private key is not the one of the certificate` | The two files are not a pair. |

The two fields of a pair go together: `certificate_file` without
`key_file` is `KMIP_STATUS_INVALID_ARGUMENT`.

### The host is refused

The host is a name or an address alone. A port in it, or an IPv6 address in
brackets, is refused before anything is looked up, with
`KMIP_STATUS_CONFIGURATION`: nothing was sent.

```text
status: CONFIGURATION
message: KMIPKit: a setting cannot be used: "kms.example.com:5696" is not a host name: a host has a ':' only if it is an IPv6 address, written without brackets; the port is a setting of its own
hint: the host is a name or an address alone: the port is a setting of its own (`kmip_options.port`), and an IPv6 address is written without brackets.
```

Give the port apart (`kmip_options.port`), and an IPv6 address as `::1` or
`fe80::1%eth0`.

### Nothing answers

`KMIP_STATUS_CONNECTION`: `could not connect to <host>:<port> (connection
refused)`, or `could not find the address of <host>` for a host name that
does not resolve (its hint says to
check the name and the DNS). In both, nothing left the program:
`kmip_error_nothing_was_sent` is true. To a port where nothing listens:

<!-- c-output: guide#trouble-refused -->
```text
status: CONNECTION
hint: nothing listens there: check the host and the port (5696 is KMIP over TLS; HTTPS may be on another).
nothing was sent: true
```

Check `host` and `port`. 5696 is KMIP over TLS; a server that also takes
HTTPS has another port for it (Eviden KMS, formerly Cosmian KMS: 9998). Between the program and
the server there may be a firewall: `openssl s_client -connect host:port`
from the same machine tells whether TLS gets through at all.

### The first request hangs, or the server closes the connection

The connection opens and then the first exchange, which is the *Discover
Versions* of `kmip_connect`, waits until `timeout_ms`, or is cut. The
usual cause is that the server does not speak, on that port, what the
client sends. TTLV straight over TLS to the port where the server takes
HTTPS (with `timeout_ms` at one second):

<!-- c-output: guide#trouble-https-port -->
```text
status: TIMEOUT
hint: the server did not answer in time: `kmip_options.timeout_ms` sets how long to wait for each read and write (30 seconds unless told otherwise), and `kmip_options.exchange_timeout_ms` how long a whole exchange may take (120 seconds). If the port is the server's HTTPS one, the server may be waiting for an HTTP request: `kmip_options.https`.
nothing was sent: false
```

HTTPS to a path the server does not have:

<!-- c-output: guide#trouble-https-path -->
```text
status: HTTP
message: KMIPKit: the HTTPS exchange failed: the server answered 404 Not Found
from the library
hint: check the path (`kmip_options.https_path`) and that the server takes this encoding over HTTPS (`kmip_options.encoding`).
nothing was sent: false
```

| The client sends | The server expects | What happens |
|---|---|---|
| TTLV over TLS | HTTPS | The server waits for an HTTP request: `KMIP_STATUS_TIMEOUT`. |
| HTTPS | TTLV over TLS | The server cannot read the request and closes: `KMIP_STATUS_CONNECTION`, often `the other end closed the connection`. |
| HTTPS to the wrong path | HTTPS | `KMIP_STATUS_HTTP` with the server's status, often `404 Not Found`. The path is `https_path`: `/kmip` unless set. |
| JSON or XML | Another encoding | The server refuses or closes; servers differ. `encoding` must be one the server takes on that port and transport. |
| Anything, without a client certificate | Mutual TLS | [The server does not accept the client](#the-server-does-not-accept-the-client). |

What the server sent back, if anything, is in a
[trace](diagnostics.md#tracing-every-exchange).

### No KMIP version in common

The client offers the versions of `versions` (by default 3.0, 2.1 and 2.0)
in a *Discover Versions* request. A server that answers with none of them
makes `kmip_connect` fail with `KMIP_STATUS_NO_COMMON_VERSION`. A server
that cannot read a request written in a version it does not have refuses
it instead. The test server speaks only 2.1 over TLS; with `versions` set
to 3.0 and 2.0:

<!-- c-output: guide#trouble-versions -->
```text
status: SERVER
message: KMIP server: Discover Versions refused (Invalid Message): "cannot read the request"
result reason: Invalid Message
nothing was sent: false
```

Leave `versions` unset, or include one the server has. A server that does
not answer *Discover Versions* at all is given the version, in
`version`, which the client then speaks without asking ([the KMIP version](connecting.md#the-kmip-version)).
How versions are agreed: [versioning.md](../versioning.md).

## Requests

### A structure that did not start from its macro

`KMIP_STATUS_INVALID_ARGUMENT` with `the size field of the structure is
not set: start from its _INIT macro`
([what it looks like](errors.md#what-an-error-says)), or `... is too small
for what the library writes in it`, or `element N of the list has the
size ...` for a list of `kmip_vendor`. Every structure a pointer is
passed to (a request, a response, `kmip_buffer`, `kmip_options`,
`kmip_listener_options`, `kmip_call`, `kmip_naming`, `kmip_settings`,
`kmip_retry`, `kmip_vendor`, `kmip_cryptographic_parameters`,
`kmip_transfer_options`, `kmip_transport`, `kmip_async_transport`,
`kmip_handler`, `kmip_probe_options`...) is started
from its `_INIT` macro (`KMIP_GET_REQUEST_INIT`, `KMIP_GET_RESPONSE_INIT`,
`KMIP_RETRY_INIT`, `KMIP_HANDLER_INIT`...), not from `{0}` or `memset`:
the macro sets the size the library reads or writes up to. An element of
a static array of `kmip_vendor` sets it as the macro does:
`{.size = sizeof(kmip_vendor), .product = "Cosmian KMS"}`. The refusal
comes before anything is sent, for a response too
(`kmip_error_nothing_was_sent` is true): fix the structure and call again.

### The request is not of the connection's version

`KMIP_STATUS_INVALID_REQUEST`, before anything is sent, with a message
that names what the version lacks: `Cryptographic Algorithm ML-KEM-768
does not exist in KMIP 2.1`. `kmip_error_is_not_in_version` is true for
it. What to do depends on why
([the request is not of the connection's version](errors.md#the-request-is-not-of-the-connections-version)).

### The server refuses

`KMIP_STATUS_SERVER`: the server received the request and said no.
`kmip_error_result_reason` says which refusal it is, and
`kmip_error_result_message` is the server's own words.

| *Result Reason* | Usually |
|---|---|
| *Operation Not Supported* | The server does not have that operation. *Query* lists those it has ([what the server supports](connecting.md#what-the-server-supports)). |
| *Item Not Found* | No object with that identifier, or one the client may not see. |
| *Permission Denied* | The client's identity (its certificate, its credential) may not do that to that object, or it belongs to another user; or the server's policy denies it in the object's state: Eviden KMS 5.30.0 denies a *Get* of a Deactivated key, which every *Re-key* leaves behind, and gives it with *Export* ([D17](../interop/cosmian-kms-5.31.0.md#d17-get-of-a-deactivated-key-is-denied)). The hint names both causes. |
| *Invalid Field*, *Invalid Message* | The server reads a field differently from the specification. The *Result Message* often says which; a [preview](diagnostics.md#checking-and-previewing-a-request) shows what was sent. |
| *Wrong Key Lifecycle State* | The key is not *Active* (use) or is *Active* (destroy): revoke it first, or `kmip_retire`, which revokes it only if it is Active and then destroys it ([the life of a key](keys.md#the-life-of-a-key)). The hint says what each state allows. |
| *Invalid Field*, "Certify from Subject: the subject name is not found" | Eviden KMS 5.30.0 reads the subject of *Certify* only from its own structure: `kmip_item_cosmian_certificate_attributes` ([vendors](vendors.md#cosmian-kms-the-subject-of-a-certificate)). The hint says so, and names the profile if the connection has none. |

When the server refuses a mask (of one bit or more) or an enumeration
written by name in JSON or XML, the error's hint says so and names the setting
(`mask_names = KMIP_MASK_NAMES_NUMBER`, `enumeration_names =
KMIP_ENUMERATION_NAMES_HEXADECIMAL`) and the profiles
(`profile_product` and `profile_version`): a server that reads only some of
the forms KMIP allows ([options](options.md#server-compatibility)).

What each real server tested accepts and refuses, check by check, is in
[interop.md](../interop.md).

### The server answers something the library does not read

`KMIP_STATUS_INVALID_RESPONSE`: the answer is not valid KMIP in the
version of the connection, and the library does not guess. The server may
have performed the request.

- In JSON or XML, an answer that arrived whole but is not KMIP in that
  encoding says `the server's answer is not KMIP in JSON: ...` (or `in XML`),
  with where in the message: a value written by a name KMIP does not
  define, an answer in another KMIP version than the one asked
  (`versions`), or a server that does not offer this encoding. The hint
  says the same. A server that writes names of its own is read with its
  profile (`profile_product` and `profile_version`,
  [connecting](connecting.md#a-servers-profile)). TTLV (`encoding` left at
  0) is what every server has, and has no names: the same request may be
  read there, and `kmip_send_raw` shows what the server answered. In JSON
  or XML a raw send cannot read this answer either, and a trace has only
  the failure: `keep_unread_answer` in `kmip_options` or `kmip_call` keeps
  the answer in the error, for `kmip_error_unread_answer_text`
  ([errors](errors.md#an-answer-that-cannot-be-read)). It can hold
  secrets: only while diagnosing.
- An answer that starts like a KMIP message and then is not TTLV that can
  be read says `the server's answer is not valid TTLV`, and
  `kmip_error_detail` says at which byte and why;
  `keep_unread_answer` keeps its bytes, and
  `kmip_error_unread_answer_text` gives them in hexadecimal.
- An attribute the library cannot read makes the whole response fail by
  default. `unreadable_attributes = KMIP_UNREADABLE_ATTRIBUTES_KEEP` keeps
  them, as they arrived, in `unread_attributes` of the response
  ([options](options.md#server-compatibility)).
- `kmip_send_raw` (and `kmip_async_send_raw` through a pool) gives the
  payload as the server wrote it, every attribute in it whatever
  `unreadable_attributes` says, to see what it was
  ([diagnostics](diagnostics.md#the-payload-as-the-server-wrote-it)).
- A trace shows the whole message.

If it is the server that does not follow KMIP, say so to its vendor; if it
is the library that reads it wrong, report it, with the trace.

### The pool has no free connection

Every connection of the pool was in use for longer than `pool_wait_ms`:

<!-- c-output: guide#trouble-pool -->
```text
status: POOL_TIMEOUT
message: KMIPKit: no connection of the pool was free after 50ms
from the library
hint: every connection was in use: make the pool larger, wait longer (`kmip_options.pool_wait_ms`), or give clients back sooner.
nothing was sent: true
```

`pool_wait_ms` is 0 by default, which waits until 30 seconds pass without any
coming back. A pool that is always full is too small for the threads that use it, or its
clients are held for longer than one unit of work ([pools](pools.md)).

### A thread waits forever

| What is seen | Why | What to do |
|---|---|---|
| A call takes far longer than `timeout_ms` | `timeout_ms` bounds each read and each write, not a whole call; a server that answers a few bytes at a time keeps each within it, and a retry starts the waits again ([blocking and timeouts](safety.md#blocking-and-timeouts)). | `exchange_timeout_ms` bounds a whole exchange; a `kmip_retry` of zero attempts. |
| A request cannot be stopped | A request of a client, or of a client lent by a `kmip_pool`, cannot be cancelled. | Send it through a `kmip_async_pool`, whose `kmip_async_pool_cancel` does ([pools](pools.md#cancelling-a-request)), or bound it with `exchange_timeout_ms`, which bounds a whole exchange (`timeout_ms` bounds each read and write); another thread cannot interrupt it. |
| `kmip_pool_acquire` does not return | Every connection is lent, and `pool_wait_ms` is negative: for as long as it takes. | Set `pool_wait_ms`, or leave it at 0 (30 seconds), free clients sooner, or use `kmip_pool_try_acquire` ([above](#the-pool-has-no-free-connection)). |
| `kmip_async_pool_free` does not return | It waits until every request given has been answered and its completion has returned. | Bound the requests with `exchange_timeout_ms`, or cancel them; never free the pool from a completion ([callbacks](safety.md#callbacks-and-how-long-they-must-live)). |
| `kmip_listener_accept` does not return | It waits `accept_timeout_ms`, 5 minutes by default, or forever if negative. | `kmip_listener_close` from another thread ends it within a few milliseconds ([what the listener accepts](server-requests.md#what-the-listener-accepts)). |
| `kmip_client_serve` returns `KMIP_STATUS_TIMEOUT` | The server sent nothing for as long as `timeout_ms`. | Connect that client with a negative `timeout_ms` ([answering on the client's connection](server-requests.md#answering-on-the-clients-connection)). |

A debugger (`gdb -p <pid>`, then `thread apply all bt`) shows each
thread's stack: a thread waiting for the server is in a read of the socket
under a `kmip_` function.

### The response is about another object

`KMIP_STATUS_INVALID_RESPONSE`, whose message is:

```text
KMIPKit: the server's answer is about the object `b`, not the one the request named (`a`)
```

KMIP says the response to an operation on one object (`kmip_get`, `kmip_activate`,
`kmip_destroy`, `kmip_encrypt`...) names that object, and this one names
another. The request was sent: the server may have mixed it up with
another and done it to either object. Check that object before going on.

A server that writes the identifier in a form of its own (the same object,
spelled another way) is accepted by setting `identifier_check =
KMIP_IDENTIFIER_CHECK_OFF` in `kmip_options` for the connection, or in a
`kmip_call` for one request ([options](options.md#a-response-about-another-object)).

## The program crashes or leaks

The library checks what it can of what it is given, and returns
`KMIP_STATUS_INVALID_ARGUMENT` for it. What it cannot check (a pointer
used after it was freed, a response read after `kmip_response_free`, a
callback's `user` that went out of scope) crashes or corrupts memory.
Build with the address sanitizer and run again: it says where
([the mistakes, and what finds them](memory.md#the-mistakes-and-what-finds-them)).

`KMIP_STATUS_INTERNAL` is the library's defect, not the program's: a
panic, caught at the boundary. Report it. (From a `kmip_probe_*` function it
may be that the system gave no thread, as its message says.)

## Still stuck

Open an issue in the repository with:

- the status, the message and the hint, as the program printed them;
- a trace of the exchange ([diagnostics](diagnostics.md#tracing-every-exchange)):
  it hides keys, data and passwords, but shows names and identifiers, so
  read it before posting it;
- `kmip_library_version()` and `kmip_abi_version()`, the release the
  library came from or the commit of the clone (`git rev-parse HEAD`), the
  OpenSSL it runs with (`kmip_openssl_version()`, from 1.1.0 on), the system and
  the compiler;
- the server, its version, and the transport and encoding used.
