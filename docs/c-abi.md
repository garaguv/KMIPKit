# KMIPKit for C

`kmipkit_c` is a C library for [KMIP](kmip.md), the OASIS protocol that key
management servers (KMS, HSM front ends) speak. A C or C++ program uses it
to have a server create, store, hand out and use keys, certificates and
secrets, without knowing how the protocol is written. It is the Rust library
of this repository behind a C header, and the door every other language
takes: the Java, C#, C++, Python, Go and Node.js bindings are built on it.

```c
kmip_get_request request = KMIP_GET_REQUEST_INIT;   /* a request starts from its macro, */
request.unique_identifier.text = key;
kmip_get_response response = KMIP_GET_RESPONSE_INIT; /* a response too */
if (kmip_get(client, &request, &response, &error) == KMIP_STATUS_OK) {
    printf("a %s\n", kmip_value_name(KMIP_TAG_OBJECT_TYPE, response.object_type));
}
kmip_response_free(&response);                      /* frees what its fields point to */
```

| | |
|---|---|
| **KMIP** | 2.0, 2.1 and 3.0 (3.0 is still a draft at OASIS). Not 1.x. The version is agreed with the server when connecting. |
| **Operations** | Every client-to-server operation of those versions is a function ([the list](c/operations.md)); the five server-to-client ones are answered ([guide](c/server-requests.md)). |
| **On the wire** | TTLV, JSON or XML; straight over TLS (port 5696) or as HTTPS requests. TLS 1.2 and 1.3, by OpenSSL. |
| **Shape** | A function per operation, a request structure in and a response structure out, a status back. Blocking; a pool for threads; an asynchronous pool that calls a function of yours with each answer. |
| **Your program needs** | A C99 compiler for the header (the examples are C11), or C++11. The library, from the archive of a release or built from this repository, and the system's OpenSSL 3 (`libssl`, `libcrypto`) at run time; the macOS and Windows archives of a release have OpenSSL built in ([which OpenSSL](releases.md#openssl-in-the-prebuilt-libraries)). No Rust. |
| **Building the library needs** | Nothing, with the archive of a release. From source: Rust 1.94 or later, OpenSSL 3.0 or later with its headers, a C compiler ([building](c/building.md#requirements)). |
| **Systems** | Linux, macOS and Windows: CI builds the library and the examples on the three; the C tests run on Linux and macOS ([where it is tested](platforms.md#where-it-is-tested)). |
| **Is not** | A KMIP server or proxy, a key store, or a cryptography library: the server makes and uses its keys, and what is computed in the program (TLS, [envelope encryption](c/envelope.md) and its blind index, the check of a signature) is OpenSSL's. For C++ there is a [binding](cpp.md) over it; C++ can include the C header too. |
| **State** | Version 1.6.1 (the first stable release was 1.0.0), ABI 3 from 2.0.0 on, 2 from 1.5.0 on and 1 before (`KMIP_ABI_VERSION`). Releases are tagged `c-vX.Y.Z` and carry prebuilt libraries for Linux, macOS and Windows on GitHub; no system package or C package manager has it. Each release has its section of the [changelog](../crates/kmipkit-ffi/CHANGELOG.md) ([releases](releases.md)); the ABI number changes only when a program built against an older header could no longer use the library ([stability](c/stability.md)). Tested against five servers so far ([what was tested](interop.md)). |
| **License** | Apache-2.0. |

Using it from Rust, Java, C#, C++, Python, Go or Node.js: [rust.md](rust.md),
[java.md](java.md), [csharp.md](csharp.md), [cpp.md](cpp.md), [python.md](python.md), [go.md](go.md), [node.md](node.md).

## Installation

The GitHub release
[`v1.6.1`](https://github.com/garaguv/KMIPKit/releases/tag/v1.6.1)
has a prebuilt archive per platform: `kmipkit_c-1.6.1-<platform>.tar.gz`
for `linux-x86_64`, `linux-aarch64`, `macos-arm64` and `macos-x86_64`,
and `kmipkit_c-1.6.1-windows-x86_64.zip`. Each holds the three headers,
the shared and the static library and, except on Windows,
`lib/pkgconfig/kmipkit.pc` ([what it holds, and the systems it runs
on](releases.md#what-a-release-contains)). No Rust is needed. On Linux
x86-64:

```bash
curl -LO https://github.com/garaguv/KMIPKit/releases/download/v1.6.1/kmipkit_c-1.6.1-linux-x86_64.tar.gz
curl -LO https://github.com/garaguv/KMIPKit/releases/download/v1.6.1/SHA256SUMS-c-1.6.1
sha256sum --check --ignore-missing SHA256SUMS-c-1.6.1
tar -xzf kmipkit_c-1.6.1-linux-x86_64.tar.gz
KMIPKIT=$PWD/kmipkit_c-1.6.1-linux-x86_64
```

A program is then built with what pkg-config says. The archive's
`kmipkit.pc` finds the rest from where it is unpacked and adds no rpath,
so the command names the directory the program finds the library in when
it runs ([from a release archive](c/building.md#from-a-release-archive)):

```bash
export PKG_CONFIG_PATH=$KMIPKIT/lib/pkgconfig
cc -std=c11 program.c $(pkg-config --cflags --libs kmipkit) -Wl,-rpath,$KMIPKIT/lib -o program
```

The Linux archives use the system's OpenSSL 3 (`libssl.so.3`), which must
be installed; the macOS and Windows ones have OpenSSL built in
([which OpenSSL](releases.md#openssl-in-the-prebuilt-libraries)). How to
check a download, with its checksums and GitHub's attestation:
[checking a download](releases.md#checking-a-download).

### From source

To build the library yourself (another platform, what is on `main` and not
released yet, or a library that links the system's OpenSSL on macOS): on
Linux and macOS, with Rust, OpenSSL's headers and a C compiler installed,

```bash
git clone https://github.com/garaguv/KMIPKit
cd KMIPKit
make -C crates/kmipkit-ffi install PREFIX=$HOME/.local
```

builds the library for release and installs the three headers, the shared
library, the static one and `kmipkit.pc` under `$HOME/.local`. A program is
built as above, with `PKG_CONFIG_PATH=$HOME/.local/lib/pkgconfig` and
`-Wl,-rpath,$HOME/.local/lib`.

On Debian and Ubuntu what the build needs is
`sudo apt install build-essential pkg-config libssl-dev`, and Rust from
<https://rustup.rs>. Windows, static linking, a build without the
asynchronous pool and the variables of `make`:
[building, installing and linking](c/building.md).

A release is identified by its version (`kmip_library_version()`); a
build from source by its commit: note which one your clone is at
(`git rev-parse HEAD`).

## The first request

A whole program: connect, have the server make a key, read it back, destroy
it. It is
[`examples/quickstart.c`](../crates/kmipkit-ffi/examples/quickstart.c), and
it uses nothing else of the examples, so it can be copied as the first file
of a new project.

<!-- c-example: crates/kmipkit-ffi/examples/quickstart.c -->
```c
/*
 * The first request: connect, have the server make a key, read it back and
 * destroy it.
 *
 * This file is a whole program and uses nothing of the other examples, so
 * that it can be copied as the first file of a new project.
 *
 *   KMIP_HOST=kms.example.com KMIP_CA=ca.pem KMIP_CERT=client.pem KMIP_KEY=client.key \
 *       ./quickstart
 *
 * With a server this library has a profile for, name it in KMIP_PROFILE,
 * the product and then its version: KMIP_PROFILE="Cosmian KMS 5.30.0".
 * Without one the client speaks standard KMIP.
 */

#ifdef _WIN32
#define _CRT_SECURE_NO_WARNINGS /* getenv, for the C library of Windows */
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "kmipkit.h"

static kmip_status run(kmip_client *client, kmip_error **error)
{
    /*
     * The server makes a 256-bit AES key and answers with its identifier.
     * A request starts from its _INIT macro, and so does a response. The
     * attributes of the key are a list of the program; the request only
     * points to it. kmip_create_request_set_aes_key fills the request as
     * Rust's client.create_aes_key(256) does: a Symmetric Key, AES, 256 bits.
     */
    kmip_attributes *attributes = kmip_attributes_new();
    kmip_create_request create = KMIP_CREATE_REQUEST_INIT;
    kmip_status status = kmip_create_request_set_aes_key(&create, attributes, 256, error);
    kmip_attributes_add_usage(attributes, KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT |
                                              KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT);
    kmip_create_response created = KMIP_CREATE_RESPONSE_INIT;
    if (status == KMIP_STATUS_OK) {
        status = kmip_create(client, &create, &created, error);
    }
    /* What a request points to is only read during the call. */
    kmip_attributes_free(attributes);
    if (status != KMIP_STATUS_OK) {
        return status;
    }
    /* The identifier belongs to the response: it lives until that is freed. */
    kmip_id id = created.unique_identifier;
    printf("created %s\n", id.text);

    /*
     * Get returns the object. Its bytes are erased from memory when the
     * buffer and the response are freed.
     */
    kmip_get_request get = KMIP_GET_REQUEST_INIT;
    get.unique_identifier = id;
    kmip_get_response got = KMIP_GET_RESPONSE_INIT;
    status = kmip_get(client, &get, &got, error);
    if (status == KMIP_STATUS_OK) {
        kmip_buffer key = KMIP_BUFFER_INIT;
        status = kmip_object_key_bytes(got.object, kmip_client_version(client), &key, error);
        if (status == KMIP_STATUS_OK) {
            printf("read it back: %zu bytes of key\n", key.len);
        }
        kmip_buffer_free(&key);
    }
    kmip_response_free(&got);

    /* Whether it could be read or not, so that the key does not stay there. The
     * first failure is the one to report: `error` holds one at a time. */
    kmip_destroy_request destroy = KMIP_DESTROY_REQUEST_INIT;
    destroy.unique_identifier = id;
    kmip_destroy_response destroyed = KMIP_DESTROY_RESPONSE_INIT;
    kmip_status removed =
        kmip_destroy(client, &destroy, &destroyed, status == KMIP_STATUS_OK ? error : NULL);
    if (removed == KMIP_STATUS_OK) {
        printf("destroyed %s\n", id.text);
    } else {
        fprintf(stderr, "%s is still on the server\n", id.text);
    }
    kmip_response_free(&destroyed);
    kmip_response_free(&created);
    return status == KMIP_STATUS_OK ? removed : status;
}

int main(void)
{
    /* Where the server is, from the environment. */
    kmip_options options = KMIP_OPTIONS_INIT;
    options.host = getenv("KMIP_HOST") != NULL ? getenv("KMIP_HOST") : "localhost";
    if (getenv("KMIP_PORT") != NULL) {
        options.port = (uint16_t)strtoul(getenv("KMIP_PORT"), NULL, 10);
    }

    /*
     * Whom to trust (the authority that signed the server's certificate)
     * and who we are (a client certificate and its private key).
     */
    options.ca_file = getenv("KMIP_CA");
    if (getenv("KMIP_CERT") != NULL && getenv("KMIP_KEY") != NULL) {
        options.certificate_file = getenv("KMIP_CERT");
        options.key_file = getenv("KMIP_KEY");
    }

    /*
     * A server that needs more than KMIP says (Cosmian KMS, for one) is
     * named by its profile, which sets what it needs: the product and its
     * version. A server that follows KMIP needs none.
     */
    char product[128];
    const char *profile = getenv("KMIP_PROFILE");
    if (profile != NULL && profile[0] != '\0') {
        const char *space = strrchr(profile, ' ');
        size_t length = space != NULL ? (size_t)(space - profile) : strlen(profile);
        snprintf(product, sizeof product, "%.*s", (int)length, profile);
        options.profile_product = product;
        options.profile_version = space != NULL ? space + 1 : "";
    }

    /* Connecting agrees on a KMIP version both ends speak. */
    kmip_client *client = NULL;
    kmip_error *error = NULL;
    kmip_status status = kmip_connect(&options, &client, &error);
    if (status == KMIP_STATUS_OK) {
        /* A version is one number (0x0201 is 2.1); kmip_version_name writes it. */
        printf("connected, speaking KMIP %s\n", kmip_version_name(kmip_client_version(client)));
        status = run(client, &error);
    }
    kmip_client_free(client);

    if (status != KMIP_STATUS_OK) {
        /* An error says what happened; its hint, what may fix it. */
        fprintf(stderr, "error: %s\n",
                error != NULL ? kmip_error_message(error) : kmip_status_name(status));
        if (kmip_error_hint(error) != NULL) {
            fprintf(stderr, "hint: %s\n", kmip_error_hint(error));
        }
        kmip_error_free(error);
        return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;
}
```

Build it and run it against your server (`$KMIPKIT/lib` is where the
library is: the unpacked archive's, or `$HOME/.local/lib` after
`make install`):

```bash
cc -std=c11 quickstart.c $(pkg-config --cflags --libs kmipkit) -Wl,-rpath,$KMIPKIT/lib -o quickstart
export KMIP_HOST=kms.example.com
export KMIP_CA=ca.pem                                # who signed the server's certificate
export KMIP_CERT=client.pem KMIP_KEY=client.key      # who you are, if the server asks
./quickstart
```

<!-- c-output: quickstart -->
```text
connected, speaking KMIP 2.1
created fake-1
read it back: 32 bytes of key
destroyed fake-1
```

The identifier is whatever the server chose; `fake-1` is what the test
server of this repository answers.

### Without a KMIP server

The repository has the one its tests use. It answers *Create*, *Get*,
*Destroy* and *Discover Versions*, which is what this program needs, and a
few operations more, keeping its objects in memory
([which](testing.md#the-fake-server)). It is not in a release: run it from
a clone of the repository, with Rust and OpenSSL's headers:

```bash
cargo run -p kmipkit-test-server -- /tmp/kmipkit-certs
```

It writes a certificate authority, a server certificate and a client
certificate into `/tmp/kmipkit-certs`, prints `ready` and two ports (the
first is KMIP over TLS, the second HTTPS), and serves until its standard
input is closed. In another terminal, with the first port:

```bash
cargo build -p kmipkit-ffi                         # the library, in target/debug
make -C crates/kmipkit-ffi/examples quickstart     # the examples link to that one
export KMIP_PORT=38797                             # the first port it printed
export KMIP_CA=/tmp/kmipkit-certs/ca.pem
export KMIP_CERT=/tmp/kmipkit-certs/client.pem KMIP_KEY=/tmp/kmipkit-certs/client.key
crates/kmipkit-ffi/examples/quickstart
```

**When it fails** the program prints the error and, when the library can
tell, a hint of what to check: with `KMIP_CA` left out, the server's
certificate is not trusted and the hint names `ca_file`
([what that looks like](c/errors.md#what-an-error-says)). The failures met
first are in [troubleshooting](c/troubleshooting.md).

## How calls work

There is one pattern, and the sixty-six operations follow it:

```c
kmip_destroy_request request = KMIP_DESTROY_REQUEST_INIT; /* the request of the operation */
request.unique_identifier.text = key;                     /* its fields, as KMIP names them */
kmip_destroy_response response = KMIP_DESTROY_RESPONSE_INIT; /* the response, filled by the library */
kmip_status status = kmip_destroy(client, &request, &response, &error); /* one function each */
if (status != KMIP_STATUS_OK) {
    fprintf(stderr, "%s: %s\n", kmip_status_name(status), kmip_error_message(error));
    kmip_error_free(error);                               /* the details are yours to free */
    error = NULL;
}
kmip_response_free(&response);                            /* right whether it worked or not */
```

- **A client** (`kmip_client`) is one connection to one server, made by
  `kmip_connect` from a `kmip_options` that says everything about it, once
  ([every option](c/options.md)).
- **A request** is a structure the program fills. It starts from its
  `_INIT` macro, which sets its size; zero or null in a field means "not
  given". The library only reads it during the call.
- **A response** is a structure the library fills, with the fields the
  specification gives that operation. It starts from its `_INIT` macro too,
  which sets its size: the library writes only the fields that fit in it.
  It owns everything its fields point to, until `kmip_response_free`
  ([memory](c/memory.md)).
- **A status** says whether it worked and, if not, which of eighteen kinds
  of failure it was; the `kmip_error` says the rest, with a hint of what to
  check ([errors](c/errors.md)).
- **A shortcut** of the Rust client that fills more than its arguments
  has a function that fills the request:
  `kmip_create_request_set_aes_key(&create, attributes, 256, &error)` is
  Rust's `client.create_aes_key(256)`; the others are the fields of the
  request ([shortcuts](c/shortcuts.md)).
- **A structure of KMIP** that is not a plain field (*Cryptographic
  Parameters*, a key, a certificate) is a `kmip_item`: a tag and a value,
  or a structure of items, built and read with `kmip_item_*`. Tags,
  enumeration values and mask bits are the `KMIP_*` constants of the
  specification ([how KMIP looks in C](c/messages.md)).

The handles, which a structure cannot replace:

| Handle | What it is | Freed with |
|---|---|---|
| `kmip_client` | A connection to a server. | `kmip_client_free` |
| `kmip_pool` | Connections shared by several threads. | `kmip_pool_free` |
| `kmip_async_pool` | Connections for requests that do not block. | `kmip_async_pool_free` |
| `kmip_async_opening` | What ends the opening of one from another thread. | `kmip_async_opening_free` |
| `kmip_attributes` | A list of attributes. | `kmip_attributes_free` |
| `kmip_item` | An item of a message: a value with its tag, or a structure of items. | `kmip_item_free` |
| `kmip_batch`, `kmip_batch_results` | Several operations in one message, and their results. | `kmip_batch_free`, `kmip_batch_results_free` |
| `kmip_listener`, `kmip_connection` | Where servers connect to, and one that did. | `kmip_listener_free`, `kmip_connection_free` |
| `kmip_envelope`, `kmip_rewrap_report` | [Envelope encryption](c/envelope.md): the KMS key it seals with and its settings, and what moving files to another key did. | `kmip_envelope_free`, `kmip_rewrap_report_free` |
| `kmip_blind_index` | The fingerprints of one encrypted column ([blind index](blind-index.md)). | `kmip_blind_index_free` |
| `kmip_jws_key` | The public key of a pair that signs tokens ([JWT](jwt.md)). | `kmip_jws_key_free` |
| `kmip_signing_key` | A private key of the KMS that signs, and its public key ([platform keys](platform-keys.md)). | `kmip_signing_key_free` |
| `kmip_transfer_report` | What [moving keys to another server](transfer.md) did. | `kmip_transfer_report_free` |
| `kmip_detected` | What a server says it is, and the profiles there are for it. | `kmip_detected_free` |
| `kmip_probe_stop`, `kmip_probe_result` | What stops a [probe](probe.md), and what it found. | `kmip_probe_stop_free`, `kmip_probe_result_free` |
| `kmip_error` | The details of a failure. | `kmip_error_free` |

The header states the rules at its top and documents every function,
structure and field: it is the reference. It is generated from the Rust
source, so it is always what the library exports.

## Guides

Each starts from a program of
[`crates/kmipkit-ffi/examples/`](../crates/kmipkit-ffi/examples/README.md)
that runs against any KMIP server; they are the Rust examples, written in C.

Some C pages have other names than the same pages of the other languages:
[options](c/options.md) is their *settings*, [pools](c/pools.md) their
*concurrency*, [messages](c/messages.md) their *requests*,
[building](c/building.md) their *install*, and their *internals* is
[how it is made](#how-it-is-made) and [how it is tested](#how-it-is-tested)
below. [Memory](c/memory.md) and [for binding authors](c/bindings.md) are
C's alone.

### Introduction

| To | Read | Program |
|---|---|---|
| Build the library, install it, link to it: pkg-config, static, Windows, macOS, C++ | [Building, installing and linking](c/building.md) | |

### Basic

What almost every program needs.

| To | Read | Program |
|---|---|---|
| Connect: TLS, a client certificate, HTTPS, JSON or XML, a user name and password, a KMIP version | [Connecting](c/connecting.md) | [`connect.c`](../crates/kmipkit-ffi/examples/connect.c) |
| Write a request and read a response: fields, lists, identifiers, attributes, items, constants | [How KMIP looks in C](c/messages.md) | |
| Write in C what a Rust program writes with `create_aes_key(256).name("k")`: every shortcut of the Rust client and its C | [Shortcuts](c/shortcuts.md) | [`quickstart.c`](../crates/kmipkit-ffi/examples/quickstart.c), [`key_lifecycle.c`](../crates/kmipkit-ffi/examples/key_lifecycle.c) |
| Create a key, find it, activate it, rotate it, retire it; attributes and *Locate* | [Keys, certificates and attributes](c/keys.md) | [`key_lifecycle.c`](../crates/kmipkit-ffi/examples/key_lifecycle.c) |
| Store a key you have; take one out, wrapped or in the clear | [Keys: getting keys in and out](c/keys.md#importing-and-exporting-keys) | [`wrap_export.c`](../crates/kmipkit-ffi/examples/wrap_export.c) |
| Have the server issue a certificate | [Keys: certificates](c/keys.md#certificates) | [`certificate.c`](../crates/kmipkit-ffi/examples/certificate.c) |
| Encrypt and decrypt with a key that stays on the server | [Cryptography](c/cryptography.md#encrypt-and-decrypt) | [`encrypt.c`](../crates/kmipkit-ffi/examples/encrypt.c) |
| Sign and verify; MAC; hash; random bytes | [Cryptography](c/cryptography.md#sign-and-verify) | [`sign.c`](../crates/kmipkit-ffi/examples/sign.c) |
| Find out why something fails | [Diagnostics](c/diagnostics.md), [the library's logs](c/diagnostics.md#the-librarys-logs), [Troubleshooting](c/troubleshooting.md) | [`diagnostics.c`](../crates/kmipkit-ffi/examples/diagnostics.c) |

### Operations

A page for each operation of KMIP, with a basic and an advanced example,
its fields and what can go wrong: the ones [the client
sends](c/operations.md), and the ones
[the server sends](c/operations.md#sent-by-the-server).

### Advanced

What a program needs when it grows, or when its server is particular. None
of it is needed to start.

| To | Read | Program |
|---|---|---|
| Send several requests in one message; let the server answer later | [Batches and asynchronous operations](c/batches.md) | [`batch.c`](../crates/kmipkit-ffi/examples/batch.c) |
| Use the server from several threads | [Pools](c/pools.md#a-pool-for-several-threads) | [`pool.c`](../crates/kmipkit-ffi/examples/pool.c) |
| Send requests without waiting, answered through a function | [Pools: the asynchronous pool](c/pools.md#without-waiting-the-asynchronous-pool) | [`async_pool.c`](../crates/kmipkit-ffi/examples/async_pool.c) |
| Receive what a server sends: *Put*, *Notify*, *Query*; the listener | [Answering the server](c/server-requests.md) | [`listener.c`](../crates/kmipkit-ffi/examples/listener.c) |
| Measure what a server needs beyond the standard, and write its profile | [The probe](c/probe.md) | [`probe.c`](../crates/kmipkit-ffi/examples/probe.c), [`kmipkit_probe.c`](../crates/kmipkit-ffi/examples/kmipkit_probe.c) |
| Talk to a server that reads only some forms: its profile, the settings of a connection and of a call; list the profiles and why each sets what it sets; ask the server which profile it needs; load a profile from a file; change the settings of a client already connected | [A server's profile](c/connecting.md#a-servers-profile), [every option: how the library behaves with a server](c/options.md#server-compatibility), [loading a profile, detecting the server's](c/options.md#loading-a-profile-and-detecting-the-servers); for every language, [profiles.md](profiles.md) | [`profiles.c`](../crates/kmipkit-ffi/examples/profiles.c) |
| Change the key under encrypted data without the plaintext reaching the program | [Keeping an output on the server](c/batches.md#keeping-an-output-on-the-server-ephemeral) | [`reencrypt.c`](../crates/kmipkit-ffi/examples/reencrypt.c) |
| Encrypt data, fields of a database or files here, with a key of their own that a KMS key protects; rotate the KMS key without encrypting the data again | [Envelope encryption](c/envelope.md) | [`envelope.c`](../crates/kmipkit-ffi/examples/envelope.c) |
| Offer a post-quantum key exchange (`X25519MLKEM768`) and see which one TLS agreed on | [Key exchange groups](c/connecting.md#key-exchange-groups-and-post-quantum-tls) | [`connect.c`](../crates/kmipkit-ffi/examples/connect.c) |
| See calls, latency, failures and the pool's connections in Prometheus, Grafana or any OpenTelemetry backend | [Metrics and traces](c/telemetry.md) | [`otel.c`](../crates/kmipkit-ffi/examples/otel/otel.c), [`telemetry.c`](../crates/kmipkit-ffi/examples/telemetry.c) |
| Sign with ML-DSA; share a secret with ML-KEM (post-quantum keys, KMIP 3.0) | [Post-quantum keys](c/post-quantum.md) | [`post_quantum.c`](../crates/kmipkit-ffi/examples/post_quantum.c) |
| Sign JSON Web Tokens with a key of the KMS, and publish its JWK Set (from 1.3.0 on) | [Signing JSON Web Tokens](c/jwt.md) | [`jwt.c`](../crates/kmipkit-ffi/examples/jwt.c) |
| Give a TLS library a private key that stays in the KMS (from 1.3.0 on) | [A key of the KMS as a private key](c/platform-keys.md) | [`signing_key.c`](../crates/kmipkit-ffi/examples/signing_key.c), [`tls_key.c`](../crates/kmipkit-ffi/examples/tls_key.c) |
| Take a key of the KMS to AWS, Azure or Google, wrapped for their import (from 1.3.0 on) | [Taking a key to a cloud](c/byok.md) | [`byok.c`](../crates/kmipkit-ffi/examples/byok.c) |
| Name the key of a tape, and find it by what the tape says, as the *Tape Library Client* profile asks (from 1.6.0 on) | [The keys of tapes](c/tape.md) | [`tape.c`](../crates/kmipkit-ffi/examples/tape.c) |
| Move the keys of a server to another (from 1.3.0 on) | [Moving keys to another server](c/transfer.md) | [`transfer.c`](../crates/kmipkit-ffi/examples/transfer.c) |
| Know which certificates of the KMS end soon, and have them issued again (from 1.2.0 of `kmipkit_agility_c` on) | [Certificates that expire, and their renewal](c/agility.md#certificates-that-expire-and-their-renewal) | [`certificate_expiry.c`](../crates/kmipkit-agility-ffi/examples/certificate_expiry.c) |
| Know which keys and certificates are in the KMS, without any policy, and write a CycloneDX CBOM of them (from 1.3.0 of `kmipkit_agility_c` on) | [What is in the KMS, without policies](c/agility.md#what-is-in-the-kms-without-policies) | [`kms_cbom.c`](../crates/kmipkit-agility-ffi/examples/kms_cbom.c) |
| Check every request before it leaves: refuse what a rule does not allow, add a field every request must have | [Checking requests before they leave](c/request-hook.md) | [`request_hook.c`](../crates/kmipkit-ffi/examples/request_hook.c) |
| Keep the cryptography in a policy file: make keys by recipe, refuse what the policy forbids; keep the policies in a folder, a KMIP server or a central server, up to date while the program runs; run the central server; ask whether a KMS can make the keys of a policy; find a key by its name, rotate it, and list the keys against the policy; move a key and its data to another algorithm; sign with two keys | [Crypto-agility](c/agility.md) | [`policy.c`](../crates/kmipkit-agility-ffi/examples/policy.c), [`store.c`](../crates/kmipkit-agility-ffi/examples/store.c), [`central.c`](../crates/kmipkit-agility-ffi/examples/central.c), [`policy_check.c`](../crates/kmipkit-agility-ffi/examples/policy_check.c), [`policy_rotate.c`](../crates/kmipkit-agility-ffi/examples/policy_rotate.c), [`policy_migrate.c`](../crates/kmipkit-agility-ffi/examples/policy_migrate.c) |
| Use what a product adds to KMIP | [Vendor extensions](c/vendors.md) | [`certificate.c`](../crates/kmipkit-ffi/examples/certificate.c) |
| Write a binding for another language over this ABI | [For binding authors](c/bindings.md) | |

## Reference

| What | Where |
|---|---|
| Every option, its default, and where it is explained | [c/options.md](c/options.md); what each decides, in every language: [configuration.md](configuration.md) |
| Every status, what causes it, what to do | [c/errors.md](c/errors.md); the kinds, in every language: [diagnostics.md](diagnostics.md#error-kinds) |
| Who frees what, and when | [c/memory.md](c/memory.md) |
| Threads, callbacks and their lifetimes, blocking, closing, secrets | [c/safety.md](c/safety.md) |
| What happens when a connection is lost; what is sent again | [connections.md](connections.md) |
| Secrets in memory and in logs | [secrets.md](secrets.md) |
| KMIP versions: how one is chosen, what differs | [versioning.md](versioning.md) |
| Every operation and its function | [c/operations.md](c/operations.md) |
| What is stable, what may change | [c/stability.md](c/stability.md) |
| Every function, structure, field and constant | The headers, below |

The headers are in
[`crates/kmipkit-ffi/include`](../crates/kmipkit-ffi/include/kmipkit.h):
`kmipkit.h` (the functions and the structures that are not of an
operation), `kmipkit_operations.h` (the request and response of every
operation, with the documentation of every field) and
`kmipkit_constants.h` (every tag, enumeration value and mask bit of KMIP,
and those of the vendors the library knows). A program includes only
`kmipkit.h`. There is no rendered copy of them anywhere: they are plain
text, made to be read and searched.

## How it is made

`crates/kmipkit-ffi` adds no behaviour: each function converts what C gives
into the types of the Rust library, calls it and converts the answer back
([decision 0019](decisions/0019-the-c-abi.md)). It and
`crates/kmipkit-agility-ffi`, the same for crypto-agility, are with the
[PKCS#11 module](pkcs11.md) the only crates of the workspace that allow `unsafe`, but for
one file of the library ([where it is](evaluating/security.md#unsafe-and-the-boundary-with-other-languages)).

| File | What it has |
|---|---|
| `src/status.rs` | Statuses, the error object, and the guard that turns a failure or a panic into a status. |
| `src/memory.rs` | The plain C types, how what C gives is read, and the owner of what a response points to. |
| `src/item.rs`, `src/attributes.rs` | `kmip_item` and `kmip_attributes`. |
| `src/convert.rs` | One function per kind of field, in each direction. |
| `src/generated.rs` | *Generated.* The C structure of every request and response and its conversion to and from the Rust payload. |
| `src/operations.rs`, `src/batch.rs`, `src/aio.rs` | Sending: alone, in a batch, without waiting. |
| `src/client.rs`, `src/serve.rs` | Connections, pools, a transport of the caller; listeners and handlers. |
| `src/shortcuts.rs`, `src/structures.rs` | The shortcuts that fill more than their arguments; the structures from named fields. |
| `src/types.rs`, `src/mirror.rs` | `kmip_type_to_item`, `kmip_type_from_item` and `kmip_type_free`; the Rust types whose shape C does not have (a key block, a credential), as structures that have it. |
| `src/samples.rs`, `tests/types.txt` | A value of every type, and the bytes Rust writes for it: what the tests of each binding compare theirs with. |
| `src/operation_samples.rs`, `tests/operations.txt` | A request and a response of every operation in each version, with every field, and the bytes Rust writes for them: what the tests of each binding send to a server that compares them, and read ([testing](testing.md#every-operation-with-every-field)). |
| `src/envelope.rs`, `src/blind_index.rs` | Envelope encryption and the blind index. |
| `src/signing.rs`, `src/jws.rs` | A private key of the KMS that signs for other libraries; tokens. |
| `src/byok.rs`, `src/transfer.rs` | A key wrapped for a cloud; moving keys to another server. |
| `src/tape.rs` | The attributes of the keys of tapes. |
| `src/detect.rs`, `src/probe.rs` | Which profile a server needs; the profile probe. |
| `src/logs.rs` | The logger behind `kmip_log_set` and `KMIPKIT_LOG`. |
| `src/stack.rs` | The stack of the caller's thread, made ready on Windows ([decision 0034](decisions/0034-the-stack-of-the-callers-thread.md)). |
| `include/*.h` | *Generated.* |
| `abi.txt` | *Generated.* The interface the headers describe, as a list, and the ABI number: what `cargo xtask ffi --since <old abi.txt>` compares to find a break ([the ABI](releases.md#the-abi-of-the-c-library)). |
| `Makefile`, `kmipkit.pc.in` | `make install` and `make dist` ([building](c/building.md)). |
| `CHANGELOG.md` | What changed in the C library, release by release. |

`cargo xtask ffi` generates the three headers, `generated.rs` and `abi.txt`:

- the structures of the operations, from the declarations of the payloads
  in `crates/kmipkit/src/protocol/operations` (name, type and documentation
  of each field);
- those of KMIP itself (`kmip_usage_limits`), from the Rust types that `TYPES`
  in `crates/xtask/src/ffi.rs` lists
  ([decision 0065](decisions/0065-a-type-for-every-structure.md)). The
  generators of the bindings take them from there too;
- `kmipkit.h`, from the `extern "C"` functions, `repr(C)` structures and
  `KMIP_*` constants of the crate, with their documentation comments;
- `kmipkit_constants.h`, from the tables of `spec/` and `vendors/`
  ([codegen.md](codegen.md)).

So adding an operation to the library adds it to the ABI
([adding-an-operation.md](adding-an-operation.md)), and adding a function
to the ABI is writing it in Rust with its documentation. The text of the
headers is changed in those comments, or in `crates/xtask/src/ffi.rs` for
the top of the two generated headers, never in the headers.
`cargo xtask ffi --check` fails in CI if the generated files are not the
ones committed.

The generator reads Rust as `rustfmt` leaves it and knows only the types
the ABI uses. A field of a type it has no C form for stops it with an error
that says so: the place to teach it is `crossing` in
`crates/xtask/src/ffi.rs` and a function in `src/convert.rs`.

## How it is tested

`cargo test -p kmipkit-ffi` (on Linux and macOS, with a C compiler: `cc`,
or the one `CC` names) does all of this:

| Test | What it holds |
|---|---|
| `the_abi_works_from_a_c_program` | `tests/c/abi.c`, compiled with `-std=c11 -Wall -Wextra -Wpedantic -Werror` and the address and undefined-behaviour sanitizers, runs against the fake server of the Rust tests on the loopback interface: connections and their errors, operations, batches, a pool from several threads, the trace, a transport of the caller, a listener with its handler, and the asynchronous pool, in KMIP 2.1 over TLS and in KMIP 3.0 in JSON over HTTPS; the structures from named fields and the shortcuts, each compared with the same request written field by field, and a round trip of the shortcuts over TLS. A leak fails it (on Linux, where the sanitizer sees them), and so does an object left on the server. |
| `every_structure_is_written_and_read_from_c` | `tests/c/types.c`, with the sanitizers: every structure of KMIP is filled from `tests/types.txt`, gives the bytes Rust writes and is read back field by field; a wrapped key is registered and given back. `cargo xtask ffi` writes the list of the structures and their fields, `tests/c/types.inc`: a structure or a field that `tests/types.txt` never gives fails. |
| `the_examples_of_the_guide_compile` | Every ```` ```c ```` block of this guide, of `docs/c/` and of the READMEs of the crate, its examples and `verifications/c` compiles against the header with every warning an error. |
| `the_c_shown_is_the_c_of_the_files` | A block after `<!-- c-example: path -->` is that file, or with `#name` the part of it between `/* [name] */` and `/* [/name] */`, to the letter. The files are the examples and `tests/c/guide.c`. |
| `the_programs_run_and_print_what_the_guide_shows` | `tests/c/guide.c` runs under the sanitizers, and so do `quickstart`, `batch`, `profiles` (with the HTTPS server as its second server) and `listener` (which is sent a *Put* and a *Notify* by the library's own client); a ```` ```text ```` block after `<!-- c-output: name -->` is what they printed. |
| `the_guide_names_everything_the_header_declares` | Every function, type, constant, field and operation of the header is named somewhere in this guide. |
| `the_logs_reach_c_from_the_environment_and_from_code` | `tests/c/logs.c` runs with `KMIPKIT_LOG` and `KMIPKIT_LOG_FILE` set, and sets `kmip_log_set`, which wins; no line has a secret. |
| `tests/logs.rs` | `kmip_log_set` never hangs: it waits for the functions it replaces and not for the one it sets, is called from inside the function by two threads at once, and a panic in a line leaves nothing behind. The contexts are used only while the header says. What the program says first is all there is: the file of the environment is not opened. Nor is it in a program with more rights than who started it. |
| `tests/probe.rs` | The probe ([testing](testing.md#the-profile-probe)): `tests/c/probe.c` and the examples `probe` and `kmipkit_probe`, with the sanitizers, against a server that departs from KMIP. Each scenario gives what every language gives; whatever ends the run (its end, a stop from another thread, Ctrl-C, SIGTERM, `kill -9` and then `--cleanup`), the server is as it was. |
| `tests/stack.rs` | How much stack each call uses: none may take more than three quarters of what the library makes ready on Windows ([the measures](evaluating/stack.md)). It runs on Windows too. |
| `the_header_is_accepted_by_a_c_plus_plus_compiler` | The header compiles as C++11 and C++17 with every warning an error (if there is a C++ compiler: `c++`, or `CXX`). |
| `the_header_leaves_out_what_a_build_without_a_feature_lacks` | With `KMIP_NO_ASYNC`, the header declares nothing of the asynchronous pool; with `KMIP_NO_PROBE`, nothing of the probe. |
| `hints_name_what_the_header_has` (in `src/status.rs`) | Every hint of the library, as C gives it, names what the header has and nothing of Rust, and is the line of [`tests/hints.txt`](../crates/kmipkit-ffi/tests/hints.txt) the bindings translate ([hints](c/errors.md#hints)). |

`KMIPKIT_WRITE_DOCS=1 cargo test -p kmipkit-ffi` writes the programs and
their output into the documents instead of failing when they differ.

CI also builds the examples with `make` and CMake on Linux, macOS and
Windows, installs the library and builds a program with pkg-config, and
builds the library and a program without the asynchronous pool and the
probe
([`ci.yml`](../.github/workflows/ci.yml)). Against a real server, the
examples and [`verifications/c`](../verifications/c/README.md) do what
their Rust counterparts do ([interop.md](interop.md)).

## Switching to another library

A program that wants to be able to change library keeps KMIPKit behind a
few functions of its own (`encrypt`, `decrypt`, `new_key`...): nothing in
the header works against that. The identifiers are text, keys and data come
out as bytes, and there is no global state to unwind. What stays on the
other side of the server (the keys, their names and attributes) is KMIP's,
not this library's: any other KMIP client reads it.
