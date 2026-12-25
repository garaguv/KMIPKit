# KMIPKit for C++

`kmipkit::cpp` is a C++20 client library for [KMIP](kmip.md), the OASIS
protocol spoken by key management servers (KMS) and HSM front ends. It lets a
C++ program create, store, retrieve and use keys, certificates and secrets on
a KMIP server, with handles that close themselves and typed exceptions. It
needs only the C++20 standard library and `kmipkit_c`.

```cpp
#include <kmipkit/kmipkit.hpp>

kmipkit::Secret encrypt_with_new_key(
    const kmipkit::ClientOptions& options,
    std::span<const std::uint8_t> data)
{
    using namespace kmipkit;
    auto client = Client::connect(options);
    auto key = client.create_aes_key(256)
        .name("backups")
        .usage(spec::CryptographicUsageMask::Encrypt | spec::CryptographicUsageMask::Decrypt)
        .send()
        .unique_identifier;
    client.activate(key).send(); // a new key is Pre-Active: it encrypts nothing yet
    return client.encrypt(key, data).send().data.value();
}
```

| | |
|---|---|
| **KMIP** | 2.0, 2.1 and 3.0 (3.0 is still a draft at OASIS). Not 1.x. The version is agreed with the server when connecting. |
| **Operations** | Every client-to-server operation of those versions is a method on `kmipkit::Client` taking its request struct ([the list](cpp/operations.md)); the ones asked most also have fluent shortcuts, 24 in all, as in Rust (`client.create_aes_key(256).name("k").send()`, [shortcuts](cpp/shortcuts.md)). Server-to-client operations are answered via `kmipkit::Handler` ([guide](cpp/server-requests.md)). |
| **On the wire** | TTLV, JSON or XML; straight over TLS (port 5696) or as HTTPS requests. TLS 1.2 and 1.3 via OpenSSL inside `kmipkit_c`. |
| **Shape** | Blocking RAII `Client`, thread-safe `Pool`, and non-blocking `AsyncPool` returning `std::future<T>`. Move-only handles; `Secret` erases its buffer on destruction. |
| **How it is made** | A C++20 wrapper over the Rust library behind its [C ABI](c-abi.md). Public headers under `include/kmipkit/` never include `<kmipkit.h>`, preventing C macro pollution. |
| **Needs** | A C++20 compiler with its standard library (built and tested with the GCC of `ubuntu-latest`, the Apple Clang of `macos-latest` and the MSVC of `windows-latest`; no older one is tried), CMake 3.21+, and `kmipkit_c`: the archive of its C release (fetched by CMake with `KMIPKIT_CPP_FETCH_C` from 1.1.0 on), or built from the same commit (with Rust 1.94 and OpenSSL 3: [platforms.md](platforms.md)). |
| **Systems** | Linux and macOS (x86-64 and arm64) and Windows (x86-64). Tested on Linux, macOS and Windows in CI on every change ([where it is tested](cpp/install.md#where-it-is-tested)). |
| **Brings in** | Only the C++20 standard library and `kmipkit_c`, which needs OpenSSL 3 where it runs unless it was built with it inside ([building](c/building.md#openssl-built-into-the-library)). |
| **Is not** | A cryptographic provider or HSM implementation: cryptographic operations run on the KMIP server, except [envelope encryption and the blind index](cpp/envelope.md) and the check of a signature, which run in the program. Not a KMIP server. |
| **State** | Version 1.3.0 (the first stable release was 1.0.0), tagged [`cpp-v1.3.0`](https://github.com/garaguv/KMIPKit/releases/tag/cpp-v1.3.0). Packaged as `kmipkit-cpp` (`find_package(kmipkit-cpp)` and `pkg-config`), with a [changelog](../bindings/cpp/CHANGELOG.md). Only a MAJOR version breaks a program. Tested against three real servers so far ([what was tested](interop.md)). See [stability](cpp/stability.md). |
| **License** | Apache-2.0. |

Using it from another language: [Rust](rust.md), [C](c-abi.md),
[Java](java.md), [C#](csharp.md), [Python](python.md), [Go](go.md), [Node.js](node.md).

## Installation

The binding is released as sources, built with CMake 3.21 or later. From
1.1.0 on the option `KMIPKIT_CPP_FETCH_C` downloads the library
`kmipkit_c` for your platform, from the release the binding was made with,
and checks it against the release's checksums, when it is not installed.
On Linux x86-64:

```bash
curl -LO https://github.com/garaguv/KMIPKit/releases/download/cpp-v1.3.0/kmipkit-cpp-1.3.0.tar.gz
tar -xzf kmipkit-cpp-1.3.0.tar.gz
cmake -S kmipkit-cpp-1.3.0 -B build -DCMAKE_BUILD_TYPE=Release -DKMIPKIT_CPP_FETCH_C=ON
cmake --build build --parallel
cmake --install build --prefix "$HOME/.local"
```

Without the option, the library is found installed, or named with
`-DKMIPKIT_C_INCLUDE_DIR` and `-DKMIPKIT_C_LIBRARY`, as up to 1.0.0.

Other platforms, and building from a clone, are in
[installing and building](cpp/install.md).

Then consume it in your own `CMakeLists.txt`:

```cmake
find_package(kmipkit-cpp CONFIG REQUIRED)
target_link_libraries(my_app PRIVATE kmipkit::cpp)
```

Or via `pkg-config`, once `make install` in `crates/kmipkit-ffi` has installed the
C library's `kmipkit.pc` too ([how](cpp/install.md#pkg-config)):

```bash
c++ -std=c++20 app.cpp $(pkg-config --cflags --libs kmipkit-cpp)
```

[Installing and building](cpp/install.md) covers prebuilt C release archives,
CMake options (`KMIPKIT_C_INCLUDE_DIR`, `KMIPKIT_C_LIBRARY`), `FetchContent` /
`add_subdirectory`, Windows/macOS/Linux runtime library paths, and CTest.

## The first request

[`bindings/cpp/examples/quickstart.cpp`](../bindings/cpp/examples/quickstart.cpp)
connects to a server, creates an AES-256 key, activates it, encrypts and
decrypts a message, and retires the key:

<!-- cpp-example: bindings/cpp/examples/quickstart.cpp -->
```cpp
#include "common.hpp"

#include <iostream>
#include <string_view>

int main() {
    using namespace kmipkit;
    auto client = Client::connect(examples::options_from_env());

    auto created = client.create_aes_key(256)
        .name("kmipkit-cpp-quickstart")
        .usage(spec::CryptographicUsageMask::Encrypt | spec::CryptographicUsageMask::Decrypt)
        .send();
    const std::string key_id = created.unique_identifier.text;
    std::cout << "Created AES-256 key: " << examples::escaped(key_id) << '\n';

    client.activate(key_id).send();

    const std::string_view message = "Hello from KMIPKit C++20";
    std::span<const std::uint8_t> plain(
        reinterpret_cast<const std::uint8_t*>(message.data()), message.size());

    auto enc = client.encrypt(key_id, plain).send();
    // What an answer may leave out is an optional; `value()` throws if it did.
    auto dec_call = client.decrypt(key_id, enc.data.value().span());
    if (enc.iv_counter_nonce) {
        dec_call.iv(*enc.iv_counter_nonce);
    }
    if (enc.authenticated_encryption_tag) {
        dec_call.authenticated_encryption_tag(*enc.authenticated_encryption_tag);
    }
    auto dec = dec_call.send();
    const bool same = dec.data.value().constant_time_equals(plain);
    std::cout << (same ? "Decrypted what was encrypted\n" : "Decrypted something else\n");

    client.retire(
        key_id,
        Structures::revocation_reason(spec::RevocationReasonCode::CessationOfOperation));
    std::cout << "Retired key: " << examples::escaped(key_id) << '\n';
    return same ? 0 : 1;
}
```

**No KMIP server at hand?** Run the repository's test server in one terminal:

```bash
cargo run -p kmipkit-test-server -- /tmp/kmipkit-certs
```

Then, with the binding and its examples built in the clone
([how](cpp/install.md#from-a-repository-clone)), run the example with the
first port it printed, which is KMIP over TLS:

```bash
export KMIP_HOST=localhost KMIP_PORT=<tls-port>
export KMIP_CA=/tmp/kmipkit-certs/ca.pem
export KMIP_CERT=/tmp/kmipkit-certs/client.pem
export KMIP_KEY=/tmp/kmipkit-certs/client.key
LD_LIBRARY_PATH=target/release ./bindings/cpp/build/examples/example_quickstart
```

## How calls work

Every operation has a request struct (`CreateRequest`, `GetRequest`, ...) and a
method on `Client` (`client.create(req)`, `client.get(req)`). The ones used
most also have fluent shortcuts ending in `.send()`, 24 in all:

```cpp
using namespace kmipkit;

// Shortcut form
auto created = client.create_aes_key(256)
    .name("backups")
    .send();

// Request struct form (works for every operation, with C++20 designated initializers)
CreateRequest req{
    .object_type = spec::ObjectType::SymmetricKey,
    .attributes = Attributes{}
        .cryptographic_algorithm(spec::CryptographicAlgorithm::AES)
        .cryptographic_length(256)
        .name("backups"),
};
auto created2 = client.create(req);
```

- **`Client`** is a move-only RAII connection opened with `Client::connect(options)`.
  Its destructor closes the underlying native handle cleanly.
- **Requests and responses** are plain C++ value structs. Secret fields use
  `kmipkit::Secret` (zeroed on destruction); every request and response also
  exposes `.wipe() noexcept`.
- **Errors** throw `kmipkit::Error` (subclass of `std::runtime_error`), with
  a typed subclass for every `ErrorKind` (`ServerError`, `PendingError`,
  `ConfigurationError`, `ConnectionError`, `TlsError`, `TimeoutError`,
  `InvalidRequestError`, `InvalidResponseError`, `RefusedError`, `IntegrityError`, ...) and
  `LibraryError` for those of the binding itself
  ([errors](cpp/errors.md)).
- **Protocol constants** live in `kmipkit::spec` (`spec::Tag`, `spec::ObjectType`,
  `spec::CryptographicUsageMask`, ...). Bitmasks support `|`, `&`, `^`, `~`,
  and `has(...)`. The field `interface` of *PKCS#11* is `interface_`: the other
  name is a macro of `windows.h`.
- **C++ keywords**: `register`, `export` and `import` are named
  `register_object`, `export_object` and `import_object` on `Client` and `AsyncPool`,
  and `add_register_object`, `add_export_object` and `add_import_object` on `Batch`.

In the pages of this guide, a fragment that is not a whole function takes these as
given: `client` (a connected `Client`), `async_pool` (an `AsyncPool`), `listener`
(a `Listener`), `handler` (a `Handler`), `opts` (a `ClientOptions`) and `req` (a
`CreateRequest`); `key`, `certificate` and the like are identifiers
(`std::string`), and `data`, `signature` and the like, bytes
(`std::vector<std::uint8_t>`).
[`guide_given.hpp`](../bindings/cpp/tests/guide_given.hpp) declares them all.

## Guides

Each topic corresponds to a runnable example under
[`bindings/cpp/examples/`](../bindings/cpp/examples/README.md).

### Introduction

| To | Read | Program |
|---|---|---|
| Build, install, link with CMake or pkg-config | [Installing and building](cpp/install.md) | [`quickstart.cpp`](../bindings/cpp/examples/quickstart.cpp) |

### Basic

| To | Read | Program |
|---|---|---|
| Connect: TLS, mTLS, HTTPS, JSON/XML, credentials, profiles | [Connecting](cpp/connecting.md) | [`connect.cpp`](../bindings/cpp/examples/connect.cpp) |
| Write the common operations fluently | [Shortcuts](cpp/shortcuts.md) | [`key_lifecycle.cpp`](../bindings/cpp/examples/key_lifecycle.cpp) |
| Build any request, read responses, attributes and `Item` trees | [Requests, responses, attributes and items](cpp/requests.md) | [`diagnostics.cpp`](../bindings/cpp/examples/diagnostics.cpp) |
| Create, activate, rotate, retire, wrap, export and certify keys | [Keys, certificates and attributes](cpp/keys.md) | [`key_lifecycle.cpp`](../bindings/cpp/examples/key_lifecycle.cpp), [`wrap_export.cpp`](../bindings/cpp/examples/wrap_export.cpp), [`certificate.cpp`](../bindings/cpp/examples/certificate.cpp) |
| Encrypt, decrypt, sign, verify, MAC, hash and RNG on the server | [Cryptography on the server](cpp/cryptography.md) | [`encrypt.cpp`](../bindings/cpp/examples/encrypt.cpp), [`sign.cpp`](../bindings/cpp/examples/sign.cpp) |
| Handle typed exceptions, hints and server reasons | [Errors](cpp/errors.md) | [`diagnostics.cpp`](../bindings/cpp/examples/diagnostics.cpp) |
| Diagnose failures, preview/validate requests and capture logs | [Diagnostics](cpp/diagnostics.md), [Troubleshooting](cpp/troubleshooting.md) | [`diagnostics.cpp`](../bindings/cpp/examples/diagnostics.cpp) |

### Operations

Every KMIP operation has its own reference page with basic and advanced C++20
examples: [all operations](cpp/operations.md), including
[server-sent operations](cpp/operations.md#sent-by-the-server).

### Advanced

| To | Read | Program |
|---|---|---|
| Every field of `ClientOptions`, `CallOptions`, `ListenerOptions`, `RetryPolicy` and `Naming`, with its default | [Every setting](cpp/settings.md) | [`profiles.cpp`](../bindings/cpp/examples/profiles.cpp) |
| Send several requests in one message; handle asynchronous responses | [Batches and asynchronous operations](cpp/batches.md) | [`batch.cpp`](../bindings/cpp/examples/batch.cpp) |
| Change the key under encrypted data without the plaintext reaching the program | [Keeping an output on the server](cpp/batches.md#keeping-an-output-on-the-server-ephemeral) | [`reencrypt.cpp`](../bindings/cpp/examples/reencrypt.cpp) |
| Encrypt data, fields of a database or files here, with a key of their own that a KMS key protects; rotate the KMS key without encrypting the data again | [Envelope encryption](cpp/envelope.md) | [`envelope.cpp`](../bindings/cpp/examples/envelope.cpp) |
| Offer a post-quantum key exchange (`X25519MLKEM768`) and see which one TLS agreed on | [Key exchange groups](cpp/connecting.md#key-exchange-groups-and-post-quantum-tls) | [`connect.cpp`](../bindings/cpp/examples/connect.cpp) |
| See calls, latency, failures and the pool's connections in a metrics backend | [Metrics and traces](cpp/telemetry.md) | [`telemetry.cpp`](../bindings/cpp/examples/telemetry.cpp) |
| Sign with ML-DSA; share a secret with ML-KEM (post-quantum keys, KMIP 3.0) | [Post-quantum keys](cpp/post-quantum.md) | [`post_quantum.cpp`](../bindings/cpp/examples/post_quantum.cpp) |
| Sign JSON Web Tokens with a key of the KMS, and publish its JWK Set (from 1.3.0 on) | [Signing JSON Web Tokens](cpp/jwt.md) | [`jwt.cpp`](../bindings/cpp/examples/jwt.cpp) |
| Give a TLS library a private key that stays in the KMS (from 1.3.0 on) | [A key of the KMS as a private key](cpp/platform-keys.md) | [`signing_key.cpp`](../bindings/cpp/examples/signing_key.cpp), [`tls_key.cpp`](../bindings/cpp/examples/tls_key.cpp) |
| Take a key of the KMS to AWS, Azure or Google, wrapped for their import (from 1.3.0 on) | [Taking a key to a cloud](cpp/byok.md) | [`byok.cpp`](../bindings/cpp/examples/byok.cpp) |
| Move the keys of a server to another (from 1.3.0 on) | [Moving keys to another server](cpp/transfer.md) | [`transfer.cpp`](../bindings/cpp/examples/transfer.cpp) |
| Know which certificates of the KMS end soon, and have them issued again (from 1.3.0 on) | [Certificates that expire, and their renewal](cpp/agility.md#certificates-that-expire-and-their-renewal) | [`certificate_expiry.cpp`](../bindings/cpp-agility/examples/certificate_expiry.cpp) |
| Know which keys and certificates are in the KMS, without any policy, and write a CycloneDX CBOM of them (from 1.4.0 on) | [What is in the KMS, without policies](cpp/agility.md#what-is-in-the-kms-without-policies) | [`kms_cbom.cpp`](../bindings/cpp-agility/examples/kms_cbom.cpp) |
| Check every request before it leaves: refuse what a rule does not allow, add a field every request must have | [Checking requests before they leave](cpp/request-hook.md) | [`request_hook.cpp`](../bindings/cpp/examples/request_hook.cpp) |
| Keep the cryptography in a policy file: make keys by recipe, refuse what the policy forbids, rotate and migrate keys, and follow the policies of a folder, a KMS or a central server (a package of its own) | [Crypto-agility](cpp/agility.md) | [`policy.cpp`](../bindings/cpp-agility/examples/policy.cpp), [`store.cpp`](../bindings/cpp-agility/examples/store.cpp), [`central.cpp`](../bindings/cpp-agility/examples/central.cpp), [`policy_check.cpp`](../bindings/cpp-agility/examples/policy_check.cpp), [`policy_rotate.cpp`](../bindings/cpp-agility/examples/policy_rotate.cpp), [`policy_migrate.cpp`](../bindings/cpp-agility/examples/policy_migrate.cpp) |
| Share connections across threads with `Pool` and `AsyncPool` | [Threads, pools and futures](cpp/concurrency.md) | [`pool.cpp`](../bindings/cpp/examples/pool.cpp), [`async_pool.cpp`](../bindings/cpp/examples/async_pool.cpp) |
| Answer server-to-client *Put*, *Notify* and *Query* | [Answering the server](cpp/server-requests.md) | [`listener.cpp`](../bindings/cpp/examples/listener.cpp) |
| Measure what a server differs in and write its profile | [The probe](cpp/probe.md) | [`probe.cpp`](../bindings/cpp/examples/probe.cpp) |
| Use vendor extensions (`kmipkit::vendors::cosmian`) | [Vendor extensions](cpp/vendors.md) | None: the samples of that page |

## Reference

| What | Where |
|---|---|
| Every setting and its default | [cpp/settings.md](cpp/settings.md); when to change each: [configuration.md](configuration.md) |
| Reconnection, retries and pools | [connections.md](connections.md) |
| Every operation and its method | [cpp/operations.md](cpp/operations.md) |
| Every shortcut across languages | [cpp/shortcuts.md](cpp/shortcuts.md), [shortcuts.md](shortcuts.md) |
| Every exception, its cause and what to do | [cpp/errors.md](cpp/errors.md), [diagnostics.md](diagnostics.md#error-kinds) |
| RAII, thread safety, callbacks and `Secret` zeroization | [cpp/safety.md](cpp/safety.md), [secrets.md](secrets.md) |
| KMIP versions: how one is chosen, what differs | [versioning.md](versioning.md) |
| What is stable, what may change, supported compilers | [cpp/stability.md](cpp/stability.md) |
| How the binding is generated and tested | [cpp/internals.md](cpp/internals.md) |

## Switching to another library

A program that wants to be able to move to another library keeps this one behind
an interface of its own with the few things it does (`encrypt`, `decrypt`,
`new_key`...); [adoption](evaluating/adoption.md#keeping-it-behind-an-interface-of-your-own)
shows how. Nothing in the library works against that: identifiers are text, and
keys and data come out as bytes. What stays on the other side of the server
(the keys, their names and attributes) is KMIP's, not this library's: any other
KMIP client reads it.
