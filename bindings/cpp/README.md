# KMIPKit for C++

C++20 client library for **KMIP 2.0, 2.1, and 3.0** over the KMIPKit C ABI (`kmipkit_c`). It needs only the C++20 standard library and `kmipkit_c`.

## Features

- **KMIP 2.0, 2.1 and 3.0**: all 66 KMIP operations (client-to-server and server-to-client), 24 fluent shortcuts, batching with typed receipts, a hook that checks every request before it leaves, TTLV / JSON / XML encodings over TLS and HTTPS.
- **A C++20 API**: RAII handles (`Client`, `Pool`, `AsyncPool`, `Listener`, `Batch`, `Secret`), typed exception hierarchy (`kmipkit::Error` and subclasses with `ErrorOrigin` and `UnreadAnswer`), `std::future<T>` + `std::stop_token` asynchronous pool, C++20 designated initializers, and public headers that never include the C header.
- **Envelope encryption** (from 1.1.0 on): `kmipkit::Envelope` seals data in the program with a key of its own that a KMS key protects, and rotates the KMS key without encrypting the data again ([envelope encryption](../../docs/cpp/envelope.md)).
- **From 1.3.0 on**: [the keys of a server moved to another](../../docs/cpp/transfer.md), [a key of the KMS taken to a cloud](../../docs/cpp/byok.md), [JSON Web Tokens signed in the KMS](../../docs/cpp/jwt.md), [a key of the KMS for a TLS library](../../docs/cpp/platform-keys.md) and [a row found by an encrypted value](../../docs/cpp/envelope.md#finding-a-row-by-its-value).
- **No other dependencies**: builds with CMake 3.21+ and a C++20 compiler against `kmipkit_c`. It is tested with GCC, Apple Clang and MSVC ([where](../../docs/cpp/install.md#where-it-is-tested)).

## Installing

The release [`cpp-v1.3.0`](https://github.com/garaguv/KMIPKit/releases/tag/cpp-v1.3.0)
has the sources, `kmipkit-cpp-1.3.0.tar.gz`, and
[`c-v1.3.0`](https://github.com/garaguv/KMIPKit/releases/tag/c-v1.3.0)
the library `kmipkit_c` for your platform. Build the first against the second
with CMake
([how](../../docs/cpp/install.md#from-a-release-archive)); from 1.1.0 on,
`-DKMIPKIT_CPP_FETCH_C=ON` makes CMake download and check the second itself
([how](../../docs/cpp/install.md#fetching-the-c-library-with-cmake)).

## Building from source

From the repository root:

```sh
cargo build -p kmipkit-ffi -p kmipkit-test-server --locked
cmake -S bindings/cpp -B bindings/cpp/build
cmake --build bindings/cpp/build
ctest --test-dir bindings/cpp/build --output-on-failure
```

## Quick example

```cpp
#include <kmipkit/kmipkit.hpp>
#include <iostream>

int main() {
    kmipkit::ClientOptions opts{};
    opts.host = "kms.example.com";
    opts.port = 5696;
    opts.ca_file = "/etc/kmip/ca.pem";
    opts.certificate_file = "/etc/kmip/client.pem";
    opts.key_file = "/etc/kmip/client.key";

    auto client = kmipkit::Client::connect(opts);
    auto created = client.create_aes_key(256)
        .name("app-master-key")
        .usage(kmipkit::spec::CryptographicUsageMask::Encrypt |
               kmipkit::spec::CryptographicUsageMask::Decrypt)
        .send();

    std::cout << "Created key: " << created.unique_identifier.text << '\n';
    return 0;
}
```

## Documentation

See [`docs/cpp.md`](../../docs/cpp.md) for installation, connecting, operations, shortcuts, batches, pools, server-to-client requests, profiles, diagnostics, and safety.

## Licence

Licensed under the Apache License, Version 2.0. See [`LICENSE`](LICENSE).
