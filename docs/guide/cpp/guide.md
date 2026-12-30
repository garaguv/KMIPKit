# C++ Usage Guide

## Connecting, pools & futures

Configure connection, TLS, and server profiles on `kmipkit::ClientOptions`. Handles (`Client`, `Pool`, `AsyncPool`) are move-only RAII types that close automatically on destruction:

```cpp
kmipkit::ClientOptions options{"kms.example.com"};
options.ca_file = "ca.pem";
options.certificate_file = "client.pem";
options.key_file = "client.key";
options.profile = kmipkit::Profile::find("Cosmian KMS", "5.30.0");
options.timeout = std::chrono::seconds{15};

// Blocking thread-safe pool
auto pool = kmipkit::Pool::create(options, 8);
{
    auto conn = pool.get();
    conn.ping().send();
} // returned to pool automatically

// Non-blocking pool returning std::future<T>
auto async_pool = kmipkit::AsyncPool::create(options, 8);
auto created = async_pool.create_aes_key(256).name("async-key").send().get();
```

## Batches & errors

```cpp
auto batch = client.batch();
auto created = batch.add(client.create_aes_key(256).name("temp").request());
auto got = batch.add(client.get(kmipkit::Id::placeholder()).request());
auto results = batch.send();
auto id = results.get(created).unique_identifier;
```

Exceptions inherit from `kmipkit::Error` (`ServerError`, `LibraryError`, `PendingError`, `CancelledError`, `TimeoutError`):

```cpp
try {
    auto got = client.get(id).send();
} catch (const kmipkit::ServerError& err) {
    std::cerr << "KMS refused: " << err.message() << '\n';
} catch (const kmipkit::Error& err) {
    std::cerr << "Error: " << err.message() << '\n';
    if (!err.hint().empty()) {
        std::cerr << "Hint: " << err.hint() << '\n';
    }
}
```

## References

- **Headers**: [`bindings/cpp/include/kmipkit/`](../../../bindings/cpp/include/kmipkit/kmipkit.hpp)
- **Crypto-agility package**: `kmipkit-agility-cpp` ([`bindings/cpp-agility/`](../../../bindings/cpp-agility/README.md))
- **Runnable examples**: [`bindings/cpp/examples/`](../../../bindings/cpp/examples/README.md)
