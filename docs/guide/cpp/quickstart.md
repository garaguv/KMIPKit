# C++ Quickstart

`kmipkit::cpp` is a **C++20** RAII wrapper over `kmipkit_c` with typed exceptions, move-only handles, automatic zeroization of `Secret` buffers, and zero third-party runtime dependencies. Public headers under `include/kmipkit/` never include `<kmipkit.h>`, avoiding C macro leakage.

## Install

Requires a **C++20** compiler (GCC, Clang, or MSVC) and **CMake 3.21+**. Pass `-DKMIPKIT_CPP_FETCH_C=ON` to download and verify the matching prebuilt `kmipkit_c` archive automatically:

```bash
curl -LO https://github.com/garaguv/KMIPKit/releases/download/v1.6.0/kmipkit-cpp-1.6.0.tar.gz
tar -xzf kmipkit-cpp-1.6.0.tar.gz
cmake -S kmipkit-cpp-1.6.0 -B build -DCMAKE_BUILD_TYPE=Release -DKMIPKIT_CPP_FETCH_C=ON
cmake --build build --parallel 4
cmake --install build --prefix "$HOME/.local"
cp build/_kmipkit/kmipkit_c-1.6.0-linux-x86_64/lib/libkmipkit_c.so* "$HOME/.local/lib/"
```

Consume in your `CMakeLists.txt` (with `-DCMAKE_PREFIX_PATH="$HOME/.local"`):

```cmake
find_package(kmipkit-cpp CONFIG REQUIRED)
target_link_libraries(my_app PRIVATE kmipkit::cpp)
```

## First request

```cpp
#include <kmipkit/kmipkit.hpp>

kmipkit::EncryptResponse encrypt_with_new_key(
    const kmipkit::ClientOptions& options,
    std::span<const std::uint8_t> data)
{
    using namespace kmipkit;

    auto client = Client::connect(options);
    auto key = client.create_aes_key(256)
        .name("payments")
        .usage(spec::CryptographicUsageMask::Encrypt | spec::CryptographicUsageMask::Decrypt)
        .send()
        .unique_identifier;

    client.activate(key).send(); // newly created keys start Pre-Active

    CryptographicParameters gcm{};
    gcm.block_cipher_mode = spec::BlockCipherMode::GCM;
    gcm.iv_length = 96;
    gcm.tag_length = 16;
    gcm.random_iv = true;

    return client.encrypt(key, data).cryptographic_parameters(gcm).send();
}
```

**Next:** [C++ Usage Guide](guide.md) · [Public headers](../../../bindings/cpp/include/kmipkit/kmipkit.hpp) · [Runnable examples](../../../bindings/cpp/examples/README.md)
