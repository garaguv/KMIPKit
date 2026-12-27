# A key of the KMS for a TLS library, in C++

From 1.3.0 on. What it signs with, who hashes and what does not work are on the
[page for every language](../platform-keys.md).

**With OpenSSL, and so with Boost.Asio or Qt, do not write code for it**: use the
PKCS#11 module of KMIPKit,
[as that page says](../platform-keys.md#openssl-and-what-uses-it).

## With a library that signs with a callback

Botan (a `Private_Key` of the program), GnuTLS, Mbed TLS, BoringSSL, AWS-LC and s2n-tls ask
the program for the signature. [The page of C](../c/platform-keys.md) says where the
callback of each goes, except that of Botan, which is a class of C++. A `KmipKey` is what
it calls:

```cpp
const kmipkit::KmipKey key(client, "the-private-key-id", "the-public-key-id");
const std::vector<std::uint8_t>& public_key = key.public_key(); // a SubjectPublicKeyInfo
const kmipkit::Id& private_key = key.private_key(); // its text is "the-private-key-id"
```

`sign` takes the message, and `sign_digest` its digest if the library has hashed already.
Of an RSA key:

```cpp
const kmipkit::KmipKey key(client, "the-private-key-id", "the-public-key-id");
const std::vector<std::uint8_t> message{1, 2, 3};
const std::vector<std::uint8_t> signature = key.sign(client,
    kmipkit::spec::HashingAlgorithm::SHA256, kmipkit::spec::PaddingMethod::PSS, message);
```

An EC key has `std::nullopt` for the padding, and Ed25519 also for the hash.
`sign_digest(client, hash, padding, digest)` always takes a hash, so it is not for
Ed25519. A `KmipKey`
does not change, its copies are the same key, and many threads use one at once, each
with a client of the [pool](concurrency.md).

## Decrypting

An RSA key also decrypts, from 1.4.0 on, with [OAEP only](../platform-keys.md#decrypting). The
plaintext is a `Secret`, which erases itself:

```cpp
const kmipkit::KmipKey key(client, "the-private-key-id", "the-public-key-id");
const std::vector<std::uint8_t> ciphertext(256);
// A last argument says the hash of the mask, if it is not the same.
const kmipkit::Secret plaintext =
    key.decrypt(client, kmipkit::spec::HashingAlgorithm::SHA256, ciphertext);
```

## The example

[`signing_key.cpp`](../../bindings/cpp/examples/signing_key.cpp) has the callback with its
pool, joined to no library.

[`tls_key.cpp`](../../bindings/cpp/examples/tls_key.cpp), from 1.4.0 on, is a TLS 1.3 and 1.2
server on it, with the `SSL_PRIVATE_KEY_METHOD` of BoringSSL and AWS-LC, for an EC or an RSA
key. It prints the line of [the page for every language](../platform-keys.md), and it is run
with BoringSSL on Windows and macOS in every change. The other libraries are not in the tests
of the project.

How to build and run them is in the
[README of the examples](../../bindings/cpp/examples/README.md).
