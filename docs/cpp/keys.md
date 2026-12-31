# Keys, certificates and attributes

Part of the [C++ guide](../cpp.md). Complete examples:
[`key_lifecycle.cpp`](../../bindings/cpp/examples/key_lifecycle.cpp),
[`wrap_export.cpp`](../../bindings/cpp/examples/wrap_export.cpp), and
[`certificate.cpp`](../../bindings/cpp/examples/certificate.cpp).

## The life of a key

Newly created keys start in the *Pre-Active* state. Activate a key before
encrypting or signing, rotate it with *Re-key*, and retire it when it is no
longer needed:

```cpp
using namespace kmipkit;

auto created = client.create_aes_key(256, kmipkit::KeyPurpose::Encrypt)
    .name("orders-key")
    .send();
auto key = created.unique_identifier;

client.activate(key).send();

auto rotated = client.re_key(key).send().unique_identifier;
client.activate(rotated).send();

client.retire(
    key.text,
    Structures::revocation_reason(spec::RevocationReasonCode::Superseded));
client.retire(
    rotated.text,
    Structures::revocation_reason(spec::RevocationReasonCode::CessationOfOperation));
```

## Keys made for one thing

One call makes a key, or a pair, of one kind, with the usage that its purpose
needs and nothing else: a key that encrypts does not wrap, and the public key
of a pair that signs only verifies. The purpose is `KeyPurpose::Encrypt`,
`KeyPurpose::Wrap`, `KeyPurpose::Sign` or `KeyPurpose::KeyAgreement`.

```cpp
auto made = client.create_aes_key(256, kmipkit::KeyPurpose::Encrypt)
    .name("payments")
    .active()
    .send();
auto signer = client.create_ec_key_pair(kmipkit::spec::RecommendedCurve::P256, kmipkit::KeyPurpose::Sign)
    .name("signer", "signer-public")
    .active()
    .send();
// KMIP 3.0.
auto of_tomorrow = client.create_key_pair_of(kmipkit::spec::CryptographicAlgorithm::MLDSA65).active().send();
```

| | |
|---|---|
| `create_aes_key(length, purpose)` | An AES key of 128, 192 or 256 bits, to encrypt or to wrap |
| `create_hmac_key(hashing_algorithm, length)` | A key of 112 bits or more, to make and verify HMAC codes |
| `create_rsa_key_pair(length, purpose)` | An RSA pair of 2048 bits or more, to sign, to encrypt or to wrap |
| `create_ec_key_pair(curve, purpose)` | A pair of a curve of 224 bits or more, with its length, to sign or to agree on a secret |
| `create_key_pair_of(algorithm)` | A pair of an algorithm whose name says all: Ed25519, Ed448, ML-DSA and SLH-DSA, to sign; X25519 and X448, to agree on a secret; ML-KEM and its hybrids, to encapsulate one |
| `create_symmetric_key(algorithm, length, purpose)` | A key of any other symmetric algorithm, to encrypt or to wrap |
| `create_key_pair(algorithm, length, purpose)` | A pair of any other algorithm, each key with its part of the purpose |

X25519, X448, ML-DSA, SLH-DSA, ML-KEM and its hybrids need KMIP 3.0. In 2.0
and 2.1 a pair of Curve25519 is a `create_key_pair` of *ECDH* and 256 bits,
with the *Recommended Curve* CURVE25519 in the *Cryptographic Domain
Parameters*.

`.usage` and an *Activation Date* said after replace what is there.

What is not of the table is an error of the kind `InvalidRequest`, and nothing
is sent: an RSA pair of 1024 bits, an AES key to sign, a curve whose name does
not say its length. The two general ones check neither the
length nor the algorithm: the server says it.

`.active()` makes the new object *Active*, ready to use, in the same request,
so that no program finds it half made; it is of *Create*, *Create Key Pair*
and *Register*. It is an *Activation Date* that has passed, one hour ago (KMIP
2.1 §4.57). **The answer does not have the state.** If a server does not take
the date as one that has passed, because its clock is more than an hour behind
for example, the object is there and is *Pre-Active*, and using it fails with
*Wrong Key Lifecycle State*. `client.get_attributes(id).attribute(Tag::State)`
says its state, and `client.activate(id)` activates it. In the request form,
`Attributes::active()` adds it. A server may refuse the date instead, with
*Invalid Field*, as PyKMIP 0.11.0 does: nothing is made then, and the program
asks again without `.active()` and sends an *Activate*.

- **X25519, X448 and the curves for a secret** have *Key Agreement* and *Derive
  Key*, the operation of KMIP that agrees on it.
- **ML-KEM and its hybrids** have *Key Agreement* in both keys: KMIP has no
  usage for encapsulating. They go without a length, as ML-DSA and SLH-DSA do.

## Attributes

Read attributes with `get_attributes`, mutate them with `add_attribute`,
`set_attribute`, `modify_attribute`, `delete_attribute`, or `adjust_attribute`,
and search by attributes with `locate`:

```cpp
auto attrs = client.get_attributes(key).send();
if (auto state = attrs.attributes.state()) {
    std::cout << "State: " << kmipkit::spec::to_string(*state) << '\n';
}

client.set_attribute(key, kmipkit::Item::text(kmipkit::spec::Tag::Comment, "billing-prod")).send();

auto found = client.locate()
    .name("orders-key")
    .maximum_items(10)
    .send();
```

A server may ignore an attribute it does not search by, and then *Locate*
finds more objects than were asked for, not fewer (the three
[servers tested](../interop.md#servers-tested) do): check what was found
before destroying it.

## Importing and exporting keys

Build managed objects using `Structures::key_block` +
`Structures::symmetric_key` (or `public_key`, `private_key`, `secret_data`,
`opaque_object`), upload them with `register_object`, and extract raw key
material from a *Get* response with `client.key_bytes(object)`:

```cpp
std::ifstream file("aes.key", std::ios::binary); // the key the program has: 32 bytes
kmipkit::Secret raw_key(std::vector<std::uint8_t>(std::istreambuf_iterator<char>(file), {}));
auto obj = kmipkit::Structures::symmetric_key(
    kmipkit::Structures::key_block(
        kmipkit::spec::KeyFormatType::Raw,
        raw_key.span(),
        kmipkit::spec::CryptographicAlgorithm::AES,
        256));

auto registered = client.register_object(std::move(obj))
    .name("imported-aes-256")
    .usage(kmipkit::spec::CryptographicUsageMask::Encrypt
         | kmipkit::spec::CryptographicUsageMask::Decrypt)
    .send();

auto got = client.get(registered.unique_identifier).send();
kmipkit::Secret key_bytes = client.key_bytes(got.object);
```

To export a key wrapped under a Key Encryption Key (KEK), set
`key_wrapping_specification` on `GetRequest` or `ExportRequest` to the item of a
[`types::KeyWrappingSpecification`](requests.md#every-structure-of-kmip-by-its-fields)
(see [`wrap_export.cpp`](../../bindings/cpp/examples/wrap_export.cpp)).
`Structures::key_wrapping_specification(...)` makes the usual one in one call; its
last argument is the KMIP version to write it for (`client.version()`).

## Keys and certificates of a file

One call registers a key or a certificate as a file has it, in PEM or in DER,
with the attributes that KMIP requires of a *Register*, and one more writes in
PEM or DER what a server gives.

```cpp
const auto read_file = [](const char* path) {
    std::ifstream file(path, std::ios::binary);
    return std::vector<std::uint8_t>(std::istreambuf_iterator<char>(file), {});
};
const auto key_file = read_file("signer.pem");
const auto certificate_file = read_file("signer-certificate.pem");

auto stored_key = client.register_private_key(key_file, kmipkit::spec::CryptographicUsageMask::Sign)
    .name("signer")
    .active()
    .send();
auto stored = client.register_certificate(
    certificate_file, kmipkit::spec::CryptographicUsageMask::Verify).send();

auto given = client.get(stored.unique_identifier).send();
kmipkit::Secret pem = kmipkit::Structures::to_pem(given.object);
```

| | |
|---|---|
| `register_symmetric_key(algorithm, key, usage)` | The bytes of a key of AES, Triple DES, Camellia, ARIA, SM4, ChaCha20, ChaCha20-Poly1305 or HMAC, whose length they are: 192 bits for the 24 bytes of a Triple DES key. One of 168 bits is registered as an object, whose *Key Block* says it |
| `register_private_key(key, usage, passphrase)` | A private key: PKCS#8, encrypted or not, PKCS#1 or SEC 1 |
| `register_public_key(key, usage)` | A public key: a SubjectPublicKeyInfo, or an RSA one of PKCS#1 |
| `register_certificate(certificate, usage)` | An X.509 certificate, whose key is for the usage given |
| `Structures::to_der(object)`, `Structures::to_pem(object)` | What a server gave: an X.509 certificate, a PKCS#10 request, a public key as a SubjectPublicKeyInfo or a private one in PKCS#8, not encrypted. A private key is read in PKCS#8, PKCS#1, *ECPrivateKey* or *Transparent EC Private Key* |

What cannot be read is a `ConfigurationError`, a missing usage an
`InvalidRequestError`, and nothing is sent. No error says what the file has.

- **The usage** is always said, because KMIP requires it and a server may not
  change it later: *Sign* for a key that signs, *Verify* for its public key
  and its certificate.
- **An encrypted key** needs its passphrase, which is none for one that is
  not. Without it, or with an empty one, the call fails: nothing is asked for
  on the terminal. The key is sent without that encryption, inside TLS.
- **The algorithm** is read in the key: RSA, elliptic curves (*EC*), DSA, DH,
  Ed25519, Ed448 and, in KMIP 3.0, X25519, X448 and ML-DSA. One that is not
  known is refused, and never sent as another.
- **One of each.** A PEM with two keys, or with a chain of certificates, is
  refused: each is registered on its own. A certificate goes with its
  *Certificate Type* and *Certificate Length*, and the algorithm and the
  length of its key. A server that refuses one of them takes the certificate
  as an object.
- **Anything else** is an object: `client.register_object(object)` takes a
  *Secret Data*, an *Opaque Object*, a key wrapped by another or one of
  another algorithm. The key and the certificate of a PKCS#12 file are taken
  out of it first (`openssl pkcs12 -in FILE -nodes`), and a certificate
  request goes to *Certify*.
- **A private key that comes in another format**, RSA or DSA as numbers for
  example, has no DER here:
  `.key_format_type(kmipkit::spec::KeyFormatType::PKCS8)` of the *Get* asks
  for one that has.

## A secret for the program's settings

A password or a token that lives in the KMS, read when the program starts:
the configuration has its name (`name=database-password`) or its Unique
Identifier. The rules it follows, and how to change a secret, are in
[secrets in a program's configuration](../config-secrets.md). It takes a
*Secret Data*, and no other object of that page, and it accepts one whose
*State* the KMS does not give. Copy this file:

<!-- cpp-example: bindings/cpp/examples/config_secret.hpp -->
```cpp
// A setting of a program that comes from the KMS: the configuration has the name of the secret
// (name=database-password) and the program reads its value once, when it starts.
//
// Copy this file. config_secret.cpp uses it, and docs/config-secrets.md says what to look after.
#pragma once

#include <stdexcept>
#include <string>
#include <string_view>

#include <kmipkit/kmipkit.hpp>

/// The text of the secret that `reference` names: `name=NAME`, or a Unique Identifier. It throws if
/// there is not exactly one, if it was revoked, if its state cannot be read, if it is empty or if it
/// is not text; no error has the value. Whoever catches it must not start the program without it.
inline std::string config_secret(kmipkit::Client& client, const std::string& reference) {
    using namespace kmipkit;
    const auto failed = [&](std::string_view why) {
        return std::runtime_error(reference + ": " + std::string(why));
    };
    try {
        Id id = Id::of(reference);
        if (reference.starts_with("name=")) {
            const auto located = client.locate().name(reference.substr(5)).send();
            const auto& found = located.unique_identifiers;
            std::size_t count = found.size();
            // A server may give the first alone, and say how many there are.
            if (count == 1 && located.located_items.value_or(1) > 1) {
                count = static_cast<std::size_t>(*located.located_items);
            }
            if (count != 1) {
                throw failed("the KMS has " + std::to_string(count) + " objects with that name");
            }
            id = found.front();
        }
        const auto read = client.get_attributes(id).attribute(spec::Tag::State).send();
        // Set apart, and not an error, with UnreadableAttributes::Keep or a profile that has it.
        for (const Item& item : read.info.unread_attributes) {
            if (item.tag() == spec::Tag::State) {
                throw failed("its state cannot be read");
            }
        }
        if (const auto state = read.attributes.state();
            state && *state != spec::State::PreActive && *state != spec::State::Active) {
            throw failed("it was revoked or destroyed");
        }
        const auto got = client.get(id).send();
        if (got.object.tag() != spec::Tag::SecretData) {
            throw failed("it is not a Secret Data");
        }
        std::string text = client.key_bytes(got.object).to_utf8();
        if (text.empty()) {
            throw failed("it is empty");
        }
        try {
            // Written as a Text String, which takes UTF-8 only.
            const Secret written(Item::text(spec::Tag::Comment, text).encode(Encoding::Ttlv));
        } catch (const std::exception&) {
            throw failed("it is not text in UTF-8");
        }
        return text;
    } catch (const Error& error) {
        throw failed(error.what());
    }
}
```

It gives a `std::string`, which any library of settings takes. If the secret
cannot be read it throws, and the program should end there: do not go on with an
empty password. The text is the program's own copy, and nothing erases it
([what is not erased](../secrets.md#what-is-not-erased)). For a new value,
restart the program.
[`config_secret.cpp`](../../bindings/cpp/examples/config_secret.cpp) uses it.

## Certificates

Register an X.509 certificate with `Structures::certificate` or ask a KMIP CA
to certify a public key from a PKCS#10 CSR:

```cpp
auto pair = client.create_key_pair(kmipkit::spec::CryptographicAlgorithm::RSA, 2048, kmipkit::KeyPurpose::Sign)
    .name("tls-key", "tls-key-public")
    .send();

auto certified = client.certify(pair.public_key_unique_identifier)
    .certificate_request_type(kmipkit::spec::CertificateRequestType::PKCS10)
    .certificate_request(csr_der)
    .send();

kmipkit::ValidateRequest vreq{};
vreq.unique_identifiers = {certified.unique_identifier};
auto validated = client.validate(vreq);
```
