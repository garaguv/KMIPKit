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

auto created = client.create_aes_key(256)
    .name("orders-key")
    .usage(spec::CryptographicUsageMask::Encrypt | spec::CryptographicUsageMask::Decrypt)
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
auto made = client.create_aes_key_for(256, kmipkit::KeyPurpose::Encrypt)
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
| `create_aes_key_for(length, purpose)` | An AES key of 128, 192 or 256 bits, to encrypt or to wrap |
| `create_hmac_key(hashing_algorithm, length)` | A key of 112 bits or more, to make and verify HMAC codes |
| `create_rsa_key_pair(length, purpose)` | An RSA pair of 2048 bits or more, to sign, to encrypt or to wrap |
| `create_ec_key_pair(curve, purpose)` | A pair of a curve of 224 bits or more, with its length, to sign or to agree on a secret |
| `create_key_pair_of(algorithm)` | A pair of an algorithm whose name says all: Ed25519, Ed448, ML-DSA and SLH-DSA, to sign; X25519 and X448, to agree on a secret; ML-KEM and its hybrids, to encapsulate one |

X25519, X448, ML-DSA, SLH-DSA, ML-KEM and its hybrids need KMIP 3.0. In 2.0
and 2.1 a pair of Curve25519 is a `create_key_pair` of *ECDH* and 256 bits,
with the *Recommended Curve* CURVE25519 in the *Cryptographic Domain
Parameters*.

`.usage` and an *Activation Date* said after replace what is there.

What is not of the table is an error of the kind `InvalidRequest`, and nothing
is sent: an RSA pair of 1024 bits, an AES key to sign, a curve whose name does
not say its length. `create_symmetric_key` and `create_key_pair` make any other
key, with the usage that the program says.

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
kmipkit::Secret raw_key(std::vector<std::uint8_t>(32, 0x42));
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
auto pair = client.create_key_pair(kmipkit::spec::CryptographicAlgorithm::RSA, 2048)
    .name("tls-key", "tls-key-public")
    .usage(kmipkit::spec::CryptographicUsageMask::Sign,
           kmipkit::spec::CryptographicUsageMask::Verify)
    .send();

auto certified = client.certify(pair.public_key_unique_identifier)
    .certificate_request_type(kmipkit::spec::CertificateRequestType::PKCS10)
    .certificate_request(csr_der)
    .send();

kmipkit::ValidateRequest vreq{};
vreq.unique_identifiers = {certified.unique_identifier};
auto validated = client.validate(vreq);
```
