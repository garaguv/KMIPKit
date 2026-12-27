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
