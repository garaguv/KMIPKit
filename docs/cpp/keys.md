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

## Certificates

Register an X.509 certificate with `Structures::certificate` or ask a KMIP CA
to certify a public key from a PKCS#10 CSR:

```cpp
auto pair = client.create_key_pair(kmipkit::spec::CryptographicAlgorithm::RSA, 2048)
    .private_attribute(kmipkit::Structures::name("tls-key"))
    .public_attribute(kmipkit::Structures::name("tls-key-public"))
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
