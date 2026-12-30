# Certify (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

The server signs a certificate and stores it; who signs is the server's
to say. The request names a public key of the server or brings a
certificate request (PKCS#10) made elsewhere. The certificate is then
read with *Get*.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.certify` |
| Request | `CertifyRequest` |
| Response | `CertifyResponse` |

<!-- /generated -->

## Basic example

Issue an X.509 certificate for a public key from a PKCS#10 CSR using the shortcut:

```cpp
auto res = client.certify(public_key)
    .certificate_request_type(kmipkit::spec::CertificateRequestType::PKCS10)
    .certificate_request(csr_der)
    .send();
std::cout << "Certificate ID: " << res.unique_identifier.text << '\n';
```

## Advanced example

Certify a public key with explicit attributes and the subject as Eviden KMS (formerly Cosmian KMS)
reads it (an attribute of its own) using `CertifyRequest`:

```cpp
kmipkit::CertifyRequest req{};
req.unique_identifier = kmipkit::Id::of(public_key);
req.certificate_request_type = kmipkit::spec::CertificateRequestType::PKCS10;
req.certificate_request_value = csr_der;
req.attributes = kmipkit::Attributes{}.name("service-tls-cert").add_item(
    kmipkit::vendors::cosmian::CertificateAttributes{.subject_cn = "api.example.com"}.to_item());
auto res = client.send(req);
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `std::optional<Id>` | *Unique Identifier* of the public key or of the certificate request object to certify. If absent, the ID Placeholder is used. |
| `certificate_request_type` | `std::optional<spec::CertificateRequestType>` | *Certificate Request Type*, if the request carries a certificate request. Values of `CertificateRequestType`. |
| `certificate_request_value` | `std::optional<std::vector<std::uint8_t>>` | *Certificate Request Value*: the certificate request. |
| `attributes` | `std::optional<Attributes>` | *Attributes* for the new certificate. |
| `protection_storage_masks` | `std::optional<std::vector<spec::ProtectionStorageMask>>` | *Protection Storage Masks*: the acceptable ways of protecting the new object in storage, any of which the server may use. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Id` | *Unique Identifier* of the new certificate. |

## What can go wrong

- **No authority is configured** in the server, or this client may not use it.
- **The subject is missing**: without a certificate request, it goes in the attributes. Eviden KMS (formerly Cosmian KMS) 5.30.0 reads it only from a structure of its own.
- **The request and the attributes disagree**: the certificate request wins.

## Related

[Re-certify](re-certify.md), [Get](get.md), [Validate](validate.md), [Create Key Pair](create-key-pair.md).

<!-- /generated -->
