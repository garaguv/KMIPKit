# Re-certify (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

The server issues a new certificate for the key of an existing one, with
its name, and links each to the other. The old one stays until it is
revoked or expires.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.re_certify` |
| Request | `ReCertifyRequest` |
| Response | `ReCertifyResponse` |

<!-- /generated -->

## Basic example

Renew an existing certificate with a new PKCS#10 CSR:

```cpp
kmipkit::ReCertifyRequest req{};
req.unique_identifier = kmipkit::Id::of(certificate);
req.certificate_request_type = kmipkit::spec::CertificateRequestType::PKCS10;
req.certificate_request_value = csr_der;
auto res = client.re_certify(req);
```

## Advanced example

Renew a certificate with an activation offset (1 hour) and one more name. The new certificate
takes the names of the old one, which is left without them (KMIP 2.1 §6.1.45):

```cpp
kmipkit::ReCertifyRequest req{};
req.unique_identifier = kmipkit::Id::of(certificate);
req.certificate_request_type = kmipkit::spec::CertificateRequestType::PKCS10;
req.certificate_request_value = csr_der;
req.offset = 3600;
req.attributes = kmipkit::Attributes{}.name("service-tls-cert-2027");
auto res = client.re_certify(req);
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `std::optional<Id>` | *Unique Identifier* of the certificate to renew. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `certificate_request_unique_identifier` | `std::optional<Id>` | *Certificate Request Unique Identifier* of a certificate request object. |
| `certificate_request_type` | `std::optional<spec::CertificateRequestType>` | *Certificate Request Type*, if the request carries a certificate request. Values of `CertificateRequestType`. |
| `certificate_request_value` | `std::optional<std::vector<std::uint8_t>>` | *Certificate Request Value*: the certificate request. |
| `offset` | `std::optional<std::uint32_t>` | *Offset*: seconds between the *Initial Date* and the *Activation Date* of the new certificate. |
| `attributes` | `std::optional<Attributes>` | *Attributes* for the new certificate. |
| `protection_storage_masks` | `std::optional<std::vector<spec::ProtectionStorageMask>>` | *Protection Storage Masks*: the acceptable ways of protecting the new object in storage, any of which the server may use. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Id` | *Unique Identifier* of the new certificate. |

## What can go wrong

- **The dates are those of the old one**: without an *Offset* they are copied, and the new certificate may be born expired.
- **Only once for each certificate**: the next time, the one to renew is the new one.
- **A new key needs *Certify***: this keeps the key.

## Related

[Certify](certify.md), [Validate](validate.md), [Re-key Key Pair](re-key-key-pair.md).

<!-- /generated -->
