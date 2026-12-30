# Re-Provision (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

The client asks, over a connection made with its current certificate, for
the one it will use from now on. It sends a certificate request to be
signed, or a certificate it already has, or nothing: then the server
makes the key too, and its private key is read with *Get*.

> [!WARNING]
> **The old certificate stops working**, for every program that uses it: the new
> one, with its key, has to be stored before closing the connection.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.re_provision` |
| Request | `ReProvisionRequest` |
| Response | `ReProvisionResponse` |

<!-- /generated -->

## Basic example

Replace this client's authenticating certificate using a PKCS#10 CSR:

```cpp
kmipkit::ReProvisionRequest req{};
req.certificate_request = kmipkit::Item::structure(
    kmipkit::spec::Tag::CertificateRequest,
    {
        kmipkit::Item::enumeration(
            kmipkit::spec::Tag::CertificateRequestType,
            static_cast<std::uint32_t>(kmipkit::spec::CertificateRequestType::PKCS10)),
        kmipkit::Item::bytes(kmipkit::spec::Tag::CertificateRequestValue, csr_der),
    });
auto res = client.re_provision(req);
```

## Advanced example

Re-provision with an already-issued X.509 certificate and inspect the returned unique identifier:

```cpp
kmipkit::ReProvisionRequest req{};
req.certificate = kmipkit::Structures::certificate(
    kmipkit::spec::CertificateType::X509, cert_der);
auto res = client.re_provision(req);
if (res.unique_identifier) {
    std::cout << "Provisioned ID: " << res.unique_identifier->text << '\n';
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `certificate_request` | `std::optional<Item>` | *Certificate Request* for the server to sign. An item with tag `Tag::CertificateRequest`. |
| `certificate` | `std::optional<Item>` | *Certificate* to replace the current one with. An item with tag `Tag::Certificate`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `std::optional<Id>` | *Unique Identifier* of the certificate or private key. |

## What can go wrong

- **It is too late**: KMIP has it refused when the current certificate was revoked or compromised, and asks for the same when it has expired.
- **Few servers have it**: Eviden KMS (formerly Cosmian KMS) 5.30.0, Utimaco ESKM 8.54.9 and PQCToday KMIP 0.17.0 refuse it. It was not tried against keytend-kmip-server nor PyKMIP.

## Related

[Certify](certify.md), [Get](get.md).

<!-- /generated -->
