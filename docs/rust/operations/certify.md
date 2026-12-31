# Certify (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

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

This asks for a certificate for a public key of the server, with the subject in
the attributes, and reads it.

```rust
use kmipkit::client::WithAttributes;
use kmipkit::protocol::objects::ManagedObject;
use kmipkit::spec::CertificateType;

let issued = client
    .certify(&public_key)
    .certificate_type(CertificateType::X509)
    .certificate_subject_cn("orders.example.com")
    .certificate_subject_o("Example")
    .send()?;

let got = client.get(&issued.unique_identifier).send()?;
if let ManagedObject::Certificate(certificate) = &got.object {
    std::fs::write("orders.der", &certificate.certificate_value)?;
}
```

## Advanced example

When the key pair was made outside the server, send a certificate request
(PKCS#10). The private key never leaves its place. This also asks for the dates
between which the certificate may be used.

```rust
use std::time::{SystemTime, UNIX_EPOCH};

use kmipkit::protocol::attributes::{Attribute, Name};
use kmipkit::protocol::objects::ManagedObject;
use kmipkit::protocol::operations::CertifyRequest;
use kmipkit::spec::CertificateRequestType;

let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64;
let request = {
    let mut made = CertifyRequest::default();
    made.certificate_request_type = Some(CertificateRequestType::Pkcs10.into());
    made.certificate_request_value = Some(std::fs::read("orders.csr.der")?);
    made.attributes = Some(vec![
        Attribute::Name(Name::new("orders-certificate")),
        Attribute::ActivationDate(now),
        Attribute::DeactivationDate(now + 90 * 24 * 60 * 60),
    ]);
    made
};
let issued = client.send(&request)?;

let got = client.get(&issued.unique_identifier).send()?;
let ManagedObject::Certificate(certificate) = &got.object else {
    return Err("the server did not return a certificate".into());
};
std::fs::write("orders.der", &certificate.certificate_value)?;
```

The subject comes from the certificate request. The server may shorten the
dates, or use its own: read them in the certificate.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Option<Identifier>` | *Unique Identifier* of the public key or of the certificate request object to certify. If absent, the ID Placeholder is used. |
| `certificate_request_type` | `Option<Enumerated<CertificateRequestType>>` | *Certificate Request Type*, if the request carries a certificate request. |
| `certificate_request_value` | `Option<Vec<u8>>` | *Certificate Request Value*: the certificate request. |
| `attributes` | `Option<Vec<Attribute>>` | *Attributes* for the new certificate. |
| `protection_storage_masks` | `Option<Vec<ProtectionStorageMask>>` | *Protection Storage Masks*: the acceptable ways of protecting the new object in storage, any of which the server may use. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Identifier` | *Unique Identifier* of the new certificate. |

## What can go wrong

- **No authority is configured** in the server, or this client may not use it.
- **The subject is missing**: without a certificate request, it goes in the attributes. Eviden KMS (formerly Cosmian KMS) 5.30.0 reads it only from a structure of its own.
- **The request and the attributes disagree**: the certificate request wins.

## Related

[Re-certify](re-certify.md), [Get](get.md), [Validate](validate.md), [Create Key Pair](create-key-pair.md).

<!-- /generated -->
