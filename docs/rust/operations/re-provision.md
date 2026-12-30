# Re-Provision (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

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

This sends a certificate request, made with a new key of the client, and gets
the identifier of the certificate that the client will use from now on.

```rust
use kmipkit::protocol::objects::CertificateRequest;
use kmipkit::spec::CertificateRequestType;

let certificate_request = CertificateRequest {
    certificate_request_type: CertificateRequestType::Pkcs10.into(),
    certificate_request_value: std::fs::read("client.csr.der")?,
};
let answer = client
    .re_provision()
    .with(|request| request.certificate_request = Some(certificate_request))
    .send()?;
println!("new certificate: {:?}", answer.unique_identifier);
```

## Advanced example

The old certificate stops working after the operation, so the new one must be
saved before the connection is closed. This stores it and connects again with
it.

```rust
use kmipkit::Client;
use kmipkit::protocol::objects::{CertificateRequest, ManagedObject};
use kmipkit::spec::CertificateRequestType;
use kmipkit::transport::tls::TlsConfig;

let certificate_request = CertificateRequest {
    certificate_request_type: CertificateRequestType::Pkcs10.into(),
    certificate_request_value: std::fs::read("client-new.csr.der")?,
};
let id = client
    .re_provision()
    .with(|request| request.certificate_request = Some(certificate_request))
    .send()?
    .unique_identifier
    .ok_or("the server returned no certificate")?;

// Over the connection that is still open.
let got = client.get(&id).send()?;
let ManagedObject::Certificate(certificate) = &got.object else {
    return Err("the server did not return a certificate".into());
};
let pem = openssl::x509::X509::from_der(&certificate.certificate_value)?.to_pem()?;
std::fs::write("client-new.pem", pem)?;

let tls = TlsConfig::new()
    .ca_file("kms-ca.pem")
    .identity_files("client-new.pem", "client-new.key");
let mut renewed = Client::builder(host).tls(tls).connect()?;
renewed.discover_versions().send()?;    // the new certificate works
client = renewed;                       // the old connection is closed here
```

A server may refuse the old certificate at once, also on the open connection.
The *Get* then fails: keep the identifier, so that an administrator can send
the certificate. The `openssl` crate converts it from DER to PEM.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `certificate_request` | `Option<CertificateRequest>` | *Certificate Request* for the server to sign. |
| `certificate` | `Option<Certificate>` | *Certificate* to replace the current one with. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Option<Identifier>` | *Unique Identifier* of the certificate or private key. |

## What can go wrong

- **It is too late**: KMIP has it refused when the current certificate was revoked or compromised, and asks for the same when it has expired.
- **Few servers have it**: Eviden KMS (formerly Cosmian KMS) 5.30.0, Utimaco ESKM 8.54.9 and PQCToday KMIP 0.17.0 refuse it. It was not tried against keytend-kmip-server nor PyKMIP.

## Related

[Certify](certify.md), [Get](get.md).

<!-- /generated -->
