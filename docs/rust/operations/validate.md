# Validate (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

The request has certificates, or identifiers of those the server holds,
and perhaps a date. The answer has a *Validity Indicator*: valid,
invalid or unknown.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.validate` |
| Request | `ValidateRequest` |
| Response | `ValidateResponse` |

<!-- /generated -->

## Basic example

This asks whether a certificate of the server is valid now.

```rust
use kmipkit::spec::ValidityIndicator;

let answer = client
    .validate()
    .with(|request| request.unique_identifiers = vec![certificate])
    .send()?;
println!("valid: {}", answer.validity_indicator == ValidityIndicator::Valid);
```

## Advanced example

The certificates may also be bytes that the program has, such as the chain that
another service presented. This asks whether the chain will still be valid in
30 days.

```rust
use std::time::{SystemTime, UNIX_EPOCH};

use kmipkit::protocol::Enumerated;
use kmipkit::protocol::objects::Certificate;
use kmipkit::protocol::operations::ValidateRequest;
use kmipkit::spec::{CertificateType, ValidityIndicator};

let mut certificates = Vec::new();
for file in ["service.der", "intermediate.der", "root.der"] {
    certificates.push(Certificate::new(CertificateType::X509, std::fs::read(file)?));
}
let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64;
let request = ValidateRequest::default().with(|made| {
    made.certificates = certificates;
    made.validity_date = Some(now + 30 * 24 * 60 * 60);
});
match client.send(&request)?.validity_indicator {
    Enumerated::Known(ValidityIndicator::Valid) => println!("valid in 30 days"),
    Enumerated::Known(ValidityIndicator::Invalid) => println!("renew it now"),
    other => println!("the server could not decide: {other}"),
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `certificates` | `Vec<Certificate>` | *Certificate*: certificates of the chain, given by value. |
| `unique_identifiers` | `Vec<Identifier>` | *Unique Identifier* of certificates of the chain the server holds. |
| `validity_date` | `Option<i64>` | *Validity Date*: the instant the chain must be valid at (now, if absent), in seconds since the Unix epoch. |

## The response

| Field | Type | What it is |
|---|---|---|
| `validity_indicator` | `Enumerated<ValidityIndicator>` | *Validity Indicator*: valid, invalid or unknown. |

## What can go wrong

- **Looking only at whether the call failed**: a chain that is not valid is a successful answer that says *Invalid*.
- **The chain is incomplete**: the server answers *Invalid* or *Unknown* if it does not have the authority.

## Related

[Certify](certify.md), [Signature Verify](signature-verify.md).

<!-- /generated -->
