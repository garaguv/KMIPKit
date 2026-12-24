# Validate (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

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

Validate a certificate stored on the server by its unique identifier:

```cpp
kmipkit::ValidateRequest req{};
req.unique_identifiers = {kmipkit::Id::of(certificate)};
auto res = client.validate(req);
bool valid = res.validity_indicator == kmipkit::spec::ValidityIndicator::Valid;
(void)valid;
```

## Advanced example

Validate an external X.509 certificate chain at a specific historical timestamp:

```cpp
kmipkit::ValidateRequest req{};
req.certificates = {
    kmipkit::Structures::certificate(kmipkit::spec::CertificateType::X509, cert_der),
};
req.validity_date = 1767225600;
auto res = client.validate(req);
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `certificates` | `std::vector<Item>` | *Certificate*: certificates of the chain, given by value. Items with tag `Tag::Certificate`. |
| `unique_identifiers` | `std::vector<Id>` | *Unique Identifier* of certificates of the chain the server holds. |
| `validity_date` | `std::optional<std::int64_t>` | *Validity Date*: the instant the chain must be valid at (now, if absent), in seconds since the Unix epoch. |

## The response

| Field | Type | What it is |
|---|---|---|
| `validity_indicator` | `spec::ValidityIndicator` | *Validity Indicator*: valid, invalid or unknown. Values of `ValidityIndicator`. |

## What can go wrong

- **Looking only at whether the call failed**: a chain that is not valid is a successful answer that says *Invalid*.
- **The chain is incomplete**: the server answers *Invalid* or *Unknown* if it does not have the authority.

## Related

[Certify](certify.md), [Signature Verify](signature-verify.md).

<!-- /generated -->
