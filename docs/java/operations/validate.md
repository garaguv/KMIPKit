# Validate (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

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

Checks a certificate the server has, with its chain.

```java
int validity = client.validate(new ValidateRequest()
    .uniqueIdentifiers(List.of(Id.of(certificate)))).validityIndicator();
if (validity != ValidityIndicator.VALID) {
    System.out.println("do not trust it: " + Kmip.valueName(Tag.VALIDITY_INDICATOR, validity));
}
```

A bad certificate is not an exception: always read the *Validity
Indicator*.

## Advanced example

Checks a chain that came from outside, for example with a signed document.
What matters is whether it was valid the day of the signature, not today.
The certificates go in the request; the server does not store them.

```java
static boolean wasValid(Client client, List<byte[]> chain, java.time.Instant signedAt) {
    List<Item> certificates = new ArrayList<>();
    for (byte[] der : chain) {
        certificates.add(Structures.certificate(CertificateType.X_509, der));
    }
    int validity = client.validate(new ValidateRequest()
        .certificates(certificates)
        .validityDate(signedAt.getEpochSecond())).validityIndicator();
    if (validity == ValidityIndicator.UNKNOWN) {
        // The server has no way to say: a missing authority, for example.
        System.err.println("the chain could not be checked");
    }
    return validity == ValidityIndicator.VALID;
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `certificates` | `List<Item>` | *Certificate*: certificates of the chain, given by value. Items with tag `Tag.CERTIFICATE`. |
| `uniqueIdentifiers` | `List<Id>` | *Unique Identifier* of certificates of the chain the server holds. |
| `validityDate` | `Long` | *Validity Date*: the instant the chain must be valid at (now, if absent), in seconds since the Unix epoch. |

## The response

| Field | Type | What it is |
|---|---|---|
| `validityIndicator` | `int` | *Validity Indicator*: valid, invalid or unknown. Values of `ValidityIndicator`. |

## What can go wrong

- **Looking only at whether the call failed**: a chain that is not valid is a successful answer that says *Invalid*.
- **The chain is incomplete**: the server answers *Invalid* or *Unknown* if it does not have the authority.

## Related

[Certify](certify.md), [Signature Verify](signature-verify.md).

<!-- /generated -->
