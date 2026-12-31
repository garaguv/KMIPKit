# Re-certify (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

The server issues a new certificate for the key of an existing one, with
its name, and links each to the other. The old one stays until it is
revoked or expires.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.reCertify` |
| Request | `ReCertifyRequest` |
| Response | `ReCertifyResponse` |

<!-- /generated -->

## Basic example

Renews a certificate for the same public key. The answer has the identifier
of the new one.

```java
Id renewed = client.send(new ReCertifyRequest().uniqueIdentifier(certificate)).uniqueIdentifier();
byte[] der = client.get(renewed).send().object().child(Tag.CERTIFICATE_VALUE).bytesValue();
System.out.println("renewed as " + renewed.text() + ", " + der.length + " bytes");
```

## Advanced example

Renews a certificate some days before it ends, so that the new one starts to
be valid later: the *Offset* says how many seconds after now. Then, from any
old certificate, the links lead to the one in use.

```java
static Id renewFor(Client client, String certificate, Duration startsIn) {
    return client.send(new ReCertifyRequest()
        .uniqueIdentifier(certificate)
        .offset((int) startsIn.toSeconds())).uniqueIdentifier();
}

/** Follows the links from an old certificate to the last one. */
static String current(Client client, String certificate) {
    // Link in KMIP 2.x, Replacement Object Link in 3.0.
    int tag = Item.linkTag(LinkType.REPLACEMENT_OBJECT_LINK, client.version());
    String last = certificate;
    while (true) {
        Attributes read = client.getAttributes(last).attribute(tag).send().attributes();
        String next = null;
        for (Item attribute : read) {
            Optional<Item.Link> link = attribute.asLink();
            if (link.isPresent() && link.get().linkType() == LinkType.REPLACEMENT_OBJECT_LINK) {
                next = link.get().linkedObject();
            }
        }
        if (next == null) {
            return last;
        }
        last = next;
    }
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the certificate to renew. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `certificateRequestUniqueIdentifier` | `Id` | *Certificate Request Unique Identifier* of a certificate request object. |
| `certificateRequestType` | `int` | *Certificate Request Type*, if the request carries a certificate request. Values of `CertificateRequestType`; 0 if absent. |
| `certificateRequestValue` | `byte[]` | *Certificate Request Value*: the certificate request. |
| `offset` | `Integer` | *Offset*: seconds between the *Initial Date* and the *Activation Date* of the new certificate. |
| `attributes` | `Attributes` | *Attributes* for the new certificate. |
| `protectionStorageMasks` | `List<Integer>` | *Protection Storage Masks*: the acceptable ways of protecting the new object in storage, any of which the server may use. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the new certificate. |

## What can go wrong

- **The dates are those of the old one**: without an *Offset* they are copied, and the new certificate may be born expired.
- **Only once for each certificate**: the next time, the one to renew is the new one.
- **A new key needs *Certify***: this keeps the key.

## Related

[Certify](certify.md), [Validate](validate.md), [Re-key Key Pair](re-key-key-pair.md).

<!-- /generated -->
