# Re-certify (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

The server issues a new certificate for the key of an existing one, with
its name, and links each to the other. The old one stays until it is
revoked or expires.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.ReCertify` |
| Request | `ReCertifyRequest` |
| Response | `ReCertifyResponse` |

<!-- /generated -->

## Basic example

Renews a certificate. The key is the same.

```go
func renew(ctx context.Context, client *kmipkit.Client, certificate kmipkit.ID) (kmipkit.ID, error) {
	renewed, err := client.ReCertify(ctx, &kmipkit.ReCertifyRequest{UniqueIdentifier: certificate})
	if err != nil {
		return kmipkit.ID{}, err
	}
	fmt.Printf("%v was replaced by %v\n", certificate, renewed.UniqueIdentifier)
	return renewed.UniqueIdentifier, nil
}
```

## Advanced example

Finds which certificate is the current one, when all the program has is the
identifier of an old one, and renews that. Each renewed certificate has a
link to the one that replaced it. An *Offset* of zero makes the new one
start now and last as long as the old one did.

```go
// replacement is what replaced an object, or "" if nothing did.
func replacement(ctx context.Context, client *kmipkit.Client, id string) (string, error) {
	// Link in 2.0 and 2.1, Replacement Object Link in 3.0.
	tag := kmipkit.LinkTag(kmipkit.LinkTypeReplacementObjectLink, client.Version())
	read, err := client.GetAttributes(ctx, kmipkit.NewGetAttributesRequest(kmipkit.TextID(id),
		kmipkit.WithAttributeReference(tag)))
	if err != nil {
		return "", err
	}
	for _, link := range read.Attributes.All(tag) {
		// In 2.x, a Link may be of another type.
		if kind, target, ok := link.Link(); ok && kind == kmipkit.LinkTypeReplacementObjectLink {
			return target, nil
		}
	}
	return "", nil
}

func renewCurrent(ctx context.Context, client *kmipkit.Client, certificate string) (kmipkit.ID, error) {
	for range 100 { // more would be links that go round
		next, err := replacement(ctx, client, certificate)
		if err != nil {
			return kmipkit.ID{}, err
		}
		if next == "" {
			now := uint32(0)
			renewed, err := client.ReCertify(ctx, &kmipkit.ReCertifyRequest{
				UniqueIdentifier: kmipkit.TextID(certificate), Offset: &now})
			if err != nil {
				return kmipkit.ID{}, err
			}
			return renewed.UniqueIdentifier, nil
		}
		certificate = next
	}
	return kmipkit.ID{}, errors.New("too many replacements")
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the certificate to renew. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `CertificateRequestUniqueIdentifier` | `ID` | *Certificate Request Unique Identifier* of a certificate request object. |
| `CertificateRequestType` | `CertificateRequestType` | *Certificate Request Type*, if the request carries a certificate request. Values of `CertificateRequestType`; 0 if absent. |
| `CertificateRequestValue` | `[]byte` | *Certificate Request Value*: the certificate request. |
| `Offset` | `*uint32` | *Offset*: seconds between the *Initial Date* and the *Activation Date* of the new certificate. |
| `Attributes` | `*Attributes` | *Attributes* for the new certificate. |
| `ProtectionStorageMasks` | `[]ProtectionStorageMask` | *Protection Storage Masks*: the acceptable ways of protecting the new object in storage, any of which the server may use. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the new certificate. |

## What can go wrong

- **The dates are those of the old one**: without an *Offset* they are copied, and the new certificate may be born expired.
- **Only once for each certificate**: the next time, the one to renew is the new one.
- **A new key needs *Certify***: this keeps the key.

## Related

[Certify](certify.md), [Validate](validate.md), [Re-key Key Pair](re-key-key-pair.md).

<!-- /generated -->
