# Validate (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

The request has certificates, or identifiers of those the server holds,
and perhaps a date. The answer has a *Validity Indicator*: valid,
invalid or unknown.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.Validate` |
| Request | `ValidateRequest` |
| Response | `ValidateResponse` |

<!-- /generated -->

## Basic example

Checks a certificate the server has, as of now. The result is the
*Validity Indicator*, not the absence of an error.

```go
func isValid(ctx context.Context, client *kmipkit.Client, certificate kmipkit.ID) (bool, error) {
	validated, err := client.Validate(ctx, &kmipkit.ValidateRequest{
		UniqueIdentifiers: []kmipkit.ID{certificate},
	})
	if err != nil {
		return false, err
	}
	return validated.ValidityIndicator == kmipkit.ValidityIndicatorValid, nil
}
```

## Advanced example

A chain that came with a signed document, checked at the date of the
signature: the certificates may have expired since. The server does not
need to have them, only the authority they end at.

```go
func validateChain(ctx context.Context, client *kmipkit.Client, chain []*x509.Certificate, at time.Time) error {
	date := at.Unix()
	var certificates []kmipkit.ItemSource
	for _, certificate := range chain {
		certificates = append(certificates, kmipkit.Certificate{
			CertificateType:  kmipkit.CertificateTypeX509,
			CertificateValue: certificate.Raw,
		})
	}
	request := (&kmipkit.ValidateRequest{ValidityDate: &date}).WithCertificates(certificates...)
	validated, err := client.Validate(ctx, request)
	if err != nil {
		return fmt.Errorf("not validated: %w", err)
	}
	switch validated.ValidityIndicator {
	case kmipkit.ValidityIndicatorValid:
		return nil
	case kmipkit.ValidityIndicatorInvalid:
		return fmt.Errorf("the chain was not valid on %s", at.Format(time.DateOnly))
	default:
		// Most often, the server does not have the authority.
		return errors.New("the server cannot tell if the chain is valid")
	}
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `Certificates` | `[]*Item` | *Certificate*: certificates of the chain, given by value. Items with tag `TagCertificate`. |
| `UniqueIdentifiers` | `[]ID` | *Unique Identifier* of certificates of the chain the server holds. |
| `ValidityDate` | `*int64` | *Validity Date*: the instant the chain must be valid at (now, if absent), in seconds since the Unix epoch. |

## The response

| Field | Type | What it is |
|---|---|---|
| `ValidityIndicator` | `ValidityIndicator` | *Validity Indicator*: valid, invalid or unknown. Values of `ValidityIndicator`. |

## What can go wrong

- **Looking only at whether the call failed**: a chain that is not valid is a successful answer that says *Invalid*.
- **The chain is incomplete**: the server answers *Invalid* or *Unknown* if it does not have the authority.

## Related

[Certify](certify.md), [Signature Verify](signature-verify.md).

<!-- /generated -->
