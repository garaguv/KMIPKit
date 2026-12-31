# Signature Verify (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

The answer has a *Validity Indicator*: valid, invalid or unknown. That
is the result. The operation succeeds also when the signature is not
valid.

For data that is not whole in memory: [in several parts](../cryptography.md#data-in-several-parts).

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.SignatureVerify` |
| Request | `SignatureVerifyRequest` |
| Response | `SignatureVerifyResponse` |

<!-- /generated -->

## Basic example

Verifies a signature with the public key. The result is the *Validity
Indicator*, not the absence of an error.

```go
func verify(
	ctx context.Context, client *kmipkit.Client, publicKey kmipkit.ID, data, signature []byte,
) (bool, error) {
	verified, err := client.SignatureVerify(ctx, kmipkit.NewSignatureVerifyRequest(publicKey, data, signature,
		kmipkit.CryptographicParameters{
			DigitalSignatureAlgorithm: kmipkit.DigitalSignatureAlgorithmSHA256WithRSAEncryption,
		}))
	if err != nil {
		return false, err
	}
	return verified.ValidityIndicator == kmipkit.ValidityIndicatorValid, nil
}
```

## Advanced example

An RSA-PSS signature of a file, of which only the digest is sent. A
signature that is wrong, one the server cannot judge and a server that
does not answer are three different things: only the first one says that
the file was changed.

```go
var (
	errInvalid = errors.New("the signature is not valid")
	errUnknown = errors.New("the server cannot tell if the signature is valid")
)

// verifyDigest returns nil only if the signature is valid.
func verifyDigest(
	ctx context.Context, client *kmipkit.Client, publicKey kmipkit.ID, digest [sha256.Size]byte, signature []byte,
) error {
	saltLength := int32(32) // that of the digest
	verified, err := client.SignatureVerify(ctx, &kmipkit.SignatureVerifyRequest{
		UniqueIdentifier: publicKey,
		DigestedData:     digest[:], // in place of Data
		SignatureData:    signature,
		CryptographicParameters: kmipkit.CryptographicParameters{
			CryptographicAlgorithm:        kmipkit.CryptographicAlgorithmRSA,
			PaddingMethod:                 kmipkit.PaddingMethodPSS,
			HashingAlgorithm:              kmipkit.HashingAlgorithmSHA256,
			SaltLength:                    &saltLength,
			MaskGenerator:                 kmipkit.MaskGeneratorMGF1,
			MaskGeneratorHashingAlgorithm: kmipkit.HashingAlgorithmSHA256,
		}.Item(),
	})
	if err != nil {
		return fmt.Errorf("not verified: %w", err)
	}
	switch verified.ValidityIndicator {
	case kmipkit.ValidityIndicatorValid:
		return nil
	case kmipkit.ValidityIndicatorInvalid:
		return errInvalid
	default:
		return errUnknown
	}
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the key. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `CryptographicParameters` | `*Item` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. An item with tag `TagCryptographicParameters`. |
| `Data` | `OperationData` | *Data* that was signed. |
| `DigestedData` | `[]byte` | *Digested Data*: the digest of the data, instead of the data. |
| `SignatureData` | `[]byte` | *Signature Data*: the signature to verify. |
| `CorrelationValue` | `[]byte` | *Correlation Value*: continues the multi-part operation that returned this value. |
| `InitIndicator` | `*bool` | *Init Indicator*: this is the first request of a multi-part operation. |
| `FinalIndicator` | `*bool` | *Final Indicator*: this is the last request of a multi-part operation. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the key used. Absent if the request asked for an ephemeral result. |
| `ValidityIndicator` | `ValidityIndicator` | *Validity Indicator*: valid, invalid or unknown. Values of `ValidityIndicator`; 0 if absent. |
| `Data` | `Secret` | *Data* recovered from the signature, for signature schemes with recovery. |
| `CorrelationValue` | `[]byte` | *Correlation Value*: to give in the next request of a multi-part operation. |

## What can go wrong

- **Looking only at whether the call failed**: an invalid signature is a successful answer that says *Invalid*.
- **The parameters are not those it was signed with**: the answer is *Invalid*, with nothing that says why.
- **The key given is the private one**: it is verified with the public key.

## Related

[Sign](sign.md), [Create Key Pair](create-key-pair.md), [Validate](validate.md).

<!-- /generated -->
