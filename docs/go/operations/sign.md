# Sign (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

The program sends the data, or its digest, and gets the signature. The
algorithm is in the *Cryptographic Parameters*: the *Digital Signature
Algorithm*, or the padding and the hash.

For data that is not whole in memory: [in several parts](../cryptography.md#data-in-several-parts).

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.Sign` |
| Request | `SignRequest` |
| Response | `SignResponse` |

<!-- /generated -->

## Basic example

Signs data with an RSA key. The server computes the SHA-256.

```go
func sign(ctx context.Context, client *kmipkit.Client, privateKey kmipkit.ID, data []byte) ([]byte, error) {
	signed, err := client.Sign(ctx, kmipkit.NewSignRequest(privateKey, data,
		kmipkit.CryptographicParameters{
			DigitalSignatureAlgorithm: kmipkit.DigitalSignatureAlgorithmSHA256WithRSAEncryption,
		}))
	if err != nil {
		return nil, err
	}
	return signed.SignatureData, nil
}
```

## Advanced example

A large file: the program computes the digest and sends only that. The
signature is RSA-PSS. The digest goes in *Digested Data*, so that the
server does not hash it again.

```go
func signFile(ctx context.Context, client *kmipkit.Client, privateKey kmipkit.ID, path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	digest := sha256.New()
	if _, err := io.Copy(digest, file); err != nil {
		return nil, err
	}

	saltLength := int32(32) // that of the digest
	signed, err := client.Sign(ctx, &kmipkit.SignRequest{
		UniqueIdentifier: privateKey,
		DigestedData:     digest.Sum(nil), // in place of Data
		CryptographicParameters: kmipkit.CryptographicParameters{
			CryptographicAlgorithm:        kmipkit.CryptographicAlgorithmRSA,
			PaddingMethod:                 kmipkit.PaddingMethodPSS,
			HashingAlgorithm:              kmipkit.HashingAlgorithmSHA256, // the one of the digest
			SaltLength:                    &saltLength,
			MaskGenerator:                 kmipkit.MaskGeneratorMGF1,
			MaskGeneratorHashingAlgorithm: kmipkit.HashingAlgorithmSHA256,
		}.Item(),
	})
	if err != nil {
		return nil, fmt.Errorf("sign %s: %w", path, err)
	}
	return signed.SignatureData, nil
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the key. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `CryptographicParameters` | `*Item` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. An item with tag `TagCryptographicParameters`. |
| `Data` | `OperationData` | *Data* to sign. |
| `DigestedData` | `[]byte` | *Digested Data*: the digest of the data, instead of the data. |
| `CorrelationValue` | `[]byte` | *Correlation Value*: continues the multi-part operation that returned this value. |
| `InitIndicator` | `*bool` | *Init Indicator*: this is the first request of a multi-part operation. |
| `FinalIndicator` | `*bool` | *Final Indicator*: this is the last request of a multi-part operation. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the key used. Absent if the request asked for an ephemeral result. |
| `SignatureData` | `[]byte` | *Signature Data*: the signature. |
| `CorrelationValue` | `[]byte` | *Correlation Value*: to give in the next request of a multi-part operation. |

## What can go wrong

- **The key is not Active**, or its *Cryptographic Usage Mask* does not have *Sign*.
- **Data and digest are different fields**: a digest given as data is hashed again, and the signature is valid for something else.
- **PSS with only its padding and its hash**: KMIP then has SHA-1 for the mask and a salt of 64 bytes, and most programs expect the hash of the data and a salt as long as its digest. Say the *Mask Generator*, the *Mask Generator Hashing Algorithm* and the *Salt Length* too.
- **The verifier uses other parameters**: PSS and PKCS#1 v1.5 do not verify each other. Say which one in the request.

## Related

[Signature Verify](signature-verify.md), [Create Key Pair](create-key-pair.md), [Hash](hash.md), [Certify](certify.md).

<!-- /generated -->
