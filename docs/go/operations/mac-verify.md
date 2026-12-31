# MAC Verify (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

As *Signature Verify*, the answer has a *Validity Indicator* that says
whether the code is valid, and the operation succeeds in both cases.

For data that is not whole in memory: [in several parts](../cryptography.md#data-in-several-parts).

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.MACVerify` |
| Request | `MACVerifyRequest` |
| Response | `MACVerifyResponse` |

<!-- /generated -->

## Basic example

Checks a code. The result is the *Validity Indicator*, not the absence of
an error.

```go
func isAuthentic(ctx context.Context, client *kmipkit.Client, key kmipkit.ID, data, code []byte) (bool, error) {
	verified, err := client.MACVerify(ctx, kmipkit.NewMACVerifyRequest(key, data, code,
		kmipkit.CryptographicParameters{
			CryptographicAlgorithm: kmipkit.CryptographicAlgorithmHMACSHA256,
		}))
	if err != nil {
		return false, err
	}
	return verified.ValidityIndicator == kmipkit.ValidityIndicatorValid, nil
}
```

## Advanced example

A token that comes from outside: the data followed by its code. It is
accepted only if the server says that it is valid. Any doubt, such as a
short token, an unknown result or no answer, is a refusal.

```go
// openToken returns the data of a token, or an error. It never returns
// data that was not verified.
func openToken(ctx context.Context, client *kmipkit.Client, key kmipkit.ID, token []byte) ([]byte, error) {
	const codeLength = 32 // HMAC-SHA256
	if len(token) <= codeLength {
		return nil, errors.New("the token is too short")
	}
	data, code := token[:len(token)-codeLength], token[len(token)-codeLength:]
	// The algorithm is fixed here: never take it from the token.
	verified, err := client.MACVerify(ctx, kmipkit.NewMACVerifyRequest(key, data, code,
		kmipkit.CryptographicParameters{
			CryptographicAlgorithm: kmipkit.CryptographicAlgorithmHMACSHA256,
		}))
	if err != nil {
		return nil, fmt.Errorf("token not accepted: %w", err)
	}
	if verified.ValidityIndicator != kmipkit.ValidityIndicatorValid {
		return nil, fmt.Errorf("token not accepted: %v", verified.ValidityIndicator)
	}
	return data, nil
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the key. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `CryptographicParameters` | `*Item` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. An item with tag `TagCryptographicParameters`. |
| `Data` | `OperationData` | *Data* that was authenticated. |
| `MACData` | `[]byte` | *MAC Data*: the code to verify. |
| `CorrelationValue` | `[]byte` | *Correlation Value*: continues the multi-part operation that returned this value. |
| `InitIndicator` | `*bool` | *Init Indicator*: this is the first request of a multi-part operation. |
| `FinalIndicator` | `*bool` | *Final Indicator*: this is the last request of a multi-part operation. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the key used. Absent if the request asked for an ephemeral result. |
| `ValidityIndicator` | `ValidityIndicator` | *Validity Indicator*: valid, invalid or unknown. Values of `ValidityIndicator`; 0 if absent. |
| `CorrelationValue` | `[]byte` | *Correlation Value*: to give in the next request of a multi-part operation. |

## What can go wrong

- **Looking only at whether the call failed**: an invalid code is a successful answer that says *Invalid*.
- **The key's *Cryptographic Usage Mask* does not have *MAC Verify***.

## Related

[MAC](mac.md), [Signature Verify](signature-verify.md).

<!-- /generated -->
