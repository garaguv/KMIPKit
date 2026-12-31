# Decrypt (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

It takes the ciphertext and what *Encrypt* gave with it: the same
*Cryptographic Parameters*, the IV and, with an authenticated mode, the
tag and the additional data.

> [!WARNING]
> **Plaintext that comes before the end is not verified.** With the data in
> several requests, a server may give plaintext before it looks at the tag.
> Keep it apart: do not show it, run it or act on it until the last answer
> ends well, and delete all of it if that one is refused. Without a tag (CBC,
> CTR) nothing ever says that the plaintext is right: have the data
> authenticated in another way.

For data that is not whole in memory: [in several parts](../cryptography.md#data-in-several-parts).

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.Decrypt` |
| Request | `DecryptRequest` |
| Response | `DecryptResponse` |

<!-- /generated -->

## Basic example

Decrypts what [Encrypt](encrypt.md#basic-example) gave: the ciphertext,
its IV and its tag, with the same parameters.

```go
func decrypt(
	ctx context.Context, client *kmipkit.Client, key kmipkit.ID, ciphertext, iv, tag []byte,
) (kmipkit.Secret, error) {
	ivLength := int32(96) // in bits
	tagLength := int32(16) // bytes
	decrypted, err := client.Decrypt(ctx, kmipkit.NewDecryptRequest(key, ciphertext,
		kmipkit.CryptographicParameters{
			BlockCipherMode: kmipkit.BlockCipherModeGCM,
			IVLength:       &ivLength,
			TagLength:       &tagLength,
		},
		kmipkit.WithIV(iv),
		kmipkit.WithTag(tag)))
	if err != nil {
		return nil, err
	}
	decrypted.ResponseInfo.Wipe() // the message as it arrived has the plaintext too
	return decrypted.Data, nil    // the caller erases it: Wipe()
}
```

## Advanced example

A record encrypted with additional data: here the number of the customer,
which is not secret but must not be changed. If the record was moved to
another customer, or altered, the server refuses it, and the program must
treat that apart from a server that does not answer.

```go
var errAltered = errors.New("the record was altered or is another customer's")

func decryptRecord(
	ctx context.Context, client *kmipkit.Client, key kmipkit.ID, customer string, ciphertext, iv, tag []byte,
) (kmipkit.Secret, error) {
	ivLength := int32(96) // in bits
	tagLength := int32(16) // bytes
	decrypted, err := client.Decrypt(ctx, kmipkit.NewDecryptRequest(key, ciphertext,
		kmipkit.CryptographicParameters{
			BlockCipherMode: kmipkit.BlockCipherModeGCM,
			IVLength:       &ivLength,
			TagLength:       &tagLength,
		},
		kmipkit.WithIV(iv),
		// The same bytes that were given to Encrypt.
		kmipkit.WithAdditionalData([]byte(customer)),
		kmipkit.WithTag(tag)))
	var failure *kmipkit.Error
	if errors.As(err, &failure) && failure.ResultReason == kmipkit.ResultReasonCryptographicFailure {
		return nil, fmt.Errorf("%w: %v", errAltered, err)
	}
	if err != nil {
		return nil, err // the key, the permissions or the connection
	}
	decrypted.ResponseInfo.Wipe() // the message as it arrived
	return decrypted.Data, nil
}
```

KMIP does not say which *Result Reason* this gets, of those it gives
*Decrypt* (*Cryptographic Failure* is one, and the one Eviden KMS 5.30.0, formerly Cosmian KMS,
gives for other additional data). See which one your server gives before
relying on it: with another, `decryptRecord` returns the server's error as
it is. Whatever the *Result Reason* is, there is no data to use.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the key. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `CryptographicParameters` | `*Item` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. An item with tag `TagCryptographicParameters`. |
| `Data` | `OperationData` | *Data* to decrypt. |
| `IVCounterNonce` | `[]byte` | *IV/Counter/Nonce* used to encrypt. |
| `CorrelationValue` | `[]byte` | *Correlation Value*: continues the multi-part operation that returned this value. |
| `InitIndicator` | `*bool` | *Init Indicator*: this is the first request of a multi-part operation. |
| `FinalIndicator` | `*bool` | *Final Indicator*: this is the last request of a multi-part operation. |
| `AuthenticatedEncryptionAdditionalData` | `[]byte` | *Authenticated Encryption Additional Data* given when encrypting (AEAD modes). |
| `AuthenticatedEncryptionTag` | `[]byte` | *Authenticated Encryption Tag* returned when encrypting (AEAD modes). |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the key used. Absent if the request asked for an ephemeral result. |
| `Data` | `Secret` | *Data*: the plaintext. |
| `CorrelationValue` | `[]byte` | *Correlation Value*: to give in the next request of a multi-part operation. |

## What can go wrong

- **The parameters are not those it was encrypted with**: with an authenticated mode the server refuses; with another, the result may be nonsense without an error.
- **The *Cryptographic Usage Mask* does not have *Decrypt***.
- **The key was replaced by *Re-key***: the data is still under the old one.

## Related

[Encrypt](encrypt.md), [Get](get.md), [Re-key](re-key.md).

<!-- /generated -->
