# Decapsulate (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

With the private key and what *Encapsulate* gave to send, the server
recovers the shared secret and keeps it as an object, whose identifier
it answers with. It is new in KMIP 3.0.

| | |
|---|---|
| KMIP | 3.0 |
| Call | `client.Decapsulate` |
| Request | `DecapsulateRequest` |
| Response | `DecapsulateResponse` |

<!-- /generated -->

## Basic example

Recovers the secret from what the other end sent.

```go
func decapsulate(
	ctx context.Context, client *kmipkit.Client, privateKey kmipkit.ID, received []byte,
) (kmipkit.ID, error) {
	recovered, err := client.Decapsulate(ctx, &kmipkit.DecapsulateRequest{
		UniqueIdentifier: privateKey,
		CryptographicParameters: kmipkit.CryptographicParameters{
			KEMAlgorithm: kmipkit.KEMAlgorithmMLKEM,
		}.Item(),
		Data: received, // what Encapsulate gave to send
	})
	if err != nil {
		return kmipkit.ID{}, err
	}
	fmt.Println("the secret is here as", recovered.UniqueIdentifier)
	return recovered.UniqueIdentifier, nil
}
```

## Advanced example

Turns the secret into an AES key for the session, without any of them
leaving the server. The other end does the same with its secret and gets
the same key. The attributes of the request make the secret usable for
that and for nothing else.

```go
func sessionKey(
	ctx context.Context, client *kmipkit.Client, privateKey kmipkit.ID, received []byte, session string,
) (kmipkit.ID, error) {
	recovered, err := client.Decapsulate(ctx, &kmipkit.DecapsulateRequest{
		UniqueIdentifier:        privateKey,
		CryptographicParameters: kmipkit.CryptographicParameters{KEMAlgorithm: kmipkit.KEMAlgorithmMLKEM}.Item(),
		Data:                    received,
		Attributes: kmipkit.NewAttributes().
			AddDateTime(kmipkit.TagActivationDate, time.Now()).
			Add(kmipkit.Mask(kmipkit.TagCryptographicUsageMask, kmipkit.CryptographicUsageMaskDeriveKey)),
	})
	if err != nil {
		return kmipkit.ID{}, err
	}
	derived, err := client.DeriveKey(ctx, &kmipkit.DeriveKeyRequest{
		ObjectType:        kmipkit.ObjectTypeSymmetricKey,
		UniqueIdentifiers: []kmipkit.ID{recovered.UniqueIdentifier},
		DerivationMethod:  kmipkit.DerivationMethodHKDF,
		DerivationParameters: kmipkit.Structure(kmipkit.TagDerivationParameters,
			kmipkit.CryptographicParameters{HashingAlgorithm: kmipkit.HashingAlgorithmSHA256}.Item(),
			// Both ends have to write the same here.
			kmipkit.Bytes(kmipkit.TagDerivationData, []byte("session "+session))),
		Attributes: kmipkit.NewAttributes().
			Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES)).
			AddInteger(kmipkit.TagCryptographicLength, 256).
			AddDateTime(kmipkit.TagActivationDate, time.Now()).
			Add(kmipkit.Mask(kmipkit.TagCryptographicUsageMask,
				kmipkit.CryptographicUsageMaskEncrypt|kmipkit.CryptographicUsageMaskDecrypt)),
	})
	if err != nil {
		return kmipkit.ID{}, err
	}
	return derived.UniqueIdentifier, nil
}
```

Nothing has confirmed yet that the other end has the same key: the first
message that decrypts with AES-GCM does, or a MAC
([the whole exchange](encapsulate.md#advanced-example)).

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | **Required.** *Unique Identifier* of the private key. |
| `CryptographicParameters` | `*Item` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. An item with tag `TagCryptographicParameters`. |
| `Data` | `Secret` | **Required.** *Data*: the encapsulated secret received from the peer. |
| `Attributes` | `*Attributes` | *Attributes* of the new secret. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the new secret data. |

## What can go wrong

- **The connection is in 2.0 or 2.1**: the library refuses it before sending anything.
- **An encapsulation for another key may give no error**: ML-KEM answers with a secret that is not the same. Confirm it with the other end, with a *MAC* for example.

## Related

[Encapsulate](encapsulate.md), [Create Key Pair](create-key-pair.md), [Derive Key](derive-key.md).

<!-- /generated -->
