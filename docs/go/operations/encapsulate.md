# Encapsulate (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

The key agreement of ML-KEM and other key encapsulation mechanisms. With
a public key, the server makes a shared secret and an *encapsulation* of
it. The encapsulation is sent to the holder of the private key, who
recovers the same secret with *Decapsulate*.

It is new in KMIP 3.0.

| | |
|---|---|
| KMIP | 3.0 |
| Call | `client.Encapsulate` |
| Request | `EncapsulateRequest` |
| Response | `EncapsulateResponse` |

<!-- /generated -->

## Basic example

With an ML-KEM public key. The server keeps the shared secret, and the
program sends the encapsulation to the holder of the private key.

```go
func encapsulate(
	ctx context.Context, client *kmipkit.Client, publicKey kmipkit.ID,
) (secret kmipkit.ID, toSend []byte, err error) {
	made, err := client.Encapsulate(ctx, &kmipkit.EncapsulateRequest{
		UniqueIdentifier: publicKey,
		CryptographicParameters: kmipkit.CryptographicParameters{
			KEMAlgorithm: kmipkit.KEMAlgorithmMLKEM,
		}.Item(),
	})
	if err != nil {
		return kmipkit.ID{}, nil, err
	}
	fmt.Println("the secret stays here as", made.UniqueIdentifier)
	return made.UniqueIdentifier, made.Data, nil
}
```

## Advanced example

The whole exchange between two ends, each with its own client. ML-KEM gives
no error when the two secrets differ, so the sender also sends a MAC made
with the secret, and the receiver accepts the secret only if it verifies
that MAC.

```go
var mlkem = kmipkit.CryptographicParameters{KEMAlgorithm: kmipkit.KEMAlgorithmMLKEM}.Item()
var hmac = kmipkit.CryptographicParameters{CryptographicAlgorithm: kmipkit.CryptographicAlgorithmHMACSHA256}.Item()

// secretFor is what the shared secret may do: make or verify a MAC, and
// give keys with Derive Key. It is Active at once.
func secretFor(mac kmipkit.CryptographicUsageMask) *kmipkit.Attributes {
	return kmipkit.NewAttributes().
		AddDateTime(kmipkit.TagActivationDate, time.Now()).
		Add(kmipkit.Mask(kmipkit.TagCryptographicUsageMask, mac|kmipkit.CryptographicUsageMaskDeriveKey))
}

// offer is the sender: encapsulation and proof go to the other end.
func offer(
	ctx context.Context, sender *kmipkit.Client, publicKey kmipkit.ID,
) (secret kmipkit.ID, encapsulation, proof []byte, err error) {
	made, err := sender.Encapsulate(ctx, &kmipkit.EncapsulateRequest{UniqueIdentifier: publicKey,
		CryptographicParameters: mlkem, Attributes: secretFor(kmipkit.CryptographicUsageMaskMACGenerate)})
	if err != nil {
		return kmipkit.ID{}, nil, nil, err
	}
	mac, err := sender.MAC(ctx, kmipkit.NewMACRequest(made.UniqueIdentifier, made.Data, kmipkit.WithParameters(hmac)))
	if err != nil {
		return kmipkit.ID{}, nil, nil, err
	}
	return made.UniqueIdentifier, made.Data, mac.MACData, nil
}

// accept is the receiver, which has the private key.
func accept(
	ctx context.Context, receiver *kmipkit.Client, privateKey kmipkit.ID, encapsulation, proof []byte,
) (kmipkit.ID, error) {
	got, err := receiver.Decapsulate(ctx, &kmipkit.DecapsulateRequest{UniqueIdentifier: privateKey,
		CryptographicParameters: mlkem, Data: encapsulation,
		Attributes: secretFor(kmipkit.CryptographicUsageMaskMACVerify)})
	if err != nil {
		return kmipkit.ID{}, err
	}
	checked, err := receiver.MACVerify(ctx, kmipkit.NewMACVerifyRequest(got.UniqueIdentifier, encapsulation, proof,
		kmipkit.WithParameters(hmac)))
	if err != nil {
		return kmipkit.ID{}, err
	}
	if checked.ValidityIndicator != kmipkit.ValidityIndicatorValid {
		return kmipkit.ID{}, errors.New("the two ends do not have the same secret")
	}
	return got.UniqueIdentifier, nil
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | **Required.** *Unique Identifier* of the public key to encapsulate for. |
| `CryptographicParameters` | `*Item` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. An item with tag `TagCryptographicParameters`. |
| `Attributes` | `*Attributes` | *Attributes* of the new secret. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the new secret data. |
| `Data` | `Secret` | *Data*: the encapsulated secret, to send to the peer. |

## What can go wrong

- **The connection is in 2.0 or 2.1**: the library refuses it before sending anything.
- **The key is not one for encapsulation**: ML-KEM keys are. With RSA, the server has to support RSASVE.
- **The secret is not the encapsulation**: the first one is kept, the second one is sent.

## Related

[Decapsulate](decapsulate.md), [Create Key Pair](create-key-pair.md), [Derive Key](derive-key.md).

<!-- /generated -->
