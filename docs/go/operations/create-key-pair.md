# Create Key Pair (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

The server generates a key pair, stores both keys as two objects and
answers with both identifiers. Each key has a *Link* to the other.

Attributes are given for both at once (*Common Attributes*) or for each
one: the *Cryptographic Usage Mask* is usually different (*Sign* for the
private key, *Verify* for the public one), and what is given for one key
wins over what is common.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.CreateKeyPair` |
| Request | `CreateKeyPairRequest` |
| Response | `CreateKeyPairResponse` |

<!-- /generated -->

## Basic example

An RSA pair of 3072 bits: the private key signs and the public key
verifies.

```go
func createSigningPair(ctx context.Context, client *kmipkit.Client) (private, public kmipkit.ID, err error) {
	request, err := kmipkit.NewCreateKeyPairRequest(kmipkit.CryptographicAlgorithmRSA, 3072, kmipkit.KeyPurposeSign)
	if err != nil {
		return kmipkit.ID{}, kmipkit.ID{}, err
	}
	pair, err := client.CreateKeyPair(ctx, request)
	if err != nil {
		return kmipkit.ID{}, kmipkit.ID{}, err
	}
	fmt.Println("private key:", pair.PrivateKeyUniqueIdentifier)
	fmt.Println("public key:", pair.PublicKeyUniqueIdentifier)
	return pair.PrivateKeyUniqueIdentifier, pair.PublicKeyUniqueIdentifier, nil
}
```

`CreateECKeyPair` and others like it say the usage by what the key is for, and
`kmipkit.WithActive()` makes it *Active* in the same request: [keys made for
one thing](../keys.md#keys-made-for-one-thing).

## Advanced example

An elliptic curve pair. The curve goes in the *Cryptographic Domain
Parameters*, and each key gets a name of its own, for servers where a name
belongs to one object. Both keys are activated, so that they can be used.

```go
func createP256Pair(
	ctx context.Context, client *kmipkit.Client, name string,
) (private, public kmipkit.ID, err error) {
	curve := kmipkit.CryptographicDomainParameters{RecommendedCurve: kmipkit.RecommendedCurveP256}
	request, err := kmipkit.NewCreateKeyPairRequest(kmipkit.CryptographicAlgorithmECDSA, 256, kmipkit.KeyPurposeSign,
		kmipkit.WithAttribute(curve),
		kmipkit.WithKeyPairName(name+"-private", name+"-public"))
	if err != nil {
		return kmipkit.ID{}, kmipkit.ID{}, err
	}
	pair, err := client.CreateKeyPair(ctx, request)
	if err != nil {
		return kmipkit.ID{}, kmipkit.ID{}, err
	}
	private, public = pair.PrivateKeyUniqueIdentifier, pair.PublicKeyUniqueIdentifier
	for _, key := range []kmipkit.ID{private, public} {
		if _, err := client.Activate(ctx, kmipkit.NewActivateRequest(key)); err != nil {
			// The pair exists: its identifiers are returned with the error.
			return private, public, fmt.Errorf("activate %v: %w", key, err)
		}
	}
	return private, public, nil
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `CommonAttributes` | `*Attributes` | *Common Attributes*: for both keys. |
| `PrivateKeyAttributes` | `*Attributes` | *Private Key Attributes*. |
| `PublicKeyAttributes` | `*Attributes` | *Public Key Attributes*. |
| `CommonProtectionStorageMasks` | `[]ProtectionStorageMask` | *Common Protection Storage Masks*: acceptable storage protections for both keys. |
| `PrivateProtectionStorageMasks` | `[]ProtectionStorageMask` | *Private Protection Storage Masks*. |
| `PublicProtectionStorageMasks` | `[]ProtectionStorageMask` | *Public Protection Storage Masks*. |
| `Seed` | `Secret` | *Seed* to generate the keys from, for algorithms that allow it. KMIP 3.0. |

## The response

| Field | Type | What it is |
|---|---|---|
| `PrivateKeyUniqueIdentifier` | `ID` | *Private Key Unique Identifier* of the new private key. |
| `PublicKeyUniqueIdentifier` | `ID` | *Public Key Unique Identifier* of the new public key. |

## What can go wrong

- **A mask that asks too much**: a private key that signs and a public key that verifies each have their own *Cryptographic Usage Mask*: one mask for both asks each key for what the other does.
- **An elliptic curve is missing**: with EC keys, give the *Recommended Curve* in the *Cryptographic Domain Parameters*. Eviden KMS (formerly Cosmian KMS) 5.30.0 gives an X25519 key for EC with the length 256 and no curve.
- **Neither key can be used yet**: both are made Pre-Active, and each is activated on its own.

## Related

[Activate](activate.md), [Sign](sign.md), [Signature Verify](signature-verify.md), [Certify](certify.md), [Re-key Key Pair](re-key-key-pair.md).

<!-- /generated -->
