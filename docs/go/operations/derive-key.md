# Derive Key (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

The server computes a new key from one or more objects it holds, with a
*Derivation Method* (PBKDF2, HKDF, HMAC, a hash, encryption...), stores
it and answers with its identifier. Neither the base nor the result
leaves the server.

The same base and the same parameters give the same key, so the
parameters (salt, iterations, derivation data) are what to keep if it
has to be derived again.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.DeriveKey` |
| Request | `DeriveKeyRequest` |
| Response | `DeriveKeyResponse` |

<!-- /generated -->

## Basic example

An AES key from a password, with PBKDF2. The password is in the server as a
*Secret Data*, Active and with the usage *Derive Key*.

```go
func keyFromPassword(
	ctx context.Context, client *kmipkit.Client, password kmipkit.ID, salt []byte,
) (kmipkit.ID, error) {
	iterations := int32(600_000)
	how := kmipkit.DerivationParameters{
		CryptographicParameters: &kmipkit.CryptographicParameters{HashingAlgorithm: kmipkit.HashingAlgorithmSHA256},
		Salt:                    salt,
		IterationCount:          &iterations,
	}
	derived, err := client.DeriveKey(ctx, (&kmipkit.DeriveKeyRequest{
		ObjectType:        kmipkit.ObjectTypeSymmetricKey,
		UniqueIdentifiers: []kmipkit.ID{password},
		DerivationMethod:  kmipkit.DerivationMethodPBKDF2,
		Attributes: kmipkit.NewAttributes().
			Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES)).
			AddInteger(kmipkit.TagCryptographicLength, 256).
			Add(kmipkit.Mask(kmipkit.TagCryptographicUsageMask,
				kmipkit.CryptographicUsageMaskEncrypt|kmipkit.CryptographicUsageMaskDecrypt)),
	}).WithDerivationParameters(how))
	if err != nil {
		return kmipkit.ID{}, err
	}
	fmt.Println("derived:", derived.UniqueIdentifier)
	return derived.UniqueIdentifier, nil
}
```

`salt` is at least 16 random bytes, made once and kept: it is not secret.
[Create](create.md) can also make the password.

## Advanced example

One key for each customer, all from one master key, with HKDF. The
identifier of the customer is the derivation data, so a key that is lost
can be made again, and what one customer's key protects is not readable
with another's.

```go
func customerKey(
	ctx context.Context, client *kmipkit.Client, master kmipkit.ID, customer string,
) (kmipkit.ID, error) {
	name := "customer-" + customer
	// The key may be there from an earlier run.
	found, err := client.Locate(ctx, kmipkit.NewLocateRequest(kmipkit.WithName(name)))
	if err != nil {
		return kmipkit.ID{}, err
	}
	if len(found.UniqueIdentifiers) > 0 {
		return found.UniqueIdentifiers[0], nil
	}

	how := kmipkit.DerivationParameters{
		CryptographicParameters: &kmipkit.CryptographicParameters{HashingAlgorithm: kmipkit.HashingAlgorithmSHA256},
		// What makes this key different from the others.
		DerivationData: []kmipkit.Secret{[]byte("files/v1/" + customer)},
	}
	derived, err := client.DeriveKey(ctx, (&kmipkit.DeriveKeyRequest{
		ObjectType:        kmipkit.ObjectTypeSymmetricKey,
		UniqueIdentifiers: []kmipkit.ID{master},
		DerivationMethod:  kmipkit.DerivationMethodHKDF,
		Attributes: kmipkit.NewAttributes().
			Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES)).
			AddInteger(kmipkit.TagCryptographicLength, 256).
			AddName(name, kmipkit.NameTypeUninterpretedTextString).
			AddDateTime(kmipkit.TagActivationDate, time.Now()).
			Add(kmipkit.Mask(kmipkit.TagCryptographicUsageMask,
				kmipkit.CryptographicUsageMaskEncrypt|kmipkit.CryptographicUsageMaskDecrypt)),
	}).WithDerivationParameters(how))
	if err != nil {
		return kmipkit.ID{}, err
	}
	return derived.UniqueIdentifier, nil
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `ObjectType` | `ObjectType` | **Required.** *Object Type* to create: a symmetric key or secret data. Values of `ObjectType`. |
| `UniqueIdentifiers` | `[]ID` | *Unique Identifier* of each object to derive from; at least one. |
| `DerivationMethod` | `DerivationMethod` | **Required.** *Derivation Method*. Values of `DerivationMethod`. |
| `DerivationParameters` | `*Item` | **Required.** *Derivation Parameters*. An item with tag `TagDerivationParameters`. |
| `Attributes` | `*Attributes` | *Attributes* of the new object; its length must be among them. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the new object. |

## What can go wrong

- **The base object is refused**: its *Cryptographic Usage Mask* does not have *Derive Key*.
- **The length is missing**: the attributes of the new object have to give its *Cryptographic Length*, and its algorithm if it is a symmetric key.
- **The method is not supported**: Eviden KMS (formerly Cosmian KMS) 5.30.0, Utimaco ESKM 8.54.9 and PQCToday KMIP 0.17.0 all have PBKDF2, HASH and HMAC; of the three, only Eviden KMS has HKDF.

## Related

[Create](create.md), [Encrypt](encrypt.md), [Hash](hash.md), [MAC](mac.md).

<!-- /generated -->
