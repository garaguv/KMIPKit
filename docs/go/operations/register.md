# Register (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

For a key, a certificate, a secret or any other object made elsewhere:
the request has the object itself and its attributes, and the answer its
*Unique Identifier*. From then on it is an object of the server like one
made by *Create*.

The server gives the identifier. To keep the one the object had in
another server, with every attribute as it was, use *Import*.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.Register` |
| Request | `RegisterRequest` |
| Response | `RegisterResponse` |

<!-- /generated -->

## Basic example

An AES key of 32 bytes that the program already has.

```go
func registerKey(ctx context.Context, client *kmipkit.Client, material kmipkit.Secret) (kmipkit.ID, error) {
	bits := int32(256)
	key := kmipkit.SymmetricKey{KeyBlock: kmipkit.KeyBlock{
		KeyFormatType:          kmipkit.KeyFormatTypeRaw,
		KeyMaterial:            material,
		CryptographicAlgorithm: kmipkit.CryptographicAlgorithmAES,
		CryptographicLength:    &bits,
	}}
	request := kmipkit.NewRegisterRequest(key,
		kmipkit.WithName("payments"),
		kmipkit.WithUsage(kmipkit.CryptographicUsageMaskEncrypt|kmipkit.CryptographicUsageMaskDecrypt))
	defer request.Object.Wipe() // it has a copy of the key
	registered, err := client.Register(ctx, request)
	if err != nil {
		return kmipkit.ID{}, err
	}
	fmt.Println("stored as", registered.UniqueIdentifier)
	return registered.UniqueIdentifier, nil
}
```

`material` is still the program's: call `material.Wipe()` when it is no
longer needed.

## Advanced example

A certificate read from a file in DER. It is parsed first, so that a wrong
file is found before it is stored, and its common name is the *Name* of the
object.

```go
func registerCertificate(ctx context.Context, client *kmipkit.Client, path string) (kmipkit.ID, error) {
	der, err := os.ReadFile(path)
	if err != nil {
		return kmipkit.ID{}, err
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		return kmipkit.ID{}, fmt.Errorf("%s: %w", path, err)
	}
	if time.Now().After(certificate.NotAfter) {
		return kmipkit.ID{}, fmt.Errorf("%s expired on %s", path, certificate.NotAfter.Format(time.DateOnly))
	}
	object := kmipkit.Certificate{
		CertificateType:  kmipkit.CertificateTypeX509,
		CertificateValue: der,
	}
	registered, err := client.Register(ctx, kmipkit.NewRegisterRequest(object,
		kmipkit.WithName(certificate.Subject.CommonName),
		kmipkit.WithUsage(kmipkit.CryptographicUsageMaskVerify)))
	if err != nil {
		return kmipkit.ID{}, err
	}
	return registered.UniqueIdentifier, nil
}
```

A private key is stored in the same way, with `kmipkit.PrivateKey` and
`KeyFormatTypePKCS8`
([the other objects](../keys.md#storing-a-key-you-have-register)).

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `ObjectType` | `ObjectType` | **Required.** *Object Type* of the object. Values of `ObjectType`. |
| `Attributes` | `*Attributes` | *Attributes* to give the object. |
| `Object` | `*Item` | **Required.** The object. An item whose tag is the type of the object. |
| `ProtectionStorageMasks` | `[]ProtectionStorageMask` | *Protection Storage Masks*: the acceptable ways of protecting the object in storage, any of which the server may use. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the object registered. |

## What can go wrong

- **The object and its attributes disagree**: the algorithm and the length are in the object and in the attributes, and they have to be the same.
- **The key crosses the network**, protected by TLS alone. To protect it further, register it wrapped by a key both ends have.
- **The type is refused**: not every server stores every object type, or every *Key Format Type* (Eviden KMS 5.30.0, formerly Cosmian KMS, stores no *Certificate Request*). *Query* says which types it has.

## Related

[Import](import.md), [Get](get.md), [Create](create.md), [Activate](activate.md).

<!-- /generated -->
