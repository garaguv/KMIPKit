# Create (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

The server generates a symmetric key or a *Secret Data*, stores it and
answers with its *Unique Identifier*. The key never has to leave the
server: what is used afterwards is the identifier.

The attributes say what is made (*Cryptographic Algorithm*,
*Cryptographic Length*) and what it may be used for (*Cryptographic
Usage Mask*). A key is made in the state Pre-Active, unless the request
gives an *Activation Date* that has come; it has to be Active to be used.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.Create` |
| Request | `CreateRequest` |
| Response | `CreateResponse` |

<!-- /generated -->

## Basic example

An AES key of 256 bits with a name, that may encrypt and decrypt. The
program keeps its identifier.

```go
func createBackupKey(ctx context.Context, client *kmipkit.Client) (kmipkit.ID, error) {
	created, err := client.CreateAESKey(ctx, 256,
		kmipkit.WithName("backups"),
		kmipkit.WithUsage(kmipkit.CryptographicUsageMaskEncrypt|kmipkit.CryptographicUsageMaskDecrypt))
	if err != nil {
		return kmipkit.ID{}, err
	}
	fmt.Println("created:", created.UniqueIdentifier)
	return created.UniqueIdentifier, nil
}
```

`CreateAESKeyFor` and others like it say the usage by what the key is for, and
`kmipkit.WithActive()` makes it *Active* in the same request: [keys made for
one thing](../keys.md#keys-made-for-one-thing).

## Advanced example

A key that can be used at once and that never leaves the server in the
clear, for a program that does all its cryptography on the server. These
attributes have no shortcut of their own, so the request is written whole.

```go
func createKeyThatStays(ctx context.Context, client *kmipkit.Client, name string) (kmipkit.ID, error) {
	created, err := client.Create(ctx, &kmipkit.CreateRequest{
		ObjectType: kmipkit.ObjectTypeSymmetricKey,
		Attributes: kmipkit.NewAttributes().
			Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES)).
			AddInteger(kmipkit.TagCryptographicLength, 256).
			AddName(name, kmipkit.NameTypeUninterpretedTextString).
			Add(kmipkit.Mask(kmipkit.TagCryptographicUsageMask,
				kmipkit.CryptographicUsageMaskEncrypt|kmipkit.CryptographicUsageMaskDecrypt)).
			// A date that has come: the key is made Active.
			AddDateTime(kmipkit.TagActivationDate, time.Now()).
			// Sensitive: never given in the clear. Not extractable: not
			// given at all, not even wrapped.
			AddBoolean(kmipkit.TagSensitive, true).
			AddBoolean(kmipkit.TagExtractable, false),
	})
	if err != nil {
		return kmipkit.ID{}, err
	}

	read, err := client.GetAttributes(ctx, kmipkit.NewGetAttributesRequest(created.UniqueIdentifier,
		kmipkit.WithAttributeReference(kmipkit.TagState)))
	if err != nil {
		return created.UniqueIdentifier, err
	}
	if state, ok := read.Attributes.Get(kmipkit.TagState).AsEnumeration(); ok {
		fmt.Println(created.UniqueIdentifier, "is", kmipkit.State(state)) // Active
	}
	return created.UniqueIdentifier, nil
}
```

If the clock of the server is behind the one of the program, the date has
not come for the server and the key is Pre-Active for that time.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `ObjectType` | `ObjectType` | **Required.** *Object Type*: what to create. Values of `ObjectType`. |
| `Attributes` | `*Attributes` | *Attributes* of the new object (algorithm, length, usage, name...). |
| `ProtectionStorageMasks` | `[]ProtectionStorageMask` | *Protection Storage Masks*: the acceptable ways of protecting the object in storage, any of which the server may use. |

## The response

| Field | Type | What it is |
|---|---|---|
| `ObjectType` | `ObjectType` | *Object Type* of the object created. Values of `ObjectType`. |
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the object created. |

## What can go wrong

- **The key cannot be used**: it is still Pre-Active. Send *Activate*, or give an *Activation Date* when making it.
- **An operation with the key is refused**: its *Cryptographic Usage Mask* does not allow it. The mask is given when the key is made: KMIP does not let a client change it.
- **The server refuses the algorithm or the length.** Ask it what it supports with *Query*.
- **The name is taken**: KMIP wants each *Name* to be of one object in a server.

## Related

[Activate](activate.md), [Get](get.md), [Encrypt](encrypt.md), [Create Key Pair](create-key-pair.md), [Register](register.md).

<!-- /generated -->
