# The keys of tapes, in Go

From 1.6.0 on. What each attribute is for, what the profile gives as limits and what is left to
your program are on the [page for every language](../tape.md).

There are three functions. They ask nothing of the KMS: two of them give a list of attributes, to
which the program adds the rest of the request. To make the key:

```go
// The KAD is what the program writes on the tape: in LTO-6, at most 32 bytes that the drive does not
// authenticate, and 60 that it does. Here there are none of these.
func createForTape(ctx context.Context, client *kmipkit.Client, kad []byte, barcode string) (kmipkit.ID, error) {
	attributes, err := kmipkit.TapeAttributesToCreate(kmipkit.TapeFormatLTO6, kad, nil, barcode)
	if err != nil {
		return kmipkit.ID{}, err
	}
	created, err := client.Create(ctx, &kmipkit.CreateRequest{
		ObjectType: kmipkit.ObjectTypeSymmetricKey,
		Attributes: attributes.
			Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES)).
			AddInteger(kmipkit.TagCryptographicLength, 256).
			AddUsage(kmipkit.CryptographicUsageMaskEncrypt | kmipkit.CryptographicUsageMaskDecrypt),
	})
	if err != nil {
		return kmipkit.ID{}, err
	}
	return created.UniqueIdentifier, nil
}
```

When the tape is back in the drive, its KAD finds the key:

```go
func keyOfTape(ctx context.Context, client *kmipkit.Client, kad []byte) (kmipkit.ID, error) {
	attributes, err := kmipkit.TapeAttributesToLocate(kmipkit.TapeFormatLTO6, kad, nil)
	if err != nil {
		return kmipkit.ID{}, err
	}
	found, err := client.Locate(ctx, &kmipkit.LocateRequest{Attributes: attributes})
	if err != nil {
		return kmipkit.ID{}, err
	}
	if len(found.UniqueIdentifiers) != 1 {
		return kmipkit.ID{}, fmt.Errorf("%d keys for this tape", len(found.UniqueIdentifiers))
	}
	return found.UniqueIdentifiers[0], nil
}
```

**Look at the error before you send**: the attributes are nil then, and a *Locate* without
attributes finds every key.

| Function | What it gives |
|---|---|
| `TapeAttributesToCreate(format, unauthenticatedKAD, authenticatedKAD, barcode)` | The *Alternative Name* and the *Application Specific Information* |
| `TapeAttributesToLocate(format, unauthenticatedKAD, authenticatedKAD)` | Only the second |
| `TapeKeyIdentifier(format, unauthenticatedKAD, authenticatedKAD)` | The text that the second has: for a log, or for the table of tapes of the program |

`TapeFormat` is `TapeFormatLTO`, `TapeFormatLTO4`, `TapeFormatLTO5`, `TapeFormatLTO6` or
`TapeFormatLTO7` ([the formats](../tape.md#the-formats)). There is no default: 0 is refused. A nil
KAD is an empty one.

| `Kind` of the error | What happened |
|---|---|
| `StatusInvalidArgument` | A KAD is longer than its format allows, both are empty, or the barcode is. The message says which. Nothing was sent |

[The example](../../bindings/go/examples/tape/main.go) makes the key of a tape and finds it:

```sh
cd bindings/go && go run ./examples/tape
```
