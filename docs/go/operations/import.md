# Import (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

The other half of *Export*. The object is stored under the *Unique
Identifier* the request gives, and every attribute has the value given,
also those only a server sets in any other case (dates, state).

With *Replace Existing* an object with the same identifier is replaced;
without it, the server refuses if there is one.

> [!WARNING]
> **With *Replace Existing* the object that was there is lost**, its key with it.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.Import` |
| Request | `ImportRequest` |
| Response | `ImportResponse` |

<!-- /generated -->

## Basic example

Copies a key from one server to another, with its identifier and its
attributes. `source` and `target` are two clients.

```go
func copyKey(ctx context.Context, source, target *kmipkit.Client, key kmipkit.ID) error {
	exported, err := source.Export(ctx, &kmipkit.ExportRequest{UniqueIdentifier: key})
	if err != nil {
		return err
	}
	defer exported.Wipe() // it holds the key
	imported, err := target.Import(ctx, &kmipkit.ImportRequest{
		UniqueIdentifier: exported.UniqueIdentifier,
		ObjectType:       exported.ObjectType,
		Attributes:       exported.Attributes,
		Object:           exported.Object,
	})
	if err != nil {
		return err
	}
	fmt.Println("imported:", imported.UniqueIdentifier)
	return nil
}
```

## Advanced example

An object that may be there already, as when a copy is repeated. The first
request does not replace anything. If the server says that the object
exists, the program decides whether to send *Replace Existing*.

```go
// importOrReplace tells whether it replaced an object that was there.
func importOrReplace(
	ctx context.Context, target *kmipkit.Client, exported *kmipkit.ExportResponse, overwrite bool,
) (replaced bool, err error) {
	request := &kmipkit.ImportRequest{
		UniqueIdentifier: exported.UniqueIdentifier,
		ObjectType:       exported.ObjectType,
		Object:           exported.Object,
		Attributes:       kmipkit.NewAttributes(),
	}
	// Only what describes the object: a Link, for example, names objects
	// of the first server.
	for _, tag := range []kmipkit.Tag{
		kmipkit.TagCryptographicAlgorithm, kmipkit.TagCryptographicLength,
		kmipkit.TagCryptographicUsageMask, kmipkit.TagName,
		kmipkit.TagState, kmipkit.TagActivationDate,
	} {
		request.Attributes.Add(exported.Attributes.All(tag)...)
	}

	_, err = target.Import(ctx, request)
	var failure *kmipkit.Error
	if !errors.As(err, &failure) || failure.ResultReason != kmipkit.ResultReasonObjectAlreadyExists {
		return false, err // nil if it was imported
	}
	if !overwrite {
		return false, fmt.Errorf("%v is already in the server: %w", exported.UniqueIdentifier, err)
	}
	request.ReplaceExisting = &overwrite
	if _, err := target.Import(ctx, request); err != nil {
		return false, err
	}
	return true, nil
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | **Required.** *Unique Identifier* the object must have. |
| `ObjectType` | `ObjectType` | **Required.** *Object Type* of the object. Values of `ObjectType`. |
| `ReplaceExisting` | `*bool` | *Replace Existing*: replace an object with the same identifier, if there is one, instead of failing. |
| `KeyWrapType` | `KeyWrapType` | *Key Wrap Type*: if the key is wrapped, whether the server stores it as it is or unwraps it first. Required then, and refused with any other object, before anything is sent. Values of `KeyWrapType`; 0 if absent. |
| `Attributes` | `*Attributes` | *Attributes* of the object: all of them, as exported. |
| `Object` | `*Item` | **Required.** The object. An item whose tag is the type of the object. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the object imported. |

## What can go wrong

- **The object already exists**: *Replace Existing* was not given, or the server does not allow it.
- **The state comes with it**: an object exported Active is Active here at once. One exported Destroyed has no key.

## Related

[Export](export.md), [Register](register.md), [Get](get.md).

<!-- /generated -->
