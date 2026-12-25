# Locate (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

The server answers with the identifiers of the objects that have every
attribute given, the newest first. With no attributes, it answers with
every object this client may see.

Two values of the same date attribute are a range. A *Cryptographic
Usage Mask* matches the objects that have at least those uses.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.Locate` |
| Request | `LocateRequest` |
| Response | `LocateResponse` |

<!-- /generated -->

## Basic example

Finds a key by its name.

```go
func findByName(ctx context.Context, client *kmipkit.Client, name string) (kmipkit.ID, error) {
	found, err := client.Locate(ctx, kmipkit.NewLocateRequest(kmipkit.WithName(name)))
	if err != nil {
		return kmipkit.ID{}, err
	}
	if len(found.UniqueIdentifiers) == 0 {
		return kmipkit.ID{}, fmt.Errorf("no object is called %q", name)
	}
	return found.UniqueIdentifiers[0], nil // the newest, if there are several
}
```

## Advanced example

Every Active AES key made between two dates, for a report or a rotation.
There may be thousands, so they are asked for in pages.

```go
func activeAESKeysMadeBetween(
	ctx context.Context, client *kmipkit.Client, from, to time.Time,
) ([]kmipkit.ID, error) {
	const page = 200
	var keys []kmipkit.ID
	for {
		found, err := client.Locate(ctx, kmipkit.NewLocateRequest(
			kmipkit.WithMaximumItems(page),
			kmipkit.WithOffsetItems(int32(len(keys))),
			kmipkit.WithAttribute(kmipkit.Enumeration(kmipkit.TagObjectType, kmipkit.ObjectTypeSymmetricKey)),
			kmipkit.WithAttribute(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm,
				kmipkit.CryptographicAlgorithmAES)),
			kmipkit.WithAttribute(kmipkit.Enumeration(kmipkit.TagState, kmipkit.StateActive)),
			// The same date twice is a range, with both ends in it.
			kmipkit.WithAttribute(kmipkit.DateTime(kmipkit.TagInitialDate, from)),
			kmipkit.WithAttribute(kmipkit.DateTime(kmipkit.TagInitialDate, to))))
		if err != nil {
			return nil, err
		}
		if len(found.UniqueIdentifiers) == 0 {
			return keys, nil
		}
		keys = append(keys, found.UniqueIdentifiers...)
	}
}
```

The loop ends at an empty page, not at a short one: a server may return
fewer objects than *Maximum Items* allows. If keys are made or retired
meanwhile, one may be missed or appear twice; a range that ended in the
past and no *State* avoid most of it.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `MaximumItems` | `*int32` | *Maximum Items*: return at most this many identifiers. |
| `OffsetItems` | `*int32` | *Offset Items*: skip this many matches first. |
| `StorageStatusMask` | `*StorageStatusMask` | *Storage Status Mask*: search online objects, archived ones, destroyed ones or any combination (online only, if absent). |
| `ObjectGroupMember` | `ObjectGroupMember` | *Object Group Member*: which members of an object group to return. KMIP 2.x. Values of `ObjectGroupMember`; 0 if absent. |
| `ObjectClassMask` | `*ObjectClassMask` | *Object Class Mask*: which classes of object to search (user objects only, if absent). KMIP 3.0. |
| `Attributes` | `*Attributes` | *Attributes* an object must have to match; all objects match if empty. |

## The response

| Field | Type | What it is |
|---|---|---|
| `LocatedItems` | `*int32` | *Located Items*: how many objects match in total, which may be more than those returned. |
| `UniqueIdentifiers` | `[]ID` | *Unique Identifier* of each object found. |

## What can go wrong

- **Nothing found is not an error**: the answer is an empty list.
- **Not all of them**: the server may limit how many it returns. Ask for pages, with *Maximum Items* and *Offset Items*.
- **Destroyed and archived objects do not appear** unless the *Storage Status Mask* asks for them.
- **An attribute the server ignores** finds more objects than it should: check what is found before destroying it.

## Related

[Get Attributes](get-attributes.md), [Get](get.md), [Destroy](destroy.md).

<!-- /generated -->
