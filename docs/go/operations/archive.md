# Archive (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

The client says that, for its part, the object need not be at hand. When
it is moved, and where, is the server's decision. An archived object
is brought back with *Recover* before it is used.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.Archive` |
| Request | `ArchiveRequest` |
| Response | `ArchiveResponse` |

<!-- /generated -->

## Basic example

Tells the server that a key may go to slower storage.

```go
func archiveKey(ctx context.Context, client *kmipkit.Client, key kmipkit.ID) error {
	archived, err := client.Archive(ctx, &kmipkit.ArchiveRequest{UniqueIdentifier: key})
	if err != nil {
		return err
	}
	fmt.Println("may be archived:", archived.UniqueIdentifier)
	return nil
}
```

## Advanced example

Lists the archived keys of a project. *Locate* leaves them out unless the
*Storage Status Mask* asks for them.

```go
func archivedWithContact(ctx context.Context, client *kmipkit.Client, contact string) ([]kmipkit.ID, error) {
	archived := kmipkit.StorageStatusMaskArchivalStorage // these alone, not those online
	request := kmipkit.NewLocateRequest(
		kmipkit.WithAttribute(kmipkit.Enumeration(kmipkit.TagObjectType, kmipkit.ObjectTypeSymmetricKey)),
		kmipkit.WithAttribute(kmipkit.Text(kmipkit.TagContactInformation, contact)))
	request.StorageStatusMask = &archived // no shortcut has it: set on the request
	found, err := client.Locate(ctx, request)
	if err != nil {
		return nil, err
	}
	for _, key := range found.UniqueIdentifiers {
		fmt.Println("archived:", key)
	}
	return found.UniqueIdentifiers, nil
}
```

For both kinds at once, combine it with `StorageStatusMaskOnLineStorage`
(`|`). A key that *Archive* was sent for may still be online: the server
chooses when to move it.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the object to archive. Absent, only in KMIP 2.x, means the ID Placeholder. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the object. |

## What can go wrong

- **Nothing seems to change**: the server may archive it later, or never.
- **Later operations fail**: an archived object is not found by *Locate*, unless asked for, nor returned by *Get*.
- **Not every server has it**: Eviden KMS (formerly Cosmian KMS) 5.30.0 does not. *Query* lists the operations of a server.

## Related

[Recover](recover.md), [Locate](locate.md), [Destroy](destroy.md).

<!-- /generated -->
