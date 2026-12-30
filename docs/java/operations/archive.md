# Archive (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

The client says that, for its part, the object need not be at hand. When
it is moved, and where, is the server's decision. An archived object
is brought back with *Recover* before it is used.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.archive` |
| Request | `ArchiveRequest` |
| Response | `ArchiveResponse` |

<!-- /generated -->

## Basic example

Tells the server that a key will not be used for a long time, so it may move
it to slower storage.

```java
ArchiveResponse archived = client.archive(new ArchiveRequest().uniqueIdentifier(key));
System.out.println("archived " + archived.uniqueIdentifier().text());
```

To use it again, [recover](recover.md) it first.

## Advanced example

Finds what is in the archive. *Locate* does not return archived objects
unless the *Storage Status Mask* asks for them.

```java
static void listArchive(Client client) {
    List<Id> archived = client.locate()
        .attribute(Item.enumeration(Tag.OBJECT_TYPE, ObjectType.SYMMETRIC_KEY))
        .with(request -> request.storageStatusMask(StorageStatusMask.ARCHIVAL_STORAGE))
        .send().uniqueIdentifiers();
    for (Id id : archived) {
        System.out.println("archived: " + id.text());
    }
}
```

To look in both places, give `StorageStatusMask.ON_LINE_STORAGE |
StorageStatusMask.ARCHIVAL_STORAGE`. To read or use one of them,
[recover](recover.md) it first: KMIP asks for that before any other
operation on an archived object.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the object to archive. Absent, only in KMIP 2.x, means the ID Placeholder. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the object. |

## What can go wrong

- **Nothing seems to change**: the server may archive it later, or never.
- **Later operations fail**: an archived object is not found by *Locate*, unless asked for, nor returned by *Get*.
- **Not every server has it**: Eviden KMS (formerly Cosmian KMS) 5.30.0 does not. *Query* lists the operations of a server.

## Related

[Recover](recover.md), [Locate](locate.md), [Destroy](destroy.md).

<!-- /generated -->
