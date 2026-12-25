# Locate (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

The server answers with the identifiers of the objects that have every
attribute given, the newest first. With no attributes, it answers with
every object this client may see.

Two values of the same date attribute are a range. A *Cryptographic
Usage Mask* matches the objects that have at least those uses.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.locate` |
| Request | `LocateRequest` |
| Response | `LocateResponse` |

<!-- /generated -->

## Basic example

Finds the objects with a name. The answer has their identifiers, not the
objects.

```java
LocateResponse found = client.locate().name("backups-2026").send();
if (found.uniqueIdentifiers().isEmpty()) {
    System.out.println("no key has that name");
}
for (Id id : found.uniqueIdentifiers()) {
    System.out.println(id.text());
}
```

## Advanced example

Every active AES key created between two dates, fifty at a time, for example
to list the keys of last year that are still in use. An object matches only
if it has all the attributes given. The same date attribute given twice is a
range.

```java
static List<Id> activeAesKeys(Client client, java.time.Instant from, java.time.Instant to) {
    final int page = 50;
    List<Id> all = new ArrayList<>();
    while (true) {
        List<Id> ids = client.locate()
            .attribute(Item.enumeration(Tag.OBJECT_TYPE, ObjectType.SYMMETRIC_KEY))
            .attribute(Item.enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES))
            .attribute(Item.enumeration(Tag.STATE, State.ACTIVE))
            .attribute(Item.dateTime(Tag.INITIAL_DATE, from))
            .attribute(Item.dateTime(Tag.INITIAL_DATE, to))
            .maximumItems(page)
            .offsetItems(all.size())
            .send().uniqueIdentifiers();
        all.addAll(ids);
        if (ids.isEmpty()) {
            return all;
        }
    }
}
```

The loop ends with an empty page, not with a short one, because a server may
return fewer than it was asked for. If keys change state while the loop
runs, the pages move and it may miss one.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `maximumItems` | `Integer` | *Maximum Items*: return at most this many identifiers. |
| `offsetItems` | `Integer` | *Offset Items*: skip this many matches first. |
| `storageStatusMask` | `Integer` | *Storage Status Mask*: search online objects, archived ones, destroyed ones or any combination (online only, if absent). |
| `objectGroupMember` | `int` | *Object Group Member*: which members of an object group to return. KMIP 2.x. Values of `ObjectGroupMember`; 0 if absent. |
| `objectClassMask` | `Integer` | *Object Class Mask*: which classes of object to search (user objects only, if absent). KMIP 3.0. |
| `attributes` | `Attributes` | *Attributes* an object must have to match; all objects match if empty. |

## The response

| Field | Type | What it is |
|---|---|---|
| `locatedItems` | `Integer` | *Located Items*: how many objects match in total, which may be more than those returned. |
| `uniqueIdentifiers` | `List<Id>` | *Unique Identifier* of each object found. |

## What can go wrong

- **Nothing found is not an error**: the answer is an empty list.
- **Not all of them**: the server may limit how many it returns. Ask for pages, with *Maximum Items* and *Offset Items*.
- **Destroyed and archived objects do not appear** unless the *Storage Status Mask* asks for them.
- **An attribute the server ignores** finds more objects than it should: check what is found before destroying it.

## Related

[Get Attributes](get-attributes.md), [Get](get.md), [Destroy](destroy.md).

<!-- /generated -->
