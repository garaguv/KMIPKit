# Delete Attribute (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

An attribute is named by its value, which removes that value alone, or
by its reference, which removes it whole.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.deleteAttribute` |
| Request | `DeleteAttributeRequest` |
| Response | `DeleteAttributeResponse` |

<!-- /generated -->

## Basic example

Removes the contact of a key. The tag says which attribute; if it had
several values, all of them go.

```java
client.deleteAttribute(key, Tag.CONTACT_INFORMATION).send();

boolean gone = client.getAttributes(key)
    .attribute(Tag.CONTACT_INFORMATION)
    .send().attributes().isEmpty();
System.out.println(gone ? "removed" : "still there");
```

## Advanced example

Removes one name of a key and leaves the others. The request gives the value
that goes as the *Current Attribute*.

```java
static int removeName(Client client, String key, String name) {
    client.deleteAttribute(new DeleteAttributeRequest()
        .uniqueIdentifier(key)
        .currentAttribute(Structures.name(name)));

    Attributes left = client.getAttributes(key).attribute(Tag.NAME).send().attributes();
    for (Item other : left.all(Tag.NAME)) {
        System.out.println("still has " + other);
    }
    return left.all(Tag.NAME).size();
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the object to delete the attribute from. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `currentAttribute` | `Item` | *Current Attribute*: the attribute and value to delete. The item of one attribute. |
| `attributeReference` | `Item` | *Attribute Reference*: the attribute to delete, with all its values. An item with tag `Tag.ATTRIBUTE_REFERENCE`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the object. |

## What can go wrong

- **The object does not have it**: it is an error, not a success.
- **Every object needs it**: what KMIP requires of an object (its *State*, its *Object Type*...) is not removed.

## Related

[Add Attribute](add-attribute.md), [Modify Attribute](modify-attribute.md), [Get Attributes](get-attributes.md).

<!-- /generated -->
