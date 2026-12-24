# Get Attribute List (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

The names alone. To know the values too, *Get Attributes* without a list
does both in one request.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.getAttributeList` |
| Request | `GetAttributeListRequest` |
| Response | `GetAttributeListResponse` |

<!-- /generated -->

## Basic example

Prints which attributes an object has, without their values.

```java
List<Item> has = client.getAttributeList(new GetAttributeListRequest()
    .uniqueIdentifier(key)).attributeReferences();
for (Item reference : has) {
    if (reference.isStructure()) {                // an attribute of a vendor
        System.out.println(reference.child(Tag.VENDOR_IDENTIFICATION).textValue() + "/"
            + reference.child(Tag.ATTRIBUTE_NAME).textValue());
    } else {
        System.out.println(Kmip.tagName(reference.enumerationValue()));
    }
}
```

## Advanced example

Gives a key somebody to call, only if it has nobody. Reading the list first
avoids replacing a contact that another person wrote.

```java
static boolean addContactIfMissing(Client client, String key, String contact) {
    boolean has = client.getAttributeList(new GetAttributeListRequest().uniqueIdentifier(key))
        .attributeReferences().stream()
        .filter(reference -> !reference.isStructure())
        .anyMatch(reference -> reference.enumerationValue() == Tag.CONTACT_INFORMATION);
    if (has) {
        return false;
    }
    // Add, not Set: if somebody wrote one in between, the server refuses this.
    client.addAttribute(key, Item.text(Tag.CONTACT_INFORMATION, contact)).send();
    return true;
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the object whose attributes are listed. Absent, only in KMIP 2.x, means the ID Placeholder. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the object. |
| `attributeReferences` | `List<Item>` | *Attribute Reference*: the attributes the object has. Items with tag `Tag.ATTRIBUTE_REFERENCE`. |

## What can go wrong

- **An attribute of a vendor** comes as a reference with the vendor's name, not as one of KMIP's.

## Related

[Get Attributes](get-attributes.md).

<!-- /generated -->
