# Get Attributes (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

With a list of attributes, it returns those the object has; without it,
all of them. An attribute the object does not have is missing from the
answer, and that is not an error.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.getAttributes` |
| Request | `GetAttributesRequest` |
| Response | `GetAttributesResponse` |

<!-- /generated -->

## Basic example

Some attributes, by their tags. An attribute the object does not have is not
in the answer.

```java
Attributes read = client.getAttributes(key)
    .attribute(Tag.NAME)
    .attribute(Tag.STATE)
    .attribute(Tag.CRYPTOGRAPHIC_LENGTH)
    .send().attributes();
System.out.println("name: " + read.name());       // null if it has none
System.out.println("state: " + Kmip.valueName(Tag.STATE, read.first(Tag.STATE).enumerationValue()));
System.out.println("length: " + read.first(Tag.CRYPTOGRAPHIC_LENGTH).integerValue());
```

## Advanced example

All the attributes, to see what the server knows of an object, and then one
that is not of KMIP but of a product or of the program. That one has no tag:
it is asked for with its *Vendor Identification* and its name.

```java
// Without any attribute in the request, the server returns all of them.
for (Item attribute : client.getAttributes(key).send().attributes()) {
    System.out.print(attribute.describe());
}

Attributes own = client.getAttributes(key)
    .attribute(Item.structure(Tag.ATTRIBUTE_REFERENCE,
        Item.text(Tag.VENDOR_IDENTIFICATION, "x"),
        Item.text(Tag.ATTRIBUTE_NAME, "cost-center")))
    .send().attributes();
// Each one is a structure: the vendor, the name and the value.
for (Item attribute : own.all(Tag.ATTRIBUTE)) {
    System.out.println(attribute.child(Tag.ATTRIBUTE_NAME).textValue() + " = "
        + attribute.child(Tag.ATTRIBUTE_VALUE).textValue());
}
```

`describe()` gives the name of the attribute and its value, with the dates and
the enumerations as text.
[Add Attribute](add-attribute.md#advanced-example) shows how to give an
object such an attribute.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the object whose attributes are wanted. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `attributeReferences` | `List<Item>` | *Attribute Reference*: the attributes wanted; all of them if empty. Items with tag `Tag.ATTRIBUTE_REFERENCE`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the object. |
| `attributes` | `Attributes` | *Attributes*: those of the requested attributes that the object has. |

## What can go wrong

- **An attribute is missing**: the object does not have it, or the server does not support it. The answer is the same.
- **The server sends one that cannot be read**: Cosmian KMS 5.30.0 and Utimaco ESKM 8.54.9 write some attributes otherwise than KMIP defines them. The library can keep them apart instead of failing (the setting *unreadable attributes*).

## Related

[Get Attribute List](get-attribute-list.md), [Locate](locate.md), [Set Attribute](set-attribute.md), [Get](get.md).

<!-- /generated -->
