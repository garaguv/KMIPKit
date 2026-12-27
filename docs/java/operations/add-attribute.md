# Add Attribute (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

For an attribute that may have several values (a *Name*, a *Link*), it
adds another and leaves the others. For one that has a single value, it
sets it, if the object has none. It never changes an existing value.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.addAttribute` |
| Request | `AddAttributeRequest` |
| Response | `AddAttributeResponse` |

<!-- /generated -->

## Basic example

A second name for a key. The first one stays, and *Locate* finds the key by
either.

```java
client.addAttribute(key, Structures.name("backups-current")).send();

Attributes named = client.getAttributes(key).attribute(Tag.NAME).send().attributes();
System.out.println(named.all(Tag.NAME).size() + " names");
```

## Advanced example

An attribute that KMIP does not define, for something only your programs
know: here, who pays for the key. It has a *Vendor Identification* that says
whose it is, a name and a value. `x` is the one KMIP leaves for attributes
of the client.

```java
Item costCenter = Item.vendorAttribute(VendorAttributeName.of("example", "cost-center"), "4711");
client.addAttribute(key, costCenter).send();

// It serves to find objects too.
for (Id found : client.locate().attribute(costCenter).send().uniqueIdentifiers()) {
    System.out.println(found.text());
}
```

To read it, ask for it by its vendor and its name
([Get Attributes](get-attributes.md#advanced-example)).

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the object to add the attribute to. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `newAttribute` | `Item` | **Required.** *New Attribute*: the attribute to add. The item of one attribute. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the object. |

## What can go wrong

- **The object already has it**: use *Set Attribute* or *Modify Attribute*.
- **The attribute is read-only**: the server sets it (dates, *State*, *Digest*...).

## Related

[Set Attribute](set-attribute.md), [Modify Attribute](modify-attribute.md), [Delete Attribute](delete-attribute.md), [Get Attributes](get-attributes.md).

<!-- /generated -->
