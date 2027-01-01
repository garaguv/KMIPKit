# Create Group (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

An object that others join with a *Group Link*. It is new in KMIP 3.0,
where it takes the place of the *Object Group* attribute of 2.0 and 2.1.

| | |
|---|---|
| KMIP | 3.0 |
| Call | `client.createGroup` |
| Request | `CreateGroupRequest` |
| Response | `CreateGroupResponse` |

<!-- /generated -->

## Basic example

A group with a name.

```java
Id team = client.send(new CreateGroupRequest()
    .attributes(new Attributes().addName("payments"))).uniqueIdentifier();
System.out.println("group " + team.text());
```

## Advanced example

Puts a key that exists in the group, and lists what the group has. The group
does not know its members: each object has a *Group Link* to the group, and
*Locate* finds the objects that have it.

```java
static List<Id> addToGroup(Client client, String key, Id group) {
    Item member = Item.reference(Tag.GROUP_LINK, group.text());
    client.addAttribute(key, member).send();

    List<Id> members = client.locate().attribute(member).send().uniqueIdentifiers();
    for (Id id : members) {
        Attributes attributes = client.getAttributes(id)
            .attribute(Tag.OBJECT_TYPE)
            .attribute(Tag.NAME)
            .send().attributes();
        System.out.println(id.text() + " " + attributes.name() + " "
            + Kmip.valueName(Tag.OBJECT_TYPE, attributes.first(Tag.OBJECT_TYPE).enumerationValue()));
    }
    return members;
}
```

An object may be in several groups: each *Group Link* is one more value.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `attributes` | `Attributes` | *Attributes* of the new object. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the new object. |

## What can go wrong

- **The connection is in 2.0 or 2.1**: the library refuses it before sending anything. There, give the objects an *Object Group*.
- **The server refuses**: making groups may be for administrators.

## Related

[Create User](create-user.md), [Create Credential](create-credential.md), [Add Attribute](add-attribute.md).

<!-- /generated -->
