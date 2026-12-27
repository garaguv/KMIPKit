# Set Defaults (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

For example, a length of 256 for every AES key that is made without one.
The request has all of them, by object type; without any, there are no
defaults. *Query* reads them (*Query Defaults Information*). It is new
in KMIP 2.1.

> [!WARNING]
> **It is for the whole server**, not for this client, and it replaces them all:
> those not in the request are gone. Read the current ones first with *Query*.

| | |
|---|---|
| KMIP | 2.1, 3.0 |
| Call | `client.setDefaults` |
| Request | `SetDefaultsRequest` |
| Response | `SetDefaultsResponse` |

<!-- /generated -->

## Basic example

An AES key whose request does not give a length has 256 bits from now on.

```java
client.setDefaults(new SetDefaultsRequest().defaultsInformation(
    Item.structure(Tag.DEFAULTS_INFORMATION,
        Item.structure(Tag.OBJECT_DEFAULTS,
            Item.enumeration(Tag.OBJECT_TYPE, ObjectType.SYMMETRIC_KEY),
            Item.structure(Tag.ATTRIBUTES,
                Item.enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES),
                Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 256))))));

QueryResponse answer = client.query(new QueryRequest()
    .queryFunctions(List.of(QueryFunction.QUERY_DEFAULTS_INFORMATION)));
System.out.print(answer.defaultsInformation().describe());
```

This removes every other default the server had.

## Advanced example

Adds a default for private keys and keeps the ones there are. [Query](query.md)
returns the current ones, and the request has them all.

```java
static void addDefault(Client client, int objectType, Item... attributes) {
    Item now = client.query(new QueryRequest()
        .queryFunctions(List.of(QueryFunction.QUERY_DEFAULTS_INFORMATION))).defaultsInformation();
    List<Item> all = new ArrayList<>();
    if (now != null) {
        for (Item defaults : now.childrenWith(Tag.OBJECT_DEFAULTS)) {
            Item type = defaults.child(Tag.OBJECT_TYPE);
            if (type == null || type.enumerationValue() != objectType) {
                all.add(defaults);                // of other objects: they stay
            }
        }
    }
    all.add(Item.structure(Tag.OBJECT_DEFAULTS,
        Item.enumeration(Tag.OBJECT_TYPE, objectType),
        Item.structure(Tag.ATTRIBUTES, attributes)));
    client.setDefaults(new SetDefaultsRequest()
        .defaultsInformation(Item.structure(Tag.DEFAULTS_INFORMATION, all)));
}

static void protectPrivateKeys(Client client) {
    addDefault(client, ObjectType.PRIVATE_KEY,
        Item.bool(Tag.SENSITIVE, true),
        Item.bool(Tag.EXTRACTABLE, false));
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `defaultsInformation` | `Item` | *Defaults Information*: the new defaults. If absent, the server removes every default it had. An item with tag `Tag.DEFAULTS_INFORMATION`. |

## The response

No fields.

## What can go wrong

- **The server refuses**: expect to need an administrator's permission.
- **The connection is in 2.0**: the library refuses it before sending anything.

## Related

[Set Constraints](set-constraints.md), [Query](query.md).

<!-- /generated -->
