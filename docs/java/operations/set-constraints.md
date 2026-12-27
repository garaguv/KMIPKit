# Set Constraints (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

From then on the server refuses what does not keep to them: a key of a
length that is not allowed, for example. The request has all of them,
not only the ones that change; without any, there are no constraints.
It is new in KMIP 2.1.

> [!WARNING]
> **It is for the whole server**, not for this client, and it replaces them all:
> those not in the request are gone. Read the current ones first with
> *Get Constraints*.

| | |
|---|---|
| KMIP | 2.1, 3.0 |
| Call | `client.setConstraints` |
| Request | `SetConstraintsRequest` |
| Response | `SetConstraintsResponse` |

<!-- /generated -->

## Basic example

From now on AES keys have 256 bits.

```java
client.setConstraints(new SetConstraintsRequest().constraints(
    Item.structure(Tag.CONSTRAINTS,
        Item.structure(Tag.CONSTRAINT,
            Item.structure(Tag.OBJECT_TYPES,
                Item.enumeration(Tag.OBJECT_TYPE, ObjectType.SYMMETRIC_KEY)),
            Item.structure(Tag.ATTRIBUTES,
                Item.enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES),
                Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 256))))));
System.out.print(client.getConstraints(new GetConstraintsRequest()).constraints().describe());
```

This removes every other constraint the server had.

## Advanced example

Changes one constraint and keeps the others. The program reads them all,
puts the new one in the place of the old one for the same objects, and
writes them all back.

```java
static void requireRsa(Client client, int length) {
    Item now = client.getConstraints(new GetConstraintsRequest()).constraints();
    List<Item> all = new ArrayList<>();
    if (now != null) {
        for (Item constraint : now.childrenWith(Tag.CONSTRAINT)) {
            Item algorithm = constraint.find(Tag.CRYPTOGRAPHIC_ALGORITHM);
            if (algorithm == null || algorithm.enumerationValue() != CryptographicAlgorithm.RSA) {
                all.add(constraint);              // not about RSA: it stays
            }
        }
    }
    all.add(Item.structure(Tag.CONSTRAINT,
        Item.structure(Tag.OBJECT_TYPES,
            Item.enumeration(Tag.OBJECT_TYPE, ObjectType.PRIVATE_KEY),
            Item.enumeration(Tag.OBJECT_TYPE, ObjectType.PUBLIC_KEY)),
        Item.structure(Tag.ATTRIBUTES,
            Item.enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.RSA),
            Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, length))));
    client.setConstraints(new SetConstraintsRequest()
        .constraints(Item.structure(Tag.CONSTRAINTS, all)));
}

/** Without any constraint in the request, the server has none. */
static void removeConstraints(Client client) {
    client.setConstraints(new SetConstraintsRequest());
}
```

If two programs do this at the same time, the changes of one of them are
lost.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `constraints` | `Item` | *Constraints* to apply from now on. An item with tag `Tag.CONSTRAINTS`. |

## The response

No fields.

## What can go wrong

- **The server refuses**: expect to need an administrator's permission.
- **The connection is in 2.0**: the library refuses it before sending anything.

## Related

[Get Constraints](get-constraints.md), [Set Defaults](set-defaults.md).

<!-- /generated -->
