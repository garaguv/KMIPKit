# Get Constraints (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

The answer has the *Constraints*: for some object types or groups, the
attributes a new object has to have, such as a length. KMIP does not say
if a length is the minimum or the only one allowed: ask the maker of the
server. It is new in KMIP 2.1.

| | |
|---|---|
| KMIP | 2.1, 3.0 |
| Call | `client.getConstraints` |
| Request | `GetConstraintsRequest` |
| Response | `GetConstraintsResponse` |

<!-- /generated -->

## Basic example

Prints the limits of the server.

```java
Item constraints = client.getConstraints(new GetConstraintsRequest()).constraints();
if (constraints == null || constraints.count() == 0) {
    System.out.println("there are no constraints");
} else {
    for (Item constraint : constraints.childrenWith(Tag.CONSTRAINT)) {
        System.out.print(constraint.describe());
    }
}
```

## Advanced example

Checks a key before creating it. The program can then say what is wrong in
its own words, and not only that the server refused the request. The answer
is the problem an AES key of that length has, or empty if it has none.

```java
static Optional<String> problemWithAes(Client client, int length) {
    Item constraints = client.getConstraints(new GetConstraintsRequest()).constraints();
    if (constraints == null) {
        return Optional.empty();
    }
    for (Item constraint : constraints.childrenWith(Tag.CONSTRAINT)) {
        Item types = constraint.child(Tag.OBJECT_TYPES);
        boolean forKeys = types == null || types.childrenWith(Tag.OBJECT_TYPE).stream()
            .anyMatch(type -> type.enumerationValue() == ObjectType.SYMMETRIC_KEY);
        Item attributes = constraint.child(Tag.ATTRIBUTES);
        if (!forKeys || attributes == null) {
            continue;
        }
        Item algorithm = attributes.child(Tag.CRYPTOGRAPHIC_ALGORITHM);
        Item limit = attributes.child(Tag.CRYPTOGRAPHIC_LENGTH);
        boolean forAes = algorithm == null || algorithm.enumerationValue() == CryptographicAlgorithm.AES;
        if (forAes && limit != null && length < limit.integerValue()) {
            return Optional.of("the server asks for " + limit.integerValue() + " bits");
        }
    }
    return Optional.empty();
}
```

KMIP does not say whether the length of a constraint is the minimum or the
only one allowed. This reads it as the minimum: see what your server does.

<!-- generated: reference -->

## The request

No fields.

## The response

| Field | Type | What it is |
|---|---|---|
| `constraints` | `Item` | *Constraints* the server applies. An item with tag `Tag.CONSTRAINTS`. |

## What can go wrong

- **The connection is in 2.0**: the library refuses it before sending anything.
- **An empty answer**: there are none.

## Related

[Set Constraints](set-constraints.md), [Set Defaults](set-defaults.md).

<!-- /generated -->
