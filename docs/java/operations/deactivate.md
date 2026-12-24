# Deactivate (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

Makes the object Deactivated, with its *Deactivation Date* now. It may
have a *Deactivation Reason*. It is new in KMIP 3.0: in 2.0 and 2.1 the
same is done with *Revoke* and a reason that is not a compromise.

| | |
|---|---|
| KMIP | 3.0 |
| Call | `client.deactivate` |
| Request | `DeactivateRequest` |
| Response | `DeactivateResponse` |

<!-- /generated -->

## Basic example

Ends the use of a key. It may still decrypt and verify what it protected
before, if the server allows it.

```java
DeactivateResponse done = client.deactivate(new DeactivateRequest().uniqueIdentifier(key));
System.out.println(done.uniqueIdentifier().text() + " is out of use");
```

## Advanced example

Says why the key is out of use, for whoever reads its attributes later, and
checks that it is.

```java
client.deactivate(new DeactivateRequest()
    .uniqueIdentifier(key)
    .deactivationReason(Item.structure(Tag.DEACTIVATION_REASON,
        Item.enumeration(Tag.DEACTIVATION_REASON_CODE, DeactivationReasonCode.UNSPECIFIED),
        Item.text(Tag.DEACTIVATION_MESSAGE, "replaced by the key of 2027"))));

Attributes after = client.getAttributes(key)
    .attribute(Tag.STATE)
    .attribute(Tag.DEACTIVATION_REASON)
    .send().attributes();
if (after.first(Tag.STATE).enumerationValue() != State.DEACTIVATED) {
    throw new IllegalStateException("the key is still in use");
}
Item reason = after.first(Tag.DEACTIVATION_REASON);
Item message = reason == null ? null : reason.child(Tag.DEACTIVATION_MESSAGE);
if (message != null) {
    System.out.println("deactivated: " + message.textValue());
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | **Required.** *Unique Identifier* of the object to deactivate. |
| `deactivationReason` | `Item` | *Deactivation Reason*. An item with tag `Tag.DEACTIVATION_REASON`. |
| `deactivationDate` | `Long` | *Deactivation Date*: when the deactivation happened, in seconds since the Unix epoch. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the object. |

## What can go wrong

- **The connection is in 2.0 or 2.1**: the library refuses it before sending anything. Use *Revoke*.
- **There is no way back**: a deactivated object is not activated again.

## Related

[Revoke](revoke.md), [Destroy](destroy.md), [Activate](activate.md).

<!-- /generated -->
