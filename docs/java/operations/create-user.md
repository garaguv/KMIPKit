# Create User (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

An object that stands for who uses the server, with its name and, by a
*Credential Link*, what it authenticates with. It is new in KMIP 3.0:
before, users are managed outside KMIP.

| | |
|---|---|
| KMIP | 3.0 |
| Call | `client.createUser` |
| Request | `CreateUserRequest` |
| Response | `CreateUserResponse` |

<!-- /generated -->

## Basic example

A user with a name and a credential. `credential` is the identifier
[Create Credential](create-credential.md) gave.

```java
static Id createUser(Client client, String name, String credential) {
    return client.send(new CreateUserRequest()
        .attributes(new Attributes()
            .addName(name)
            .addItem(Item.reference(Tag.CREDENTIAL_LINK, credential))))
        .uniqueIdentifier();
}
```

## Advanced example

Everything a new person needs, in order: the credential, the group and the
user with links to both. If a step fails, what was made before is removed,
so there is never a credential without its user.

```java
static Id enrol(Client client, String name, String password, String group) {
    List<Id> made = new ArrayList<>();
    try {
        Id credential = client.send(new CreateCredentialRequest()
            .credentialType(CredentialType.PASSWORD)
            .credential(Item.structure(Tag.PASSWORD_CREDENTIAL, Item.text(Tag.PASSWORD, password))))
            .uniqueIdentifier();
        made.add(credential);

        Id team = client.send(new CreateGroupRequest()
            .attributes(new Attributes().addName(group))).uniqueIdentifier();
        made.add(team);

        return client.send(new CreateUserRequest()
            .attributes(new Attributes()
                .addName(name)
                .addItem(Item.reference(Tag.CREDENTIAL_LINK, credential.text()))
                .addItem(Item.reference(Tag.GROUP_LINK, team.text())))).uniqueIdentifier();
    } catch (KmipException failure) {
        for (Id id : made.reversed()) {
            try {
                client.destroy(id).send();
            } catch (KmipException left) {
                failure.addSuppressed(left);      // this one has to be removed by hand
            }
        }
        throw failure;
    }
}
```

The password comes from the person or from a secret store, never from the
code.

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

- **The connection is in 2.0 or 2.1**: the library refuses it before sending anything.
- **The server refuses**: making users is for administrators.
- **A user without a credential** cannot authenticate: make the credential first.

## Related

[Create Credential](create-credential.md), [Create Group](create-group.md), [Deactivate](deactivate.md), [Destroy](destroy.md).

<!-- /generated -->
